#!/usr/bin/env python3
"""Build a read-only audit dossier for an Orca bot (portable cross-platform edition)."""

import argparse
import ctypes
import ctypes.util
import glob
import json
import os
import re
import sqlite3
import subprocess
import sys
import uuid
from collections import Counter
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _orca_paths import (
    atomic_write_text,
    claude_project_slug,
    default_bots_root,
    default_orca_data_dir,
    ro_conn,
    safe_chmod,
)
from _secrets import (
    BEARER_LITERAL_RE,
    KNOWN_TOKEN_PREFIXES,
    PEM_BLOCK_RE,
    REAL_SECRET_RE as TOKEN_PREFIX_RE,
    TOKEN_PREFIX_PRECHECK_RE,
    token_prefix_label,
)


BOT_FOLDER_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
HOOK_RE = re.compile(r"PreToolUse:|PostToolUse:|hook error:", re.I)
SLEEP_RE = re.compile(r"(?:^|[\s;|&(/])(?:/bin/)?sleep\s+\d")

_SENTENCE_STARTER_WORDS = {
    "Ask", "Check", "For", "From", "To", "With", "By", "Ping", "Notify", "Tell",
    "See", "Run", "Update", "Review", "Audit", "Fix", "On", "In", "Via", "About",
    "Let", "Have", "Make", "Send", "Forward", "Handoff", "Assign", "Wait", "Waiting",
    "Per", "At", "Of", "And", "Or", "If", "When", "After", "Before", "Resume",
    "Trigger", "Wake", "The", "A", "An", "Is", "Are", "Was", "Did", "Does", "Has",
    "Can", "Should", "Will", "Would", "Could", "Must", "Please", "Also", "Note",
    "Ensure", "Verify", "Confirm", "Contact", "Escalate", "Delegate", "Route",
    "Alert", "Remind", "Sync", "Help",
}
_PRECEDING_CAP_WORD_RE = re.compile(r"(?:^|[^A-Za-z0-9_-])([A-Z][A-Za-z0-9]+)\s+$")


def validate_bot_folder(bot_folder):
    if (
        not isinstance(bot_folder, str)
        or not bot_folder
        or not BOT_FOLDER_RE.match(bot_folder)
        or bot_folder in (".", "..")
        or ".." in bot_folder
    ):
        raise ValueError(f"Invalid bot_folder: {bot_folder!r}")
    return bot_folder


def redact_secrets(text, secret_candidates=None):
    """Mask known token prefixes, Bearer values, and secret_candidates into [REDACTED:<label>]."""
    if not text or not isinstance(text, str):
        return text
    out = text
    if secret_candidates:
        for cname, cval in sorted(secret_candidates, key=lambda kv: len(kv[1]), reverse=True):
            if cval and cval in out:
                out = out.replace(cval, f"[REDACTED:{cname}]")
    if TOKEN_PREFIX_PRECHECK_RE.search(out):
        if "PRIVATE KEY-----" in out:
            out = PEM_BLOCK_RE.sub("[REDACTED:PEM_PRIVATE_KEY]", out)
        out = TOKEN_PREFIX_RE.sub(
            lambda m: f"{m.group(1)}[REDACTED:{token_prefix_label(m.group(2))}]",
            out,
        )
    if "bearer" in out.lower():
        out = BEARER_LITERAL_RE.sub(
            lambda m: f"{m.group(1)}{m.group(2)}[REDACTED:Bearer]",
            out,
        )
    return out


def redact_json_string(raw, secret_candidates=None):
    """If raw is a JSON-encoded object/list string, parse, redact recursively, and re-serialize."""
    if not raw or not isinstance(raw, str):
        return raw
    s = raw.strip()
    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, (dict, list)):
                return json.dumps(
                    redact_obj(parsed, secret_candidates=secret_candidates, decode_nested_json=True)
                )
        except Exception:
            pass
    return redact_secrets(raw, secret_candidates=secret_candidates)


def redact_obj(obj, secret_candidates=None, decode_nested_json=False):
    """Recursively redact all string values inside JSON-serializable structures."""
    if isinstance(obj, str):
        if decode_nested_json:
            return redact_json_string(obj, secret_candidates=secret_candidates)
        return redact_secrets(obj, secret_candidates=secret_candidates)
    if isinstance(obj, list):
        return [redact_obj(v, secret_candidates=secret_candidates, decode_nested_json=decode_nested_json) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(v, secret_candidates=secret_candidates, decode_nested_json=decode_nested_json) for v in obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v, secret_candidates=secret_candidates, decode_nested_json=decode_nested_json) for k, v in obj.items()}
    return obj


def str_title(val):
    """Safely convert a session/chat/item title (str, dict, or None) to str."""
    if val is None:
        return ""
    if isinstance(val, dict):
        for k in ("text", "title", "value", "name"):
            v = val.get(k)
            if v is not None:
                return str(v)
        return ""
    return str(val)


def ts(ms):
    if not ms:
        return None
    if isinstance(ms, str):
        return ms
    val = ms / 1000.0 if ms > 1e11 else ms
    return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def actor_kind(raw_actor):
    if not raw_actor:
        return "unknown"
    if isinstance(raw_actor, dict):
        return raw_actor.get("kind") or str(raw_actor)
    s = str(raw_actor).strip()
    if s.startswith("{"):
        try:
            d = json.loads(s)
            if isinstance(d, dict):
                return d.get("kind") or s
        except Exception:
            pass
    return s


def short_sid(sid):
    if not sid:
        return "unknown"
    if sid.startswith("bot-group-member-"):
        return "grp:" + sid[17:25]
    return sid[:12]


def clean_err_text(raw):
    rs = str(raw or "").strip()
    if rs.startswith("{") and '"error"' in rs:
        try:
            jo = json.loads(rs)
            eo = jo.get("error") if isinstance(jo, dict) else None
            if isinstance(eo, dict) and (eo.get("message") or eo.get("code")):
                code = eo.get("code") or "error"
                msg = str(eo.get("message") or "").replace("\n", " ")
                return f"{code}: {msg}"[:180]
        except Exception:
            pass
    lines_e = []
    for ln in str(raw or "").splitlines():
        s = ln.strip()
        if not s or s.startswith("Warning: Permanently added ") or s == "Command output:":
            continue
        if s.startswith("Command output:"):
            s = s[len("Command output:"):].strip()
        if s and (not lines_e or lines_e[-1] != s):
            lines_e.append(s)
    if not lines_e:
        return str(raw or "").replace("\n", " ")[:180]
    tail = lines_e[-2:] if len(lines_e) > 1 else lines_e[-1:]
    dedup = list(dict.fromkeys(tail))
    return " | ".join(dedup)[:180]


def make_bot_matcher(bot_id, bot_name, bot_folder, soul_h1="", other_bot_names=None):
    bot_path_re = re.compile(
        r"/bots/" + re.escape(bot_folder) + r"""(?:/|$|[\s"'`,;)\]])""",
        re.I,
    )
    bot_name_cs_re = re.compile(r"(?<![/\w-])" + re.escape(bot_name) + r"(?![\w-])")
    bot_handle_re = re.compile(r"(?<![A-Za-z0-9_-])bot:" + re.escape(bot_name) + r"(?![A-Za-z0-9_-])", re.I)
    soul_h1_re = re.compile(r"\b" + re.escape(soul_h1) + r"\b", re.I) if soul_h1 else None
    shadow_res = []
    if other_bot_names:
        bn_low = bot_name.lower()
        for other in sorted(set(other_bot_names), key=len, reverse=True):
            if other and len(other) > len(bot_name) and bn_low in other.lower():
                shadow_res.append(re.compile(r"(?<![/\w-])" + re.escape(other) + r"(?![\w-])", re.I))

    def _matches_standalone_name(txt):
        masked = txt
        for sre in shadow_res:
            masked = sre.sub(" ", masked)
        for m in bot_name_cs_re.finditer(masked):
            prefix = masked[:m.start()]
            pm = _PRECEDING_CAP_WORD_RE.search(prefix)
            if pm and pm.group(1) not in _SENTENCE_STARTER_WORDS:
                continue
            return True
        return False

    def matches_bot_ref(text):
        if not text:
            return False
        if bot_id and bot_id in text:
            return True
        if bot_path_re.search(text) or bot_handle_re.search(text):
            return True
        if _matches_standalone_name(text):
            return True
        if soul_h1_re and soul_h1_re.search(text):
            return True
        return False

    return matches_bot_ref


def atomic_write_json(dest_path, obj, mode=0o600):
    atomic_write_text(dest_path, json.dumps(obj, indent=2) + "\n", mode=mode)


def find_zstd_bin():
    exe_names = ("zstd.exe", "zstd") if sys.platform.startswith("win") else ("zstd",)
    for cand in ("/opt/homebrew/bin/zstd", "/usr/local/bin/zstd", "/usr/bin/zstd"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    for d in os.environ.get("PATH", "").split(os.pathsep):
        for exe in exe_names:
            cand = os.path.join(d, exe)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return None


_LIBZSTD = None
_LIBZSTD_CHECKED = False
_ZSTD_CONTENTSIZE_UNKNOWN = (1 << 64) - 1
_ZSTD_CONTENTSIZE_ERROR = (1 << 64) - 2


def _get_libzstd():
    global _LIBZSTD, _LIBZSTD_CHECKED
    if _LIBZSTD_CHECKED:
        return _LIBZSTD
    _LIBZSTD_CHECKED = True
    cands = []
    found = ctypes.util.find_library("zstd")
    if found:
        cands.append(found)
    cands.extend([
        "/opt/homebrew/lib/libzstd.dylib",
        "/usr/local/lib/libzstd.dylib",
        "/usr/lib/libzstd.dylib",
        "libzstd.so.1",
        "libzstd.so",
    ])
    for cand in cands:
        try:
            lib = ctypes.CDLL(cand)
            lib.ZSTD_getFrameContentSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            lib.ZSTD_getFrameContentSize.restype = ctypes.c_uint64
            lib.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
            lib.ZSTD_decompress.restype = ctypes.c_size_t
            lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
            lib.ZSTD_isError.restype = ctypes.c_uint
            _LIBZSTD = lib
            return _LIBZSTD
        except Exception:
            continue
    return None


def _append_once(errors_list, entry):
    if errors_list is None:
        return
    if entry not in errors_list:
        errors_list.append(entry)


def _decode_zstd_bytes(out_bytes):
    txt = out_bytes.decode("utf-8", errors="ignore")
    try:
        u = json.loads(txt)
        if isinstance(u, str):
            txt = u
    except Exception:
        pass
    return txt


def decompress_output_blob(blob, errors_list=None, zstd_bin=None):
    """Decompress zstd output_blob, returning full decoded string (or '')."""
    if not blob or not isinstance(blob, (bytes, bytearray)):
        return ""
    raw = bytes(blob)
    zdata = (
        raw[1:]
        if raw.startswith(b"\x01\x28\xb5\x2f\xfd")
        else (raw if raw.startswith(b"\x28\xb5\x2f\xfd") else None)
    )
    if zdata is None:
        return ""
    if zstd_bin != "":
        lib = _get_libzstd()
        if lib is not None:
            try:
                fsize = lib.ZSTD_getFrameContentSize(zdata, len(zdata))
                if fsize not in (_ZSTD_CONTENTSIZE_UNKNOWN, _ZSTD_CONTENTSIZE_ERROR) and 0 < fsize <= 64 * 1024 * 1024:
                    buf = ctypes.create_string_buffer(fsize)
                    rc = lib.ZSTD_decompress(buf, fsize, zdata, len(zdata))
                    if not lib.ZSTD_isError(rc):
                        return _decode_zstd_bytes(buf.raw[:rc])
            except Exception:
                pass
    zbin = zstd_bin if zstd_bin is not None else find_zstd_bin()
    if not zbin:
        _append_once(errors_list, {"section": "output_blob", "critical": False, "error": "zstd library/binary not found"})
        return ""
    try:
        res = subprocess.run([zbin, "-d", "--stdout"], input=zdata, capture_output=True, timeout=5)
        if res.returncode == 0 and res.stdout:
            return _decode_zstd_bytes(res.stdout)
        if errors_list is not None:
            errors_list.append({
                "section": "output_blob",
                "critical": False,
                "error": f"zstd exited {res.returncode}: {redact_secrets(res.stderr.decode('utf-8', errors='ignore'))[:120]}",
            })
    except Exception as e:
        if errors_list is not None:
            errors_list.append({"section": "output_blob", "critical": False, "error": f"zstd exception: {e}"})
    return ""


def iter_jsonl_lines(path, errors_list=None, section="native_logs", zstd_bin=None):
    """Stream lines from a .jsonl or .jsonl.zst file without size caps."""
    if path.endswith(".zst"):
        zbin = zstd_bin if zstd_bin is not None else find_zstd_bin()
        if not zbin:
            if errors_list is not None:
                errors_list.append({
                    "section": section,
                    "critical": False,
                    "error": f"zstd binary unavailable for {path}",
                })
            return
        proc = None
        try:
            proc = subprocess.Popen(
                [zbin, "-dc", path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdout is not None
            for lno, raw_line in enumerate(proc.stdout, 1):
                yield lno, raw_line.decode("utf-8", errors="ignore")
            _, stderr_bytes = proc.communicate(timeout=10)
            if proc.returncode != 0 and errors_list is not None:
                errors_list.append({
                    "section": section,
                    "critical": False,
                    "error": f"zstd -dc exited {proc.returncode} on {path}: {redact_secrets(stderr_bytes.decode('utf-8', errors='ignore'))[:120]}",
                })
        except Exception as e:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
            if errors_list is not None:
                errors_list.append({"section": section, "critical": False, "error": f"stream zst failed {path}: {e}"})
        return

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for lno, line in enumerate(fh, 1):
                yield lno, line
    except Exception as e:
        if errors_list is not None:
            errors_list.append({"section": section, "critical": False, "error": f"read failed {path}: {e}"})


def scan_token_prefixes_into(text, where, counter):
    if not text:
        return
    if TOKEN_PREFIX_PRECHECK_RE.search(text):
        for m in TOKEN_PREFIX_RE.finditer(text):
            counter[(token_prefix_label(m.group(2)), where)] += 1
    if "bearer" in text.lower():
        for _ in BEARER_LITERAL_RE.finditer(text):
            counter[("Bearer_literal", where)] += 1


def annotate_once_automation(auto_obj):
    if not isinstance(auto_obj, dict):
        return auto_obj
    out = dict(auto_obj)
    once = out.get("once")
    if isinstance(once, dict) and once.get("by"):
        out["once_by_utc"] = ts(once.get("by"))
        out["nextRunAt_note"] = "rrule-only in Orca"
    return out


def msg_item_to_uid(message_id):
    if not isinstance(message_id, str) or not message_id.startswith("msg_item_"):
        return None
    suffix = message_id[len("msg_item_"):].strip()
    try:
        return str(uuid.UUID(suffix))
    except Exception:
        return None


def norm_sig(tname, err_str, target_str=""):
    s = re.sub(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", "<UUID>", str(err_str), flags=re.I)
    s = re.sub(r"[0-9a-f]{8,}", "<ID>", s)
    s = re.sub(r"\b\d+\b", "<N>", s)
    if re.search(r"File does not exist|ENOTDIR|exceeds maximum allowed tokens", str(err_str), re.I) and target_str:
        tparts = [p for p in str(target_str).strip().split("/") if p]
        tail = "/".join(tparts[-2:]) if tparts else str(target_str)[:50]
        return f"{tname}: {s[:60]} [{tail[:50]}]"
    if (
        "PreToolUse:Bash hook error: Looking around can only read." in str(err_str)
        and "isn't a read" not in str(err_str)
        and target_str
    ):
        t_clean = re.sub(r'^/bin/(?:z|ba)?sh\s+-[a-z]*c\s+["\']?', "", str(target_str).strip())
        pref = " ".join(t_clean.split()[:2])[:35]
        return f"{tname}: {s[:65]} [cmd:{pref}]"
    return f"{tname}: {s[:90]}"


def extract_msg_text(payload_json):
    try:
        p = json.loads(payload_json)
        b = p.get("body") or {}
        if isinstance(b.get("text"), str) and b["text"].strip():
            return b["text"].strip()
        for key in ("blocks", "content", "parts"):
            parts = b.get(key)
            if isinstance(parts, list):
                out = []
                for pt in parts:
                    if isinstance(pt, dict):
                        t = pt.get("text") or pt.get("content") or pt.get("markdown")
                        if isinstance(t, str) and t.strip():
                            out.append(t.strip())
                    elif isinstance(pt, str) and pt.strip():
                        out.append(pt.strip())
                if out:
                    return " ".join(out).strip()
    except Exception:
        pass
    return ""


def is_terminal_failure_status(iid, pres, st_txt):
    iid_s = str(iid or "")
    if "terminal-failure" in iid_s:
        return True
    if "orca:automation-result" in iid_s or "orca:bot-request" in iid_s:
        return False
    pres_l = str(pres or "").lower()
    st_l = str(st_txt or "").lower()
    return ("error" in pres_l) or ("fail" in pres_l) or ("limit" in st_l) or ("quota" in st_l)


def scan_codex_file(path, secret_candidates, token_prefix_hits, secret_hits, errors_list, zstd_bin=None):
    """Stream a Codex .jsonl or .jsonl.zst transcript for token usage, models, and secrets."""
    last_tu = None
    w_models = set()
    hits_here = {}
    bn = os.path.basename(path)
    for lno, line in iter_jsonl_lines(path, errors_list=errors_list, section="codex_logs", zstd_bin=zstd_bin):
        if secret_candidates:
            for cname, cval in secret_candidates:
                if cval in line:
                    hits_here.setdefault(cname, []).append(lno)
        scan_token_prefixes_into(line, f"codex:{bn}", token_prefix_hits)
        if '"total_token_usage"' in line or '"model"' in line:
            try:
                obj = json.loads(line)
                pl = obj.get("payload") or {}
                if isinstance(pl, dict):
                    if pl.get("model"):
                        w_models.add(pl["model"])
                    tu = (pl.get("info") or {}).get("total_token_usage")
                    if isinstance(tu, dict):
                        last_tu = {
                            "input": tu.get("input_tokens", 0),
                            "cached": tu.get("cached_input_tokens", 0),
                            "output": tu.get("output_tokens", 0),
                            "total": tu.get("total_tokens", 0),
                        }
            except Exception:
                pass
    for cname, lnos in hits_here.items():
        secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in Codex transcript `{path}` lines {lnos[:10]}")
    if last_tu or w_models:
        entry = dict(last_tu or {})
        if w_models:
            entry["models"] = sorted(w_models)
        return entry
    return None


def validate_bot_json(bot_home):
    bot_json_path = os.path.join(bot_home, "bot.json")
    if not os.path.isfile(bot_json_path):
        raise FileNotFoundError(f"bot.json not found: {bot_json_path}")
    with open(bot_json_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    if not isinstance(meta, dict) or not meta.get("id") or not meta.get("name"):
        raise ValueError(f"Invalid bot.json (missing required 'id' or 'name'): {bot_json_path}")
    return meta


def _find_profile_state_dbs(orca_data_dir):
    return sorted(glob.glob(os.path.join(orca_data_dir, "profiles", "*", "profile-state.db")))


def build_dossier(
    bot_folder,
    out_dir,
    bots_root=None,
    orca_data_dir=None,
    claude_projects_dir=None,
    codex_dir=None,
    agy_roots=None,
    config_dir=None,
    orca_cmd=None,
    zstd_bin=None,
    scan_local_config_keys=False,
):
    validate_bot_folder(bot_folder)
    bots_root = os.path.expanduser(bots_root or default_bots_root())
    orca_data_dir = os.path.expanduser(orca_data_dir or default_orca_data_dir())
    claude_projects_dir = os.path.expanduser(claude_projects_dir or "~/.claude/projects")
    codex_dir = os.path.expanduser(codex_dir or "~/.codex")
    config_dir = os.path.expanduser(config_dir or "~/.config")
    orca_cmd = orca_cmd or os.environ.get("ORCA_CLI_COMMAND", "orca")
    if agy_roots is None:
        agy_roots = [
            os.path.join(orca_data_dir, "agy-sessions", "*", "brain", "*", ".system_generated", "logs", "transcript.jsonl"),
            os.path.expanduser("~/.gemini/antigravity-cli/brain/*/.system_generated/logs/transcript.jsonl"),
        ]
    zbin = zstd_bin if zstd_bin is not None else find_zstd_bin()

    real_bots_root = os.path.realpath(bots_root)
    bot_home = os.path.join(bots_root, bot_folder)
    real_bot_home = os.path.realpath(bot_home)
    if os.path.commonpath([real_bots_root, real_bot_home]) != real_bots_root or real_bot_home == real_bots_root:
        raise ValueError(f"bot_folder escapes bots_root: {bot_folder!r}")
    # Validate bot.json BEFORE creating out_dir
    bot_meta = validate_bot_json(bot_home)
    BOT_ID = bot_meta["id"]
    BOT_NAME = bot_meta["name"]
    BOT_AGENT = bot_meta.get("agent", "unknown")

    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    safe_chmod(out_dir, 0o700)

    now_dt = datetime.now(timezone.utc)
    now_ms = int(now_dt.timestamp() * 1000)
    snapshot_utc = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    collection_errors = []
    secret_candidates = []

    def redact(s):
        return redact_secrets(s, secret_candidates=secret_candidates)

    def redact_maybe_json(s):
        return redact_json_string(s, secret_candidates=secret_candidates)

    def redact_j(obj):
        return redact_obj(obj, secret_candidates=secret_candidates, decode_nested_json=True)

    def rec_err(section, err, critical=False):
        collection_errors.append({"section": section, "critical": bool(critical), "error": redact(str(err))[:300]})

    # Opt-in only: load local config key/token values to match against transcripts (values are NEVER emitted)
    if scan_local_config_keys:
        for kp in glob.glob(os.path.join(config_dir, "*", "*key*")) + glob.glob(os.path.join(config_dir, "*", "*token*")):
            if os.path.isfile(kp) and os.path.getsize(kp) < 4096:
                try:
                    with open(kp, "r", encoding="utf-8", errors="ignore") as fh:
                        raw_k = fh.read().strip()
                    vals = []
                    if raw_k.startswith("{"):
                        jd = json.loads(raw_k)
                        if isinstance(jd, dict):
                            for k, v in jd.items():
                                if isinstance(v, str) and len(v) >= 20 and any(w in k.lower() for w in ("key", "secret", "token")):
                                    vals.append((f"{os.path.basename(os.path.dirname(kp))}/{os.path.basename(kp)}:{k}", v))
                    elif len(raw_k) >= 20 and "\n" not in raw_k:
                        vals.append((f"{os.path.basename(os.path.dirname(kp))}/{os.path.basename(kp)}", raw_k))
                    secret_candidates.extend(vals)
                except Exception as e:
                    rec_err("secret_candidates", f"{kp}: {e}", critical=False)

    # Extract SOUL.md H1 heading (for former-name matching in cross-bot scans)
    soul_h1 = ""
    soul_path = os.path.join(bot_home, "SOUL.md")
    if os.path.isfile(soul_path):
        try:
            with open(soul_path, "r", encoding="utf-8", errors="ignore") as fh:
                for ln in fh:
                    s = ln.strip()
                    if s.startswith("# "):
                        cand = s[2:].strip()
                        if len(cand) >= 4 and cand.lower() != BOT_NAME.lower():
                            soul_h1 = cand
                        break
        except Exception as e:
            rec_err("soul", e, critical=False)

    # Map bot_id -> bot_name and folder -> bot_name across local fleet
    bot_id_to_name = {}
    fleet_folder_map = {}
    for bp in sorted(glob.glob(os.path.join(bots_root, "*", "bot.json"))):
        try:
            with open(bp, "r", encoding="utf-8") as fh:
                bm = json.load(fh)
            fdir = os.path.basename(os.path.dirname(bp))
            bname = bm.get("name") or fdir
            fleet_folder_map[fdir] = bname
            if bm.get("id"):
                bot_id_to_name[bm["id"]] = bname
        except Exception as e:
            rec_err("fleet_map", f"{bp}: {e}", critical=False)

    other_bot_names = [nm for nm in fleet_folder_map.values() if nm and nm != BOT_NAME]
    matches_bot_ref = make_bot_matcher(BOT_ID, BOT_NAME, bot_folder, soul_h1=soul_h1, other_bot_names=other_bot_names)

    # 0. Capture chats.json (stats computed after worker_sids is resolved so worker chats are excluded)
    chat_ids = set()
    home_chat_ids = set()
    chats_list = []
    chat_stats = {
        "total": 0,
        "open": 0,
        "closed": 0,
        "home": 0,
        "group": 0,
        "direct_1to1": 0,
        "zero_turn": 0,
        "worker_chats_excluded": 0,
    }
    try:
        res = subprocess.run(
            [orca_cmd, "bot", "chats", "--bot", BOT_ID, "--all", "--json"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        chats_raw = res.stdout or res.stderr
        if res.returncode != 0:
            rec_err("chats", f"orca bot chats exited {res.returncode}: {redact(res.stderr or res.stdout)[:180]}", critical=False)
        cd = None
        if chats_raw and chats_raw.strip():
            try:
                cd = json.loads(chats_raw)
            except Exception as e_parse:
                rec_err("chats_parse", e_parse, critical=False)
        if cd is not None:
            cd_redacted = redact_j(cd)
            atomic_write_json(os.path.join(out_dir, "chats.json"), cd_redacted)
            payload = cd_redacted.get("result", cd_redacted) if isinstance(cd_redacted, dict) else cd_redacted
            chats_list = payload.get("chats", []) if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
            for ch in chats_list:
                if isinstance(ch, dict) and ch.get("id"):
                    chat_ids.add(ch["id"])
                    if (
                        ch.get("isHome")
                        or ch.get("home")
                        or ch.get("kind") == "home"
                        or str_title(ch.get("title")).lower() == "home"
                    ):
                        home_chat_ids.add(ch["id"])
        else:
            atomic_write_text(os.path.join(out_dir, "chats.json"), redact(chats_raw or "{}\n"))
    except Exception as e:
        rec_err("chats", e, critical=False)
        atomic_write_json(os.path.join(out_dir, "chats.json"), redact_j({"error": str(e)}))

    # 0b. Automations (unwrap Orca RPC envelope + enrich with profile-state.db run history, usage & chatSessionId)
    owned_auto_names = []
    owned_auto_ids = set()
    auto_session_ids = set()
    try:
        res = subprocess.run([orca_cmd, "automations", "list", "--json"], capture_output=True, text=True, timeout=20)
        if res.returncode != 0:
            rec_err("automations", f"orca automations list exited {res.returncode}: {redact(res.stderr or res.stdout)[:180]}", critical=False)
        raw = res.stdout.strip()
        all_auto = json.loads(raw) if raw else {}
        payload = all_auto.get("result", all_auto) if isinstance(all_auto, dict) else all_auto
        arr = (
            payload
            if isinstance(payload, list)
            else (payload.get("automations", payload.get("items", [])) if isinstance(payload, dict) else [])
        )
        owned = []
        mentions = []
        for a in arr:
            if not isinstance(a, dict):
                continue
            b = a.get("bot")
            is_owner = (isinstance(b, dict) and (b.get("botId") == BOT_ID or b.get("id") == BOT_ID)) or (
                a.get("botId") == BOT_ID
            )
            annotated = annotate_once_automation(a)
            if is_owner:
                owned.append(annotated)
                if a.get("id"):
                    owned_auto_ids.add(a["id"])
                if a.get("name"):
                    owned_auto_names.append(str(a["name"]).strip().lower())
            else:
                if matches_bot_ref(json.dumps(a)):
                    mentions.append(annotated)

        run_history_by_auto = {}
        profile_la_cfg = {}
        runs_by_aid = {}
        for pstate_db in _find_profile_state_dbs(orca_data_dir):
            if not os.path.exists(pstate_db):
                continue
            con_ps = None
            try:
                con_ps = ro_conn(pstate_db)
                if not profile_la_cfg:
                    try:
                        row_bots = con_ps.execute(
                            "SELECT payload FROM profile_state_documents WHERE domain='bots'"
                        ).fetchone()
                        if row_bots and row_bots["payload"]:
                            ps_bots = json.loads(row_bots["payload"])
                            if isinstance(ps_bots, list):
                                for psb in ps_bots:
                                    if isinstance(psb, dict) and psb.get("id") == BOT_ID:
                                        if isinstance(psb.get("lookAround"), dict):
                                            profile_la_cfg = dict(psb["lookAround"])
                                        break
                    except Exception as e_psb:
                        rec_err("profile_state_bots", e_psb, critical=False)

                if owned_auto_ids:
                    for r in con_ps.execute("SELECT payload FROM profile_state_automation_runs ORDER BY ordinal DESC"):
                        try:
                            pd = json.loads(r["payload"])
                        except Exception:
                            continue
                        aid = pd.get("automationId")
                        if aid in owned_auto_ids:
                            runs_by_aid.setdefault(aid, []).append(pd)
                            if pd.get("chatSessionId"):
                                auto_session_ids.add(pd["chatSessionId"])
            except Exception as e_ps:
                rec_err("profile_state_db", e_ps, critical=False)
                run_history_by_auto["_error"] = redact(str(e_ps))
            finally:
                if con_ps is not None:
                    con_ps.close()

        for aid, rlist in runs_by_aid.items():
            st_cnt = Counter()
            timed_out = 0
            precheck_skip_durs = []
            agent_durs = []
            tot_toks = quiet_toks = quiet_dur_ms = quiet_runs = metered_runs = 0
            by_provider = {}
            err_samples = []
            for pd in rlist:
                st = pd.get("status") or "unknown"
                st_cnt[st] += 1
                pr = pd.get("precheckResult") or {}
                if isinstance(pr, dict) and pr.get("timedOut"):
                    timed_out += 1
                usg = pd.get("usage") or {}
                osnap = pd.get("outputSnapshot")
                snap_txt = str(osnap.get("content") or "") if isinstance(osnap, dict) else ""
                pr_dur = pr.get("durationMs") if isinstance(pr, dict) else None
                if st == "skipped_precheck" and isinstance(pr_dur, (int, float)) and pr_dur >= 0:
                    precheck_skip_durs.append(int(pr_dur))
                ag_dur = pd.get("durationMs")
                end_ts = (
                    pd.get("finishedAt")
                    or (usg.get("collectedAt") if isinstance(usg, dict) else None)
                    or (osnap.get("capturedAt") if isinstance(osnap, dict) else None)
                )
                if ag_dur is None and pd.get("startedAt") and end_ts:
                    try:
                        ag_dur = int(end_ts) - int(pd["startedAt"])
                    except Exception:
                        pass
                if st != "skipped_precheck" and isinstance(ag_dur, (int, float)) and ag_dur >= 0:
                    agent_durs.append(int(ag_dur))
                rtok = (usg.get("totalTokens") or 0) if isinstance(usg, dict) else 0
                if rtok > 0:
                    metered_runs += 1
                tot_toks += rtok
                rprov = (
                    (usg.get("provider") if isinstance(usg, dict) else None)
                    or pd.get("provider")
                    or pd.get("agent")
                    or "unknown"
                )
                bp = by_provider.setdefault(rprov, {"runs": 0, "metered_runs": 0, "total_tokens": 0})
                bp["runs"] += 1
                if rtok > 0:
                    bp["metered_runs"] += 1
                bp["total_tokens"] += rtok
                raw_err = str(pd.get("error") or "")
                if st == "completed" and (snap_txt.strip() == "NO_REPLY" or (osnap is None and not raw_err)):
                    quiet_runs += 1
                    quiet_toks += rtok
                    if isinstance(ag_dur, (int, float)) and ag_dur >= 0:
                        quiet_dur_ms += int(ag_dur)
                benign_skip_err = st == "skipped_precheck" and bool(
                    re.match(r"^Precheck exited with code 1\.?$", raw_err.strip())
                )
                has_snap_err = bool(re.search(r"^\s*⚠|failed to construct executor|^error:", snap_txt, re.I))
                if st not in ("completed", "skipped_precheck") or (raw_err and not benign_skip_err) or has_snap_err:
                    if len(err_samples) < 8:
                        err_samples.append({
                            "runNumber": pd.get("runNumber"),
                            "status": st,
                            "error": redact_maybe_json(raw_err or snap_txt)[:180],
                            "startedAt": ts(pd.get("startedAt")),
                        })
            precheck_skip_durs.sort()
            agent_durs.sort()
            run_history_by_auto[aid] = {
                "stored_runs": len(rlist),
                "statuses": dict(st_cnt),
                "metered_runs": metered_runs,
                "precheck_timed_out": timed_out,
                "precheck_skip_duration_ms": (
                    {
                        "min": precheck_skip_durs[0],
                        "median": precheck_skip_durs[len(precheck_skip_durs) // 2],
                        "max": precheck_skip_durs[-1],
                    }
                    if precheck_skip_durs
                    else None
                ),
                "agent_duration_ms": (
                    {
                        "min": agent_durs[0],
                        "median": agent_durs[len(agent_durs) // 2],
                        "max": agent_durs[-1],
                    }
                    if agent_durs
                    else None
                ),
                "total_tokens": tot_toks,
                "by_provider": by_provider,
                "quiet_no_reply_runs": quiet_runs,
                "quiet_no_reply_tokens": quiet_toks,
                "quiet_no_reply_duration_s": round(quiet_dur_ms / 1000.0, 1),
                "error_samples": err_samples,
            }

        atomic_write_json(
            os.path.join(out_dir, "automations.json"),
            redact_j({
                "snapshot_utc": snapshot_utc,
                "total_fleet_automations": len(arr),
                "owned_by_bot_count": len(owned),
                "mentions_bot_count": len(mentions),
                "owned_by_bot": owned,
                "owned_run_history": run_history_by_auto,
                "mentions_bot": mentions,
            }),
        )
    except Exception as e:
        rec_err("automations", e, critical=False)
        profile_la_cfg = {}
        atomic_write_json(os.path.join(out_dir, "automations.json"), redact_j({"error": str(e)}))

    # 1. Bot home inventory
    priority_files = []
    bulk_files = []
    by_top_dir = {}
    total_bytes = 0
    PRIORITY_TOPS = {".", ".orca", "memory", "scripts", "skills"}

    for root, dirs, files in os.walk(bot_home):
        dirs[:] = [d for d in sorted(dirs) if d not in (".git", "node_modules", ".venv", "__pycache__")]
        rel_root = os.path.relpath(root, bot_home)
        top = "." if rel_root == "." else rel_root.split(os.sep)[0]
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            try:
                sz = os.path.getsize(fp)
                mt = ts(os.path.getmtime(fp))
            except OSError as e_st:
                rec_err("home_inventory", f"stat {fp}: {e_st}", critical=False)
                sz, mt = 0, None
            total_bytes += sz
            st = by_top_dir.setdefault(top, {"files": 0, "bytes": 0})
            st["files"] += 1
            st["bytes"] += sz
            rel = fn if rel_root == "." else os.path.join(rel_root, fn)
            rec = {"path": rel, "bytes": sz, "mtime": mt}
            if top in PRIORITY_TOPS:
                priority_files.append(rec)
            else:
                bulk_files.append(rec)

    home_inv_obj = {
        "snapshot_utc": snapshot_utc,
        "bot_meta": bot_meta,
        "bot_home": bot_home,
        "file_count": len(priority_files) + len(bulk_files),
        "total_bytes": total_bytes,
        "by_top_dir": by_top_dir,
        "priority_files": priority_files,
        "bulk_files_sample": bulk_files[:200],
        "bulk_files_omitted": max(0, len(bulk_files) - 200),
    }

    # 2. Items & events
    db_items = os.path.join(orca_data_dir, "bot-items.sqlite")
    items = []
    sibling_open_items = []
    item_status_by_uid = {}
    events_by_uid = {}
    conn_items = None
    try:
        conn_items = ro_conn(db_items)
        items = [dict(r) for r in conn_items.execute("SELECT * FROM items WHERE owner_bot_id=? ORDER BY number DESC", (BOT_ID,))]
        for r in conn_items.execute("SELECT uid, number, status, owner_bot_id FROM items"):
            item_status_by_uid[r["uid"]] = {
                "number": r["number"],
                "status": r["status"],
                "bot": bot_id_to_name.get(r["owner_bot_id"], r["owner_bot_id"]),
            }
        for r in conn_items.execute(
            "SELECT number, owner_bot_id, status, title, done_means FROM items "
            "WHERE owner_bot_id != ? AND status NOT IN ('done', 'canceled') ORDER BY number DESC",
            (BOT_ID,),
        ):
            blob = f"{str_title(r['title'])} {r['done_means'] or ''}"
            if matches_bot_ref(blob):
                sibling_open_items.append({
                    "number": r["number"],
                    "bot": bot_id_to_name.get(r["owner_bot_id"], r["owner_bot_id"]),
                    "status": r["status"],
                    "title": redact(str_title(r["title"])),
                })
        item_uids = [i["uid"] for i in items]
        if item_uids:
            for chunk_i in range(0, len(item_uids), 200):
                ch = item_uids[chunk_i:chunk_i + 200]
                placeholders = ",".join(["?"] * len(ch))
                q = f"SELECT * FROM item_events WHERE item_uid IN ({placeholders}) ORDER BY id ASC"
                for r in conn_items.execute(q, ch):
                    d = dict(r)
                    events_by_uid.setdefault(d["item_uid"], []).append(d)
    except Exception as e:
        rec_err("bot_items_db", e, critical=True)
    finally:
        if conn_items is not None:
            conn_items.close()

    state_hours = Counter()
    status_counts = Counter()
    chats_with_items = set()
    raw_owner_comments = 0

    for i in items:
        status_counts[i["status"]] += 1
        i["created_utc"] = ts(i.get("created_at"))
        i["updated_utc"] = ts(i.get("updated_at"))
        i["closed_utc"] = ts(i.get("closed_at"))
        evs = events_by_uid.get(i["uid"], [])
        i["events"] = evs
        if i.get("chat_id"):
            chat_ids.add(i["chat_id"])
            chats_with_items.add(i["chat_id"])
        for ev in evs:
            if actor_kind(ev.get("actor")) == "owner" and ev["kind"] in ("commented", "comment", "answered", "answer"):
                raw_owner_comments += 1
        cur_st = "planned"
        for ev in evs:
            if ev["kind"] == "made":
                try:
                    md = json.loads(ev["data"])
                    if isinstance(md, dict) and md.get("status"):
                        cur_st = md["status"]
                except Exception:
                    pass
                break
        cur_t = i.get("created_at") or now_ms
        for ev in evs:
            if ev["kind"] == "status":
                t_ev = ev.get("created_at") or cur_t
                if t_ev > cur_t:
                    state_hours[cur_st] += (t_ev - cur_t) / 3600000.0
                try:
                    ed = json.loads(ev["data"])
                    cur_st = ed.get("to") or ed.get("status") or cur_st
                except Exception:
                    pass
                cur_t = t_ev
        end_t = i.get("closed_at") or now_ms
        if end_t > cur_t and cur_st not in ("done", "canceled"):
            state_hours[cur_st] += (end_t - cur_t) / 3600000.0

    atomic_write_json(os.path.join(out_dir, "items.json"), redact_j(items))

    emitted_owner_comments = 0
    forced_closures = []
    for it_fc in items:
        for ev_fc in it_fc["events"]:
            if ev_fc["kind"] == "status":
                try:
                    ed_fc = json.loads(ev_fc["data"])
                    if isinstance(ed_fc, dict) and ed_fc.get("forced") is True:
                        forced_closures.append(it_fc["number"])
                        break
                except Exception:
                    pass

    item_md = [
        f"# {BOT_NAME} Items Summary ({len(items)} total, 100% emitted; snapshot {snapshot_utc})",
        f"Status breakdown: {dict(status_counts)} | Owner comment/answer events: {raw_owner_comments} | Forced closures: {forced_closures}",
        "Approx cumulative item-hours by state (seeded from made.status): "
        + ", ".join(f"{k}={v:.1f}h" for k, v in state_hours.most_common()),
        "",
    ]
    older_routine = []
    for idx, it in enumerate(items):
        chrono_events = []
        owner_cnt = 0
        non_owner_indices = []
        for ev in it["events"]:
            ak = actor_kind(ev.get("actor"))
            if ev["kind"] in ("commented", "comment", "status", "wait_ended", "question", "answered", "answer"):
                try:
                    data = redact_j(json.loads(ev["data"]))
                except Exception:
                    data = redact(str(ev["data"]))
                is_forced_ev = False
                if isinstance(data, dict):
                    txt = (
                        data.get("text")
                        or data.get("comment")
                        or data.get("note")
                        or data.get("body")
                        or data.get("to")
                        or str(data)
                    )
                    if ev["kind"] == "status" and data.get("to"):
                        extra = data.get("note") or data.get("comment") or ""
                        is_forced_ev = bool(data.get("forced") is True)
                        txt = f"->{data['to']}" + (" [FORCED]" if is_forced_ev else "") + (f" ({extra})" if extra else "")
                    ask_obj = data.get("ask")
                    if isinstance(ask_obj, dict):
                        qs = ask_obj.get("questions") if isinstance(ask_obj.get("questions"), list) else [ask_obj]
                        a_tags = [
                            f"multi={q.get('multi')}/opts={len(q.get('options') or [])}/rec={q.get('recommended')}"
                            for q in qs
                            if isinstance(q, dict)
                        ]
                        if a_tags:
                            txt = f"{txt} [ask: {'; '.join(a_tags)}]"
                    elif isinstance(ask_obj, list) and ask_obj:
                        a_tags = [
                            f"multi={a.get('multi')}/opts={len(a.get('options') or [])}/rec={a.get('recommended')}"
                            for a in ask_obj
                            if isinstance(a, dict)
                        ]
                        if a_tags:
                            txt = f"{txt} [asks: {'; '.join(a_tags)}]"
                else:
                    txt = str(data)
                clean_txt = redact(str(txt)).replace("\n", " ")
                keep_always = (ak == "owner") or is_forced_ev or ("you said in chat:" in clean_txt.lower())
                if ak == "owner":
                    if len(clean_txt) > 2000:
                        clean_txt = clean_txt[:2000] + " [TRUNCATED]"
                    chrono_events.append((True, f"  - [{ev['kind']} by {ak} @ {ts(ev['created_at'])}] {clean_txt}"))
                    owner_cnt += 1
                    if ev["kind"] in ("commented", "comment", "answered", "answer"):
                        emitted_owner_comments += 1
                else:
                    if len(clean_txt) > 650:
                        clean_txt = clean_txt[:400] + " ... " + clean_txt[-250:]
                    if keep_always:
                        chrono_events.append((True, f"  - [{ev['kind']} by {ak} @ {ts(ev['created_at'])}] {clean_txt}"))
                    else:
                        non_owner_indices.append(len(chrono_events))
                        chrono_events.append((False, f"  - [{ev['kind']} by {ak} @ {ts(ev['created_at'])}] {clean_txt}"))
        it_title = redact(str_title(it.get("title")))
        if idx < 80 or owner_cnt > 0 or it["status"] != "done":
            item_md.append(
                f"## Item #{it['number']} [{it['status']}] {it_title} "
                f"(created {it['created_utc']}, closed {it['closed_utc']}, events={len(it['events'])}, owner_events={owner_cnt})"
            )
            if it.get("done_means"):
                dm_clean = redact(str(it["done_means"])).replace("\n", " ")[:600]
                item_md.append(f"- done_means: {dm_clean}")
            if it.get("close_note"):
                item_md.append(f"- close_note: {redact(str(it['close_note']))}")
            keep_non_owner = (
                set(non_owner_indices)
                if len(non_owner_indices) <= 6
                else set(non_owner_indices[:3] + non_owner_indices[-3:])
            )
            skipped = 0
            for e_idx, (is_own, line_txt) in enumerate(chrono_events):
                if is_own or e_idx in keep_non_owner:
                    if skipped:
                        item_md.append(f"  - ... ({skipped} middle non-owner events in items.json)")
                        skipped = 0
                    item_md.append(line_txt)
                else:
                    skipped += 1
            if skipped:
                item_md.append(f"  - ... ({skipped} middle non-owner events in items.json)")
            item_md.append("")
        else:
            older_routine.append(
                f"- #{it['number']} [{it['status']}] {it_title} "
                f"({it['created_utc']} -> {it['closed_utc']}, events={len(it['events'])})"
            )

    if older_routine:
        item_md.append(f"## Older Routine Done Items Without Owner Events ({len(older_routine)} items)")
        item_md.extend(older_routine)

    assert emitted_owner_comments == raw_owner_comments, f"Owner comment parity mismatch: {emitted_owner_comments} != {raw_owner_comments}"
    atomic_write_text(os.path.join(out_dir, "items_summary.md"), redact("\n".join(item_md) + "\n"))

    # 3. Bot work
    db_work = os.path.join(orca_data_dir, "bot-work.sqlite")
    works = []
    close_reasons = Counter()
    dispatch_ids = set()
    conn_work = None
    try:
        conn_work = ro_conn(db_work)
        works = [dict(r) for r in conn_work.execute("SELECT * FROM bot_work WHERE bot_id=? ORDER BY created_at DESC", (BOT_ID,))]
        for w in works:
            w["created_utc"] = ts(w.get("created_at"))
            w["closed_utc"] = ts(w.get("closed_at"))
            close_reasons[w.get("close_reason") or ("open" if not w.get("closed_at") else "closed_no_reason")] += 1
            if w.get("dispatch_id"):
                dispatch_ids.add(w["dispatch_id"])
    except Exception as e:
        rec_err("bot_work_db", e, critical=True)
    finally:
        if conn_work is not None:
            conn_work.close()

    atomic_write_json(
        os.path.join(out_dir, "work.json"),
        redact_j({
            "snapshot_utc": snapshot_utc,
            "count": len(works),
            "close_reasons": dict(close_reasons),
            "records": works,
        }),
    )

    # 4. Look-around (STRICTLY scoped to BOT_ID!)
    if not profile_la_cfg:
        for pstate_db_la in _find_profile_state_dbs(orca_data_dir):
            if not os.path.exists(pstate_db_la):
                continue
            con_ps_la = None
            try:
                con_ps_la = ro_conn(pstate_db_la)
                row_bots = con_ps_la.execute(
                    "SELECT payload FROM profile_state_documents WHERE domain='bots'"
                ).fetchone()
                if row_bots and row_bots["payload"]:
                    ps_bots = json.loads(row_bots["payload"])
                    if isinstance(ps_bots, list):
                        for psb in ps_bots:
                            if isinstance(psb, dict) and psb.get("id") == BOT_ID:
                                if isinstance(psb.get("lookAround"), dict):
                                    profile_la_cfg = dict(psb["lookAround"])
                                break
            except Exception as e_psb:
                rec_err("profile_state_bots", e_psb, critical=False)
            finally:
                if con_ps_la is not None:
                    con_ps_la.close()
            if profile_la_cfg:
                break

    la_path = os.path.join(orca_data_dir, "bot-look-around.json")
    la_session_ids = set()
    tidy_session_ids = set()
    la_scoped = {"snapshot_utc": snapshot_utc, "bot": {}, "other_bots_mentioning_count": 0}
    if profile_la_cfg:
        la_scoped["profile_state_look_around"] = profile_la_cfg
    la_open_other_mentions = []
    if os.path.exists(la_path):
        try:
            with open(la_path, "r", encoding="utf-8") as fh:
                la = json.load(fh)
            bots_map = la.get("bots", {}) if isinstance(la, dict) else {}
            bot_la = bots_map.get(BOT_ID, {})
            la_scoped["bot"] = bot_la
            for run in (bot_la.get("runs") or []):
                if isinstance(run, dict) and run.get("sessionId"):
                    la_session_ids.add(run["sessionId"])
            tidy = bot_la.get("tidyUp") or {}
            for run in (tidy.get("runs") or []):
                if isinstance(run, dict) and run.get("sessionId"):
                    la_session_ids.add(run["sessionId"])
                    tidy_session_ids.add(run["sessionId"])
            other_mentions = []
            for obid, oval in bots_map.items():
                if obid == BOT_ID or not isinstance(oval, dict):
                    continue
                for sg in (oval.get("suggestions") or []):
                    if matches_bot_ref(json.dumps(sg)):
                        other_mentions.append({
                            "botId": obid,
                            "botName": bot_id_to_name.get(obid, obid),
                            "id": sg.get("id"),
                            "title": redact(str_title(sg.get("title"))),
                            "status": sg.get("status"),
                            "createdAt": ts(sg.get("createdAt")),
                            "resolvedAt": ts(sg.get("resolvedAt")),
                        })
            la_scoped["other_bots_mentioning_count"] = len(other_mentions)
            la_scoped["other_bots_mentioning"] = other_mentions[:25]
            la_open_other_mentions = [m for m in other_mentions if m.get("status") == "open"]
        except Exception as e:
            rec_err("look_around", e, critical=False)
    else:
        rec_err("look_around", f"bot-look-around.json not found: {la_path}", critical=False)
    atomic_write_json(os.path.join(out_dir, "look-around.json"), redact_j(la_scoped))

    # 5. Exact session allowlist in agent-session-domain.db + dispatch_contexts from orchestration.db
    db_dom = os.path.join(orca_data_dir, "agent-session-domain.db")
    db_orch = os.path.join(orca_data_dir, "orchestration.db")
    conn_dom = None
    conn_o = None
    try:
        conn_dom = ro_conn(db_dom)
    except Exception as e:
        rec_err("agent_session_domain_db", e, critical=True)
    try:
        conn_o = ro_conn(db_orch)
    except Exception as e:
        rec_err("orchestration_db", e, critical=True)

    task_ids = [w["task_id"] for w in works if w.get("task_id")]
    worker_sids = set()
    if conn_dom and task_ids:
        recent_tids = list(dict.fromkeys(task_ids))[:80]
        for tid in recent_tids:
            try:
                for r in conn_dom.execute(
                    "SELECT session_id FROM agent_session_records WHERE record_json LIKE ?",
                    (f"%{tid}%",),
                ):
                    worker_sids.add(r["session_id"])
            except Exception as e:
                rec_err("worker_task_lookup", e, critical=False)

    if conn_o and dispatch_ids:
        dlist_dc = list(dispatch_ids)
        for chunk_i in range(0, len(dlist_dc), 200):
            ch = dlist_dc[chunk_i:chunk_i + 200]
            placeholders = ",".join(["?"] * len(ch))
            q = (
                f"SELECT assignee_orca_session_id FROM dispatch_contexts "
                f"WHERE id IN ({placeholders}) AND assignee_orca_session_id IS NOT NULL"
            )
            try:
                for r in conn_o.execute(q, ch):
                    if r["assignee_orca_session_id"]:
                        worker_sids.add(r["assignee_orca_session_id"])
            except Exception as e:
                rec_err("dispatch_worker_lookup", e, critical=False)

    allow_sids = set(chat_ids) | set(la_session_ids) | set(auto_session_ids)
    workspace_ids = set()
    if conn_dom:
        try:
            for r in conn_dom.execute(
                "SELECT session_id FROM agent_session_records WHERE json_extract(record_json, '$.launchDirectory') = ?",
                (bot_home,),
            ):
                allow_sids.add(r["session_id"])

            if allow_sids:
                slist = list(allow_sids)
                for chunk_i in range(0, len(slist), 200):
                    ch = slist[chunk_i:chunk_i + 200]
                    placeholders = ",".join(["?"] * len(ch))
                    q = (
                        f"SELECT session_id, json_extract(record_json, '$.location.workspaceId') AS wid, "
                        f"json_extract(record_json, '$.launchDirectory') AS ld "
                        f"FROM agent_session_records WHERE session_id IN ({placeholders})"
                    )
                    for r in conn_dom.execute(q, ch):
                        if r["wid"] and (r["ld"] == bot_home or r["ld"] is None):
                            workspace_ids.add(r["wid"])

            for wid in workspace_ids:
                for r in conn_dom.execute(
                    "SELECT session_id, json_extract(record_json, '$.launchDirectory') AS ld "
                    "FROM agent_session_records WHERE json_extract(record_json, '$.location.workspaceId') = ?",
                    (wid,),
                ):
                    ld = r["ld"]
                    if ld is None or ld == bot_home:
                        allow_sids.add(r["session_id"])
        except Exception as e:
            rec_err("allow_sids_build", e, critical=False)

    allow_sids -= worker_sids

    # 5b. Extract ALL dispatch_contexts (including failed/retry/terminal workers!) BEFORE building session_summaries & chat_stats
    orch_dispatches_summary = {
        "total": 0,
        "terminal_workers": 0,
        "statuses": {},
        "term_ownership": {},
        "term_release": {},
        "term_retained": {},
        "resume_transcripts_count": 0,
        "resume_transcripts": [],
    }
    if conn_o:
        try:
            dc_rows = {}
            if allow_sids:
                alist = list(allow_sids)
                for chunk_i in range(0, len(alist), 200):
                    ch = alist[chunk_i:chunk_i + 200]
                    placeholders = ",".join(["?"] * len(ch))
                    q = (
                        f"SELECT id, assignee_handle, assignee_orca_session_id, status, created_at "
                        f"FROM dispatch_contexts WHERE creator_orca_session_id IN ({placeholders})"
                    )
                    for r in conn_o.execute(q, ch):
                        dc_rows[r["id"]] = dict(r)
            for r in conn_o.execute(
                "SELECT id, assignee_handle, assignee_orca_session_id, status, created_at "
                "FROM dispatch_contexts WHERE creator_handle LIKE ?",
                (f"%{BOT_ID}%",),
            ):
                dc_rows[r["id"]] = dict(r)
            if dispatch_ids:
                dlist_all = list(dispatch_ids)
                for chunk_i in range(0, len(dlist_all), 200):
                    ch = dlist_all[chunk_i:chunk_i + 200]
                    placeholders = ",".join(["?"] * len(ch))
                    q = (
                        f"SELECT id, assignee_handle, assignee_orca_session_id, status, created_at "
                        f"FROM dispatch_contexts WHERE id IN ({placeholders})"
                    )
                    for r in conn_o.execute(q, ch):
                        dc_rows[r["id"]] = dict(r)
            if dc_rows:
                dc_statuses = Counter()
                term_cnt = 0
                for dcid, dc in dc_rows.items():
                    dc_statuses[dc.get("status") or "unknown"] += 1
                    ah = str(dc.get("assignee_handle") or "")
                    if ah.startswith("term_") or ah.startswith("terminal:"):
                        term_cnt += 1
                    # Always add assignee_orca_session_id unconditionally so failed/retry workers never leak into coordinator/chat counts
                    if dc.get("assignee_orca_session_id"):
                        worker_sids.add(dc["assignee_orca_session_id"])
                own_cnt, rel_cnt, ret_cnt = Counter(), Counter(), Counter()
                res_paths = []
                dc_id_list = list(dc_rows.keys())
                for chunk_i in range(0, len(dc_id_list), 200):
                    ch = dc_id_list[chunk_i:chunk_i + 200]
                    placeholders = ",".join(["?"] * len(ch))
                    q = (
                        f"SELECT ownership_state, release_state, retained_reason, resume_session "
                        f"FROM worker_terminal_resources "
                        f"WHERE origin_dispatch_id IN ({placeholders}) OR owner_dispatch_id IN ({placeholders})"
                    )
                    for r in conn_o.execute(q, ch + ch):
                        own_cnt[r["ownership_state"] or "none"] += 1
                        rel_cnt[r["release_state"] or "none"] += 1
                        if r["retained_reason"]:
                            ret_cnt[r["retained_reason"]] += 1
                        if r["resume_session"]:
                            try:
                                rs = json.loads(r["resume_session"])
                                tp = ((rs.get("providerSession") or {}).get("transcriptPath")) if isinstance(rs, dict) else None
                                if tp and tp not in res_paths:
                                    res_paths.append(tp)
                            except Exception:
                                pass
                orch_dispatches_summary = {
                    "total": len(dc_rows),
                    "terminal_workers": term_cnt,
                    "statuses": dict(dc_statuses),
                    "term_ownership": dict(own_cnt),
                    "term_release": dict(rel_cnt),
                    "term_retained": dict(ret_cnt),
                    "resume_transcripts_count": len(res_paths),
                    "resume_transcripts": res_paths[:60],
                }
        except Exception as e:
            rec_err("dispatch_contexts", e, critical=False)

    # Subtract ALL resolved worker_sids BEFORE building coordinator session_summaries and chat_stats!
    allow_sids -= worker_sids

    # 6. Orchestration DB summary (with msg_item_* target_item_status enrichment)
    orch_summary = {}
    if conn_o:
        try:
            sent_rows = [
                dict(r)
                for r in conn_o.execute(
                    "SELECT br.message_id, br.from_bot_id, br.to_bot_id, br.purpose, br.created_at, br.awaiting, "
                    "br.record, bro.outcome, m.subject AS msg_subject, m.body AS msg_body, "
                    "(SELECT mr.body FROM messages mr WHERE mr.reply_to=br.message_id ORDER BY mr.created_at DESC LIMIT 1) AS reply_body "
                    "FROM bot_requests br "
                    "LEFT JOIN bot_request_outcomes bro ON br.message_id=bro.message_id "
                    "LEFT JOIN messages m ON br.message_id=m.id "
                    "WHERE br.from_bot_id=? ORDER BY br.created_at DESC",
                    (BOT_ID,),
                )
            ]
            recv_rows = [
                dict(r)
                for r in conn_o.execute(
                    "SELECT br.message_id, br.from_bot_id, br.to_bot_id, br.purpose, br.created_at, br.awaiting, "
                    "br.record, bro.outcome, m.subject AS msg_subject, m.body AS msg_body, "
                    "(SELECT mr.body FROM messages mr WHERE mr.reply_to=br.message_id ORDER BY mr.created_at DESC LIMIT 1) AS reply_body "
                    "FROM bot_requests br "
                    "LEFT JOIN bot_request_outcomes bro ON br.message_id=bro.message_id "
                    "LEFT JOIN messages m ON br.message_id=m.id "
                    "WHERE br.to_bot_id=? ORDER BY br.created_at DESC",
                    (BOT_ID,),
                )
            ]

            def outcome_label(r):
                if r["outcome"]:
                    return r["outcome"]
                if r["purpose"] == "status":
                    return "status_no_reply"
                return "pending"

            def parse_req(r, direction):
                rec_raw = r.get("record") or ""
                try:
                    rd = redact_j(json.loads(rec_raw))
                except Exception:
                    rd = {}
                if not isinstance(rd, dict):
                    rd = {}
                eff_dir = "self" if (r.get("from_bot_id") == BOT_ID and r.get("to_bot_id") == BOT_ID) else direction
                req_body = r.get("msg_body") or rd.get("request") or rd.get("body")
                if not req_body:
                    parts = []
                    for kf in ("item", "askers", "answersRequest", "group"):
                        if rd.get(kf) is not None:
                            parts.append(f"{kf}={rd.get(kf)}")
                    req_body = "; ".join(parts) if parts else redact_maybe_json(rec_raw)
                obj = {
                    "direction": eff_dir,
                    "message_id": r["message_id"],
                    "purpose": r["purpose"],
                    "outcome": outcome_label(r),
                    "created_utc": r.get("created_at"),
                    "fromBotName": rd.get("fromBotName") or rd.get("fromName") or r.get("from_bot_id"),
                    "toBotName": rd.get("toBotName") or rd.get("toName") or r.get("to_bot_id"),
                    "to_bot_id": r.get("to_bot_id"),
                    "subject": redact(str(r.get("msg_subject") or rd.get("subject") or ""))[:160],
                    "request": redact_maybe_json(str(req_body))[:220],
                    "reply_excerpt": redact_maybe_json(str(r.get("reply_body") or ""))[:240],
                }
                target_uid = msg_item_to_uid(r["message_id"])
                if target_uid and target_uid in item_status_by_uid:
                    info = item_status_by_uid[target_uid]
                    obj["target_item_number"] = info["number"]
                    obj["target_item_status"] = info["status"]
                return obj

            unanswered = []
            seen_unans_mids = set()
            for r in recv_rows:
                if outcome_label(r) in ("unanswered", "pending", "dropped") and r["message_id"] not in seen_unans_mids:
                    seen_unans_mids.add(r["message_id"])
                    unanswered.append(parse_req(r, "recv"))
            for r in sent_rows:
                if outcome_label(r) in ("unanswered", "pending", "dropped") and r["message_id"] not in seen_unans_mids:
                    seen_unans_mids.add(r["message_id"])
                    unanswered.append(parse_req(r, "sent"))

            open_reqs = [
                dict(r)
                for r in conn_o.execute(
                    "SELECT obr.from_handle, obr.message_id, br.from_bot_id, br.to_bot_id, br.purpose, br.created_at, br.record "
                    "FROM open_bot_requests obr JOIN bot_requests br ON obr.message_id=br.message_id "
                    "WHERE br.from_bot_id=? OR br.to_bot_id=?",
                    (BOT_ID, BOT_ID),
                )
            ]
            parsed_open = []
            for o in open_reqs:
                rec_raw = o.pop("record", "")
                try:
                    rd = redact_j(json.loads(rec_raw))
                except Exception:
                    rd = {}
                if not isinstance(rd, dict):
                    rd = {}
                o["fromBotName"] = rd.get("fromBotName") or rd.get("fromName")
                o["toBotName"] = rd.get("toBotName") or rd.get("toName")
                o["subject"] = redact(str(rd.get("subject") or ""))[:160]
                raw_open_req = rd.get("request") or rd.get("body") or redact_maybe_json(rec_raw)
                o["request"] = redact_maybe_json(str(raw_open_req))[:240]
                target_uid = msg_item_to_uid(o.get("message_id"))
                if target_uid and target_uid in item_status_by_uid:
                    info = item_status_by_uid[target_uid]
                    o["target_item_number"] = info["number"]
                    o["target_item_status"] = info["status"]
                parsed_open.append(o)

            unread_reports = []
            if dispatch_ids:
                dlist = list(dispatch_ids)
                for chunk_i in range(0, len(dlist), 200):
                    ch = dlist[chunk_i:chunk_i + 200]
                    placeholders = ",".join(["?"] * len(ch))
                    q = f"SELECT dispatch_id, message_id FROM unread_worker_report_dispatches WHERE dispatch_id IN ({placeholders})"
                    unread_reports.extend([dict(r) for r in conn_o.execute(q, ch)])

            prov_fails = []
            all_pf_sids = allow_sids | worker_sids
            if all_pf_sids:
                slist = list(all_pf_sids)
                for chunk_i in range(0, len(slist), 200):
                    ch = slist[chunk_i:chunk_i + 200]
                    placeholders = ",".join(["?"] * len(ch))
                    q = (
                        f"SELECT id, source, settlement, changed_at, entry "
                        f"FROM worker_dock_provider_failures WHERE source IN ({placeholders}) ORDER BY changed_at DESC"
                    )
                    for r in conn_o.execute(q, ch):
                        d = dict(r)
                        d["scope"] = "worker" if d["source"] in worker_sids else "coordinator"
                        raw_entry = d.pop("entry", "")
                        try:
                            ed = redact_j(json.loads(raw_entry))
                            if not isinstance(ed, dict):
                                ed = {}
                            d["title"] = redact(str_title(ed.get("title")))
                            d["state"] = ed.get("state")
                            d["reason"] = redact_maybe_json(str(ed.get("reason") or ed.get("detail") or ed.get("message") or ""))[:200]
                        except Exception:
                            d["reason"] = redact_maybe_json(str(raw_entry or ""))[:200]
                        d["changed_utc"] = ts(d.get("changed_at"))
                        prov_fails.append(d)

            recent_reqs = [parse_req(r, "recv") for r in recv_rows[:5]] + [parse_req(r, "sent") for r in sent_rows[:5]]
            orch_summary = {
                "snapshot_utc": snapshot_utc,
                "sent_requests_total": len(sent_rows),
                "sent_outcomes": dict(Counter(outcome_label(r) for r in sent_rows)),
                "recv_requests_total": len(recv_rows),
                "recv_outcomes": dict(Counter(outcome_label(r) for r in recv_rows)),
                "open_bot_requests_count": len(parsed_open),
                "open_bot_requests": parsed_open[:30],
                "unanswered_or_pending_count": len(unanswered),
                "unanswered_or_pending": unanswered[:30],
                "recent_requests": recent_reqs,
                "unread_worker_reports_count": len(unread_reports),
                "unread_worker_reports": unread_reports[:30],
                "provider_failures_count": len(prov_fails),
                "provider_failures": prov_fails[:30],
                "dispatch_contexts_summary": orch_dispatches_summary,
            }
        except Exception as e:
            rec_err("orchestration_summary", e, critical=False)
    if conn_o is not None:
        conn_o.close()
    atomic_write_json(os.path.join(out_dir, "orchestration_summary.json"), redact_j(orch_summary))

    # 7. Secret-key presence scan on bot_home priority files (secret_candidates already loaded above)
    secret_hits = []
    token_prefix_hits = Counter()

    for rel_item in priority_files:
        fp = os.path.join(bot_home, rel_item["path"])
        if 0 < rel_item["bytes"] < 2_000_000 and os.path.isfile(fp):
            try:
                with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                    content_h = fh.read()
                for cname, cval in secret_candidates:
                    if cval in content_h:
                        secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in bot_home file `{rel_item['path']}`")
                if rel_item["path"] != ".orca/bot-tools.json":
                    scan_token_prefixes_into(content_h, f"bot_home:{rel_item['path']}", token_prefix_hits)
            except Exception as e:
                rec_err("bot_home_scan", f"{rel_item['path']}: {e}", critical=False)

    # 8. Session & journal_items extraction
    sess_rows = []
    has_out_blob = False
    if conn_dom:
        try:
            has_out_blob = any(r["name"] == "output_blob" for r in conn_dom.execute("PRAGMA table_info(journal_items)"))
        except Exception as e:
            rec_err("journal_schema", e, critical=False)
        if allow_sids:
            slist = list(allow_sids)
            for chunk_i in range(0, len(slist), 200):
                ch = slist[chunk_i:chunk_i + 200]
                placeholders = ",".join(["?"] * len(ch))
                q = f"SELECT session_id, adopted_native_id, record_json FROM agent_session_records WHERE session_id IN ({placeholders})"
                try:
                    sess_rows.extend(conn_dom.execute(q, ch).fetchall())
                except Exception as e:
                    rec_err("session_records", e, critical=False)

    ji_cols_coord = "kind, message_role, payload_json, output_blob" if has_out_blob else "kind, message_role, payload_json"
    ji_cols_worker = "kind, payload_json, output_blob" if has_out_blob else "kind, payload_json"

    seen_call_ids = set()
    tool_counts = Counter()
    err_counts = Counter()
    cmd_prefixes = Counter()
    err_signatures = Counter()
    err_sig_examples = {}
    err_sig_sessions = {}
    session_summaries = []
    provider_counts = Counter()
    model_effort_counts = Counter()
    terminal_failures = []
    peak_tokens_overall = 0
    native_ids_agy = set()
    native_ids_codex = set()
    large_outputs = []
    sleep_cmd_counts = Counter()
    wait_cmd_counts = Counter()
    unlinked_chats_interactive = []
    unlinked_chats_auto = []
    la_user_prompts = {}

    for sr in sess_rows:
        sid = sr["session_id"]
        nid = sr["adopted_native_id"]
        try:
            rec = json.loads(sr["record_json"])
        except Exception as e:
            rec_err("session_json", f"{sid}: {e}", critical=False)
            rec = {}
        prov = rec.get("provider", "unknown")
        provider_counts[prov] += 1
        opts = rec.get("options") or {}
        opt_model = opts.get("model") or "default"
        opt_effort = opts.get("effort") or "default"
        model_effort_counts[f"{opt_model}/{opt_effort}"] += 1
        chain_agy = []
        chain_codex = []
        chain_claude = []
        if nid:
            if prov == "antigravity":
                native_ids_agy.add(nid)
                chain_agy.append(nid)
            elif prov == "codex":
                native_ids_codex.add(nid)
                chain_codex.append(nid)
            elif prov == "claude":
                chain_claude.append(nid)
        for link in (rec.get("providerHandleChain") or []):
            h = (link or {}).get("handle") or {}
            if h.get("nativeId") and h.get("provider") != "opencode2":
                native_ids_agy.add(h["nativeId"])
                if h["nativeId"] not in chain_agy:
                    chain_agy.append(h["nativeId"])
            if h.get("threadId"):
                native_ids_codex.add(h["threadId"])
                if h["threadId"] not in chain_codex:
                    chain_codex.append(h["threadId"])
            if h.get("sessionId") and h.get("provider") == "claude":
                if h["sessionId"] not in chain_claude:
                    chain_claude.append(h["sessionId"])
        title = redact(str_title(rec.get("conversationName") or rec.get("providerConversationTitle")))
        upd_raw = rec.get("updatedAt") or 0
        upd_ms = upd_raw if upd_raw > 1e11 else upd_raw * 1000
        in_flight = (now_ms - upd_ms) < 900000 if upd_ms else False
        updated = ts(rec.get("updatedAt"))
        created = ts(rec.get("createdAt"))

        s_tools = 0
        s_errs = 0
        s_turns = 0
        s_peak_tok = 0
        s_err_list = []
        first_user_msg = ""
        first_raw_user_msg = ""
        last_asst_msg = ""
        db_secret_cnt = Counter()

        try:
            jrows = conn_dom.execute(
                f"SELECT {ji_cols_coord} FROM journal_items WHERE session_id=? ORDER BY ordinal ASC",
                (sid,),
            )
        except Exception as e:
            rec_err("journal_items", f"{sid}: {e}", critical=False)
            jrows = []

        for jr in jrows:
            pj = jr["payload_json"] or ""
            for cname, cval in secret_candidates:
                if cval in pj:
                    db_secret_cnt[cname] += 1
            scan_token_prefixes_into(pj, f"journal:{short_sid(sid)}", token_prefix_hits)
            blob_txt = ""
            if has_out_blob and jr["output_blob"]:
                blob_txt = decompress_output_blob(jr["output_blob"], errors_list=collection_errors, zstd_bin=zbin)
                if blob_txt:
                    for cname, cval in secret_candidates:
                        if cval in blob_txt:
                            db_secret_cnt[cname] += 1
                    scan_token_prefixes_into(blob_txt, f"output_blob:{short_sid(sid)}", token_prefix_hits)

            k = jr["kind"]
            if k == "message":
                role = jr["message_role"]
                if role == "user":
                    txt = redact(extract_msg_text(pj))
                    if txt and not first_raw_user_msg:
                        first_raw_user_msg = txt.replace("\n", " ")[:500]
                    if txt and not first_user_msg and not txt.startswith("[Orca:"):
                        first_user_msg = txt.replace("\n", " ")[:220]
                elif role == "assistant":
                    txt = redact(extract_msg_text(pj))
                    if txt:
                        last_asst_msg = txt.replace("\n", " ")[:220]
                        if "failed to construct executor" in txt.lower() or txt.startswith("⚠"):
                            terminal_failures.append((
                                updated or "unknown",
                                short_sid(sid),
                                redact(title)[:40],
                                "assistant_error",
                                txt.replace("\n", " ")[:180],
                            ))
            elif k == "tool-call":
                try:
                    p = json.loads(pj)
                    b = p.get("body") or {}
                except Exception:
                    continue
                cid = b.get("callId") or p.get("itemId")
                if cid and cid in seen_call_ids:
                    continue
                if cid:
                    seen_call_ids.add(cid)
                tname = b.get("name", "unknown")
                tool_counts[tname] += 1
                s_tools += 1
                inp = b.get("input") or {}
                if not isinstance(inp, dict):
                    inp = {}
                inp_redacted = redact_j(inp)
                cmd = inp.get("command") or inp.get("CommandLine") or ""
                cmd_redacted = inp_redacted.get("command") or inp_redacted.get("CommandLine") or ""
                target_redacted = (
                    cmd_redacted
                    or inp_redacted.get("Path")
                    or inp_redacted.get("file_path")
                    or inp_redacted.get("path")
                    or inp_redacted.get("AbsolutePath")
                    or inp_redacted.get("Query")
                    or (json.dumps(inp_redacted)[:110] if inp_redacted else "")
                )
                target_redacted = redact(str(target_redacted))
                if tname in ("wait", "codex:wait"):
                    wait_cmd_counts[short_sid(sid)] += 1
                if isinstance(cmd, str) and cmd.strip():
                    cs = cmd.strip()
                    cs_red = str(cmd_redacted).strip() or redact(cs)
                    cs_unwrapped = re.sub(r"^/bin/(?:z|ba)?sh\s+-l?c\s+['\"]?", "", cs_red)
                    cs_unwrapped = re.sub(r"^(?:export\s+[A-Za-z_][A-Za-z0-9_]*=[^;\s]+\s*;?\s*)+", "", cs_unwrapped).strip()
                    cmd_prefixes[redact(" ".join((cs_unwrapped or cs_red).split()[:2]))[:40]] += 1
                    if SLEEP_RE.search(cs):
                        sleep_cmd_counts[short_sid(sid)] += 1
                out = b.get("output")
                blen = out.get("byteLength", 0) if isinstance(out, dict) else (len(out) if isinstance(out, str) else 0)
                if blen and blen > 10000:
                    large_outputs.append((blen, short_sid(sid), tname, target_redacted.replace("\n", " ")[:110]))
                ec = b.get("exitCode")
                st = b.get("state")
                err = b.get("error")
                if (ec is not None and ec != 0) or st in ("failed", "error", "denied") or err:
                    s_errs += 1
                    err_counts[f"{tname}:{st or ec}"] += 1
                    raw_out_head = (
                        (out.get("head") or "")
                        if isinstance(out, dict)
                        else (out if isinstance(out, str) else "")
                    )
                    out_head = redact_maybe_json(raw_out_head)[:400]
                    if not err and not out_head.strip():
                        err_txt = clean_err_text(redact_maybe_json(blob_txt)[-500:]) if blob_txt.strip() else f"<empty head; stored {blen} bytes>"
                    else:
                        err_txt = clean_err_text(redact_maybe_json(str(err)) if err else out_head)
                    t_clean_str = target_redacted.replace("\n", " ")[:95]
                    msg = redact(f"{tname} (state={st}, exit={ec}) target={t_clean_str} err={err_txt}")
                    s_err_list.append(msg)
                    sig = redact(norm_sig(tname, err_txt if not err_txt.startswith("<empty head") else target_redacted, target_redacted))
                    err_signatures[sig] += 1
                    err_sig_sessions.setdefault(sig, Counter())[short_sid(sid)] += 1
                    if sig not in err_sig_examples or (updated or "") > err_sig_examples[sig][0]:
                        err_sig_examples[sig] = (updated or "", short_sid(sid), redact(title)[:35], msg)
            elif k == "status":
                try:
                    p = json.loads(pj)
                    iid = str(p.get("itemId") or "")
                    b = p.get("body") or {}
                    st_txt = str(b.get("text") or "")
                    pres = str(b.get("presentation") or "")
                    if is_terminal_failure_status(iid, pres, st_txt):
                        ts_st = ts(p.get("observedAt") or p.get("createdAt") or p.get("timestamp")) or (updated or "unknown")
                        terminal_failures.append((
                            ts_st,
                            short_sid(sid),
                            redact(title)[:40],
                            redact(iid)[:45],
                            redact(st_txt).replace("\n", " ")[:180],
                        ))
                except Exception:
                    pass
            elif k == "turn":
                s_turns += 1
                try:
                    p = json.loads(pj)
                    used = (((p.get("body") or {}).get("contextUsage") or {}).get("used") or {})
                    usage = used.get("usage") or {}
                    tok = used.get("usedTokens") or (
                        (usage.get("inputTokens") or 0) + (usage.get("cacheReadInputTokens") or 0)
                    )
                    if tok > s_peak_tok:
                        s_peak_tok = tok
                    if tok > peak_tokens_overall:
                        peak_tokens_overall = tok
                except Exception:
                    pass

        for cname, cnt in db_secret_cnt.items():
            secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` found in {cnt} `journal_items` rows of session `{sid}`")

        session_summaries.append({
            "session_id": sid,
            "native_id": nid,
            "chain_agy": chain_agy,
            "chain_codex": chain_codex,
            "chain_claude": chain_claude,
            "provider": prov,
            "permissionMode": rec.get("permissionMode") or opts.get("permissionMode"),
            "title": title,
            "created": created,
            "updated": updated,
            "in_flight": in_flight,
            "turns": s_turns,
            "tools": s_tools,
            "errors": s_errs,
            "peak_tokens": s_peak_tok,
            "sample_errors": s_err_list[:4],
        })

        if title.strip().lower() == "look around" or first_user_msg.startswith("Look around:"):
            la_session_ids.add(sid)
        if sid in la_session_ids and sid not in tidy_session_ids and first_raw_user_msg:
            la_user_prompts[sid] = first_raw_user_msg[:500]

        if (
            sid not in chats_with_items
            and sid not in tidy_session_ids
            and sid not in la_session_ids
            and not title.lower().startswith("tidy-up")
            and s_turns > 0
        ):
            tl = title.strip().lower()
            is_home = sid in home_chat_ids or tl == "home"
            is_auto = (not is_home) and (
                sid in auto_session_ids
                or last_asst_msg.strip() == "NO_REPLY"
                or first_user_msg.startswith("Scheduled automation")
                or first_user_msg.startswith("[Automation")
                or tl.startswith("automation:")
                or any(tl.startswith(an) for an in owned_auto_names if an)
            )
            uc_obj = {
                "session_id": sid,
                "updated": updated or "",
                "in_flight": in_flight,
                "turns": s_turns,
                "title": ("[HOME] " + title[:83]) if is_home else title[:90],
                "first_user": first_user_msg,
                "last_asst": last_asst_msg,
            }
            if is_auto:
                unlinked_chats_auto.append(uc_obj)
            else:
                unlinked_chats_interactive.append(uc_obj)

    session_summaries.sort(key=lambda x: x["updated"] or "", reverse=True)
    unlinked_chats_interactive.sort(key=lambda x: x["updated"], reverse=True)
    unlinked_chats_auto.sort(key=lambda x: x["updated"], reverse=True)
    large_outputs.sort(reverse=True)
    terminal_failures.sort(reverse=True)

    # 8b. Compute chat_stats (now that worker_sids is complete!) & extract worker sessions
    for ch in chats_list:
        if not isinstance(ch, dict):
            continue
        cid = ch.get("id")
        if cid and cid in worker_sids:
            chat_stats["worker_chats_excluded"] += 1
            continue
        chat_stats["total"] += 1
        if ch.get("closed") or ch.get("closedAt"):
            chat_stats["closed"] += 1
        else:
            chat_stats["open"] += 1
        if (
            ch.get("isHome")
            or ch.get("home")
            or ch.get("kind") == "home"
            or str_title(ch.get("title")).lower() == "home"
        ):
            chat_stats["home"] += 1
        elif cid and cid.startswith("bot-group-member-"):
            chat_stats["group"] += 1
        else:
            chat_stats["direct_1to1"] += 1
        if not ch.get("lastAsked") and not ch.get("lastSaid"):
            chat_stats["zero_turn"] += 1

    worker_summaries = []
    w_tools_total = w_errs_total = w_sleeps_total = w_waits_total = w_large_total = w_peak_tok = 0
    w_err_sigs = Counter()
    w_err_sig_sessions = {}
    w_err_examples = {}
    w_native_agy = set()
    w_native_codex = set()
    if conn_dom and worker_sids:
        wrows = []
        wlist = list(worker_sids)
        for chunk_i in range(0, len(wlist), 200):
            ch = wlist[chunk_i:chunk_i + 200]
            placeholders = ",".join(["?"] * len(ch))
            q = f"SELECT session_id, adopted_native_id, record_json FROM agent_session_records WHERE session_id IN ({placeholders})"
            try:
                wrows.extend(conn_dom.execute(q, ch).fetchall())
            except Exception as e:
                rec_err("worker_records", e, critical=False)
        w_seen = set()
        for wr in wrows:
            wsid = wr["session_id"]
            wnid = wr["adopted_native_id"]
            try:
                wrec = json.loads(wr["record_json"])
            except Exception as e:
                rec_err("worker_json", f"{wsid}: {e}", critical=False)
                wrec = {}
            wprov = wrec.get("provider", "unknown")
            wopts = wrec.get("options") or {}
            wmodel = wopts.get("model") or "default"
            weffort = wopts.get("effort") or wopts.get("reasoningEffort") or "default"
            w_chain_agy = []
            w_chain_codex = []
            w_chain_claude = []
            if wnid:
                if wprov == "antigravity":
                    w_native_agy.add(wnid)
                    w_chain_agy.append(wnid)
                elif wprov == "codex":
                    w_native_codex.add(wnid)
                    w_chain_codex.append(wnid)
                elif wprov == "claude":
                    w_chain_claude.append(wnid)
            for link in (wrec.get("providerHandleChain") or []):
                h = (link or {}).get("handle") or {}
                if h.get("nativeId") and h.get("provider") != "opencode2":
                    w_native_agy.add(h["nativeId"])
                    if h["nativeId"] not in w_chain_agy:
                        w_chain_agy.append(h["nativeId"])
                if h.get("threadId"):
                    w_native_codex.add(h["threadId"])
                    if h["threadId"] not in w_chain_codex:
                        w_chain_codex.append(h["threadId"])
                if h.get("sessionId") and h.get("provider") == "claude":
                    if h["sessionId"] not in w_chain_claude:
                        w_chain_claude.append(h["sessionId"])
            wtitle = redact(str_title(wrec.get("conversationName") or wrec.get("providerConversationTitle")))
            wupd = ts(wrec.get("updatedAt"))
            wt = we = wsl = wwt = wlg = wpt = 0
            try:
                wjrows = conn_dom.execute(f"SELECT {ji_cols_worker} FROM journal_items WHERE session_id=?", (wsid,))
            except Exception as e:
                rec_err("worker_journal", f"{wsid}: {e}", critical=False)
                wjrows = []
            for jr in wjrows:
                pj = jr["payload_json"] or ""
                for cname, cval in secret_candidates:
                    if cval in pj:
                        secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in WORKER session `{wsid}`")
                        break
                scan_token_prefixes_into(pj, f"worker_journal:{short_sid(wsid)}", token_prefix_hits)
                wblob_txt = ""
                if has_out_blob and jr["output_blob"]:
                    wblob_txt = decompress_output_blob(jr["output_blob"], errors_list=collection_errors, zstd_bin=zbin)
                    if wblob_txt:
                        for cname, cval in secret_candidates:
                            if cval in wblob_txt:
                                secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in WORKER output_blob `{wsid}`")
                                break
                        scan_token_prefixes_into(wblob_txt, f"worker_blob:{short_sid(wsid)}", token_prefix_hits)
                k = jr["kind"]
                if k == "tool-call":
                    try:
                        p = json.loads(pj)
                        b = p.get("body") or {}
                    except Exception:
                        continue
                    cid = b.get("callId") or p.get("itemId")
                    if cid and cid in w_seen:
                        continue
                    if cid:
                        w_seen.add(cid)
                    wt += 1
                    tname = b.get("name", "unknown")
                    inp = b.get("input") or {}
                    if not isinstance(inp, dict):
                        inp = {}
                    cmd = inp.get("command") or inp.get("CommandLine") or ""
                    if tname in ("wait", "codex:wait"):
                        wwt += 1
                    if isinstance(cmd, str) and SLEEP_RE.search(cmd):
                        wsl += 1
                    out = b.get("output")
                    blen = out.get("byteLength", 0) if isinstance(out, dict) else (len(out) if isinstance(out, str) else 0)
                    if blen and blen > 10000:
                        wlg += 1
                    ec, st, err = b.get("exitCode"), b.get("state"), b.get("error")
                    if (ec is not None and ec != 0) or st in ("failed", "error", "denied") or err:
                        we += 1
                        raw_out_head = (
                            (out.get("head") or "")
                            if isinstance(out, dict)
                            else (out if isinstance(out, str) else "")
                        )
                        out_head = redact_maybe_json(raw_out_head)[:400]
                        et = clean_err_text(redact_maybe_json(str(err)) if err else out_head)
                        if not et and wblob_txt.strip():
                            et = clean_err_text(redact_maybe_json(wblob_txt)[-500:])
                        if not et and blen:
                            et = f"<empty head; stored {blen} bytes>"
                        cmd_redacted = redact(str(cmd))
                        cmd_unwrapped = re.sub(r'^/bin/(?:z|ba)?sh\s+-[a-z]*c\s+["\']?', "", cmd_redacted.strip())
                        sig_src = cmd_unwrapped[:80] if (not et or et.startswith("<empty head")) else et
                        sig = redact(norm_sig(tname, sig_src, cmd_unwrapped[:80]))
                        w_err_sigs[sig] += 1
                        w_err_sig_sessions.setdefault(sig, Counter())[short_sid(wsid)] += 1
                        if sig not in w_err_examples:
                            w_err_examples[sig] = redact(f"{tname} exit={ec} cmd={cmd_redacted[:80]} err={et}")
                elif k == "turn":
                    try:
                        p = json.loads(pj)
                        used = (((p.get("body") or {}).get("contextUsage") or {}).get("used") or {})
                        usage = used.get("usage") or {}
                        tok = used.get("usedTokens") or (
                            (usage.get("inputTokens") or 0) + (usage.get("cacheReadInputTokens") or 0)
                        )
                        if tok > wpt:
                            wpt = tok
                    except Exception:
                        pass
            w_tools_total += wt
            w_errs_total += we
            w_sleeps_total += wsl
            w_waits_total += wwt
            w_large_total += wlg
            if wpt > w_peak_tok:
                w_peak_tok = wpt
            w_in_home = (wrec.get("launchDirectory") == bot_home) or (
                (wrec.get("location") or {}).get("workspaceId") in workspace_ids
            )
            worker_summaries.append({
                "session_id": wsid,
                "native_id": wnid,
                "provider": wprov,
                "model": wmodel,
                "effort": weffort,
                "chain_agy": w_chain_agy,
                "chain_codex": w_chain_codex,
                "chain_claude": w_chain_claude,
                "updated": wupd,
                "tools": wt,
                "errs": we,
                "sleeps": wsl,
                "waits": wwt,
                "large": wlg,
                "peak_tok": wpt,
                "worker_in_bot_home_workspace": w_in_home,
                "title": wtitle[:75],
            })
        worker_summaries.sort(key=lambda x: x["updated"] or "", reverse=True)

    if conn_dom is not None:
        conn_dom.close()

    # Count worker brain scratch files
    w_scratch_files = w_scratch_py = 0
    w_scratch_largest = []
    if w_native_agy:
        for pat in [
            os.path.join(orca_data_dir, "agy-sessions", "*", "brain", "*", "scratch"),
            os.path.expanduser("~/.gemini/antigravity-cli/brain/*/scratch"),
        ]:
            for sdir in glob.glob(pat):
                parts = sdir.split(os.sep)
                try:
                    conv_id = parts[parts.index("brain") + 1]
                    if conv_id in w_native_agy:
                        for sr_root, _, sfs in os.walk(sdir):
                            for sf in sfs:
                                fp = os.path.join(sr_root, sf)
                                w_scratch_files += 1
                                if sf.endswith(".py"):
                                    w_scratch_py += 1
                                try:
                                    w_scratch_largest.append((os.path.getsize(fp), conv_id[:8], sf))
                                except OSError:
                                    pass
                except Exception:
                    pass
        w_scratch_largest.sort(reverse=True)

    # 9. Native Claude JSONLs (streaming, no size cap, secret + token-prefix scan!)
    claude_proj = os.path.join(claude_projects_dir, claude_project_slug(real_bot_home))
    claude_files = sorted(glob.glob(os.path.join(claude_proj, "*.jsonl")), key=os.path.getmtime, reverse=True) if os.path.isdir(claude_proj) else []
    claude_sub_files = sorted(glob.glob(os.path.join(claude_proj, "*", "subagents", "*.jsonl")), key=os.path.getmtime, reverse=True) if os.path.isdir(claude_proj) else []
    claude_total_mb = round(sum(os.path.getsize(f) for f in claude_files) / (1024 * 1024), 2) if claude_files else 0
    claude_sub_mb = round(sum(os.path.getsize(f) for f in claude_sub_files) / (1024 * 1024), 2) if claude_sub_files else 0
    claude_by_id = {os.path.basename(f)[:-6]: (f, round(os.path.getsize(f) / (1024 * 1024), 2)) for f in claude_files}

    def scan_claude_files(flist, track_img_top=False):
        u_calls = u_errs = hook_den = 0
        seen_c_ids, seen_c_res = set(), set()
        id_to_tool = {}
        hook_by_tool = Counter()
        img_stats = []
        top_set = set(sorted(flist, key=os.path.getsize, reverse=True)[:5]) if track_img_top else set()
        for cf in flist:
            img_cnt = img_bytes = 0
            bn = os.path.basename(cf)
            for lno, line in iter_jsonl_lines(cf, errors_list=collection_errors, section="claude_logs", zstd_bin=zbin):
                for cname, cval in secret_candidates:
                    if cval in line:
                        secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in Claude transcript `{cf}` line {lno}")
                scan_token_prefixes_into(line, f"claude:{bn}", token_prefix_hits)
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                t = obj.get("type")
                content = (obj.get("message") or {}).get("content")
                if not isinstance(content, list):
                    continue
                if t == "assistant":
                    for b in content:
                        if isinstance(b, dict) and b.get("type") == "tool_use":
                            tid = b.get("id")
                            if tid:
                                id_to_tool[tid] = b.get("name", "unknown")
                                if tid not in seen_c_ids:
                                    seen_c_ids.add(tid)
                                    u_calls += 1
                elif t == "user":
                    for b in content:
                        if not isinstance(b, dict):
                            continue
                        if cf in top_set and b.get("type") == "image":
                            img_cnt += 1
                            img_bytes += len((b.get("source") or {}).get("data") or "")
                        if b.get("type") == "tool_result":
                            if b.get("is_error"):
                                tid = b.get("tool_use_id")
                                if tid and tid not in seen_c_res:
                                    seen_c_res.add(tid)
                                    u_errs += 1
                                    if HOOK_RE.search(str(b.get("content") or "")):
                                        hook_den += 1
                                        hook_by_tool[id_to_tool.get(tid, "unknown")] += 1
                            if cf in top_set and isinstance(b.get("content"), list):
                                for sb in b["content"]:
                                    if isinstance(sb, dict) and sb.get("type") == "image":
                                        img_cnt += 1
                                        img_bytes += len((sb.get("source") or {}).get("data") or "")
            if img_cnt:
                img_stats.append((bn, img_cnt, round(img_bytes / (1024 * 1024), 2)))
        return u_calls, u_errs, hook_den, dict(hook_by_tool.most_common(10)), img_stats

    claude_unique_calls, claude_unique_errs, claude_hook_denials, claude_hook_by_tool, claude_img_stats = scan_claude_files(
        claude_files, track_img_top=True
    )
    claude_sub_calls, claude_sub_errs, claude_sub_hooks, claude_sub_hook_by_tool, _ = scan_claude_files(
        claude_sub_files, track_img_top=False
    )

    # 10. Native Agy & Codex transcripts (STREAMING, NO 20 MB CAP, + .jsonl.zst!)
    agy_by_nid = {}
    brain_scratch_files = 0
    brain_scratch_py = 0
    brain_scratch_total_bytes = 0
    brain_scratch_py_paths = []
    if native_ids_agy:
        for pat in agy_roots:
            for p in glob.glob(pat):
                parts = p.split(os.sep)
                try:
                    b_idx = parts.index("brain")
                    conv_id = parts[b_idx + 1]
                    if conv_id in native_ids_agy and conv_id not in agy_by_nid:
                        agy_by_nid[conv_id] = (p, round(os.path.getsize(p) / 1024, 1))
                        sdir = os.path.join(os.sep.join(parts[:b_idx + 2]), "scratch")
                        if os.path.isdir(sdir):
                            for s_root, _, sfs in os.walk(sdir):
                                in_dep = any(d in s_root.split(os.sep) for d in ("node_modules", ".git", ".venv", "__pycache__"))
                                brain_scratch_files += len(sfs)
                                for x in sfs:
                                    try:
                                        brain_scratch_total_bytes += os.path.getsize(os.path.join(s_root, x))
                                    except OSError:
                                        pass
                                    if not in_dep and x.endswith(".py"):
                                        brain_scratch_py += 1
                                        if len(brain_scratch_py_paths) < 30:
                                            brain_scratch_py_paths.append(os.path.join(s_root, x))
                        # Stream transcript.jsonl (no size cap) for secrets and token prefixes
                        hits_here = {}
                        for lno, line in iter_jsonl_lines(p, errors_list=collection_errors, section="agy_logs", zstd_bin=zbin):
                            if secret_candidates:
                                for cname, cval in secret_candidates:
                                    if cval in line:
                                        hits_here.setdefault(cname, []).append(lno)
                            scan_token_prefixes_into(line, f"agy:{conv_id[:8]}", token_prefix_hits)
                        for cname, lnos in hits_here.items():
                            secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in Agy transcript `{p}` lines {lnos[:10]}")
                except Exception as e:
                    rec_err("agy_logs", f"{p}: {e}", critical=False)

    w_agy_by_nid = {}
    if w_native_agy:
        for pat in agy_roots:
            for p in glob.glob(pat):
                parts = p.split(os.sep)
                try:
                    conv_id = parts[parts.index("brain") + 1]
                    if conv_id in w_native_agy and conv_id not in w_agy_by_nid:
                        w_agy_by_nid[conv_id] = (p, round(os.path.getsize(p) / 1024, 1))
                        if conv_id not in agy_by_nid:
                            hits_here = {}
                            for lno, line in iter_jsonl_lines(p, errors_list=collection_errors, section="worker_agy_logs", zstd_bin=zbin):
                                if secret_candidates:
                                    for cname, cval in secret_candidates:
                                        if cval in line:
                                            hits_here.setdefault(cname, []).append(lno)
                                scan_token_prefixes_into(line, f"worker_agy:{conv_id[:8]}", token_prefix_hits)
                            for cname, lnos in hits_here.items():
                                secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in WORKER Agy transcript `{p}` lines {lnos[:10]}")
                except Exception as e:
                    rec_err("worker_agy_logs", f"{p}: {e}", critical=False)

    w_claude_by_id = {}
    w_claude_nids = set()
    for ws in worker_summaries:
        if ws.get("provider") == "claude" and ws.get("native_id"):
            w_claude_nids.add(ws["native_id"])
        for cid in ws.get("chain_claude", []):
            if cid:
                w_claude_nids.add(cid)
    scanned_claude_paths = {os.path.abspath(f) for f in claude_files}
    if w_claude_nids:
        for cp in glob.glob(os.path.join(claude_projects_dir, "*", "*.jsonl")):
            bn = os.path.basename(cp)[:-6]
            if bn in w_claude_nids and bn not in w_claude_by_id:
                try:
                    w_claude_by_id[bn] = (cp, ts(os.path.getmtime(cp)))
                    if os.path.abspath(cp) not in scanned_claude_paths:
                        scanned_claude_paths.add(os.path.abspath(cp))
                        hits_here = {}
                        for lno, line in iter_jsonl_lines(cp, errors_list=collection_errors, section="worker_claude_logs", zstd_bin=zbin):
                            if secret_candidates:
                                for cname, cval in secret_candidates:
                                    if cval in line:
                                        hits_here.setdefault(cname, []).append(lno)
                            scan_token_prefixes_into(line, f"worker_claude:{bn[:8]}", token_prefix_hits)
                        for cname, lnos in hits_here.items():
                            secret_hits.append(f"CREDENTIAL MATCH (value redacted): `{cname}` in WORKER Claude transcript `{cp}` lines {lnos[:10]}")
                except Exception as e:
                    rec_err("worker_claude_logs", f"{cp}: {e}", critical=False)

    codex_by_tid = {}
    codex_tokens_by_tid = {}
    all_codex_tids = native_ids_codex | w_native_codex
    if all_codex_tids:
        codex_globs = (
            glob.glob(os.path.join(codex_dir, "sessions", "*", "*", "*", "*.jsonl*"))
            + glob.glob(os.path.join(codex_dir, "archived_sessions", "*.jsonl*"))
        )
        for p in codex_globs:
            bn = os.path.basename(p)
            for tid in all_codex_tids:
                if tid in bn and tid not in codex_by_tid:
                    codex_by_tid[tid] = (p, round(os.path.getsize(p) / 1024, 1))
                    if p.endswith(".jsonl") or p.endswith(".jsonl.zst"):
                        entry = scan_codex_file(
                            p,
                            secret_candidates=secret_candidates,
                            token_prefix_hits=token_prefix_hits,
                            secret_hits=secret_hits,
                            errors_list=collection_errors,
                            zstd_bin=zbin,
                        )
                        if entry:
                            codex_tokens_by_tid[tid] = entry
                    break

    # Save home_inventory.json, collection_health.json & full sessions_map.json
    home_inv_obj["brain_scratch_files"] = brain_scratch_files
    home_inv_obj["brain_scratch_total_bytes"] = brain_scratch_total_bytes
    home_inv_obj["brain_scratch_py_scripts"] = brain_scratch_py
    home_inv_obj["brain_scratch_py_paths"] = brain_scratch_py_paths
    home_inv_obj["collection_errors"] = collection_errors
    atomic_write_json(os.path.join(out_dir, "home_inventory.json"), redact_j(home_inv_obj))

    critical_errors = [e for e in collection_errors if e.get("critical")]
    atomic_write_json(
        os.path.join(out_dir, "collection_health.json"),
        redact_j({
            "snapshot_utc": snapshot_utc,
            "status": "DEGRADED" if collection_errors else "OK",
            "critical_error_count": len(critical_errors),
            "total_error_count": len(collection_errors),
            "collection_errors": collection_errors,
        }),
    )

    smap = {"coordinator": [], "workers": []}
    for s in session_summaries:
        ctoks = [codex_tokens_by_tid[c] for c in s.get("chain_codex", []) if c in codex_tokens_by_tid]
        smap["coordinator"].append({
            "session_id": s["session_id"],
            "provider": s["provider"],
            "permissionMode": s.get("permissionMode"),
            "updated": s["updated"],
            "title": redact(s["title"])[:90],
            "codex_tokens": ctoks[-1] if ctoks else None,
            "agy": [agy_by_nid[c][0] for c in s.get("chain_agy", []) if c in agy_by_nid],
            "codex": [codex_by_tid[c][0] for c in s.get("chain_codex", []) if c in codex_by_tid],
            "claude": [claude_by_id[c][0] for c in s.get("chain_claude", []) if c in claude_by_id],
        })

    for ws in worker_summaries:
        wctoks = [codex_tokens_by_tid[c] for c in ws.get("chain_codex", []) if c in codex_tokens_by_tid]
        wcl = w_claude_by_id.get(ws.get("native_id"))
        wcl_paths = []
        if wcl:
            wcl_paths.append(wcl[0])
        for cid in ws.get("chain_claude", []):
            if cid in w_claude_by_id and w_claude_by_id[cid][0] not in wcl_paths:
                wcl_paths.append(w_claude_by_id[cid][0])
        smap["workers"].append({
            "session_id": ws["session_id"],
            "provider": ws["provider"],
            "model": ws.get("model", "default"),
            "effort": ws.get("effort", "default"),
            "updated": ws["updated"],
            "native_id": ws["native_id"],
            "native_mtime_utc": wcl[1] if wcl else None,
            "codex_tokens": wctoks[-1] if wctoks else None,
            "claude": wcl_paths,
            "agy": [w_agy_by_nid[c][0] for c in ws.get("chain_agy", []) if c in w_agy_by_nid],
            "codex": [codex_by_tid[c][0] for c in ws.get("chain_codex", []) if c in codex_by_tid],
            "worker_in_bot_home_workspace": ws.get("worker_in_bot_home_workspace", False),
            "title": redact(ws["title"]),
        })
    smap["terminal_worker_transcripts"] = orch_dispatches_summary.get("resume_transcripts", [])
    atomic_write_json(os.path.join(out_dir, "sessions_map.json"), redact_j(smap))

    # Compute exact Look-Around error share & duplicate bot name check
    la_only_sids = la_session_ids - tidy_session_ids
    la_coord_tools = sum(s["tools"] for s in session_summaries if s["session_id"] in la_only_sids)
    la_coord_errs = sum(s["errors"] for s in session_summaries if s["session_id"] in la_only_sids)
    tot_coord_errs = sum(err_counts.values())
    la_err_pct = round(100.0 * la_coord_errs / tot_coord_errs, 1) if tot_coord_errs else 0.0
    dup_name_folders = [f for f, nm in fleet_folder_map.items() if nm == BOT_NAME]
    dup_name_warn = f" | **DUPLICATE BOT NAME** `{BOT_NAME}` in folders {dup_name_folders}" if len(dup_name_folders) > 1 else ""

    newest_la_prompt_line = ""
    if la_coord_errs > 0:
        for s in session_summaries:
            if s["session_id"] in la_only_sids and s["session_id"] in la_user_prompts:
                newest_la_prompt_line = f"- Newest Look-Around user prompt (`{short_sid(s['session_id'])}`, <=500c): `{la_user_prompts[s['session_id']][:500]}`"
                break

    # Write transcript_digest.md
    bot_la_cfg = la_scoped.get("bot") or {}
    la_focus = redact(str(profile_la_cfg.get("focus") or bot_la_cfg.get("focus") or "unset"))
    la_every = profile_la_cfg.get("every") or bot_la_cfg.get("every") or bot_la_cfg.get("interval") or "default"
    la_enabled = profile_la_cfg.get("on") if "on" in profile_la_cfg else bot_la_cfg.get("enabled")
    la_armed_at = ts(bot_la_cfg.get("armedAt")) or "unset"
    la_runs_cnt = len(bot_la_cfg.get("runs") or [])
    la_sugg_cnt = len(bot_la_cfg.get("suggestions") or [])
    prefix_summary = ", ".join(f"{pref}@{where}={cnt}" for (pref, where), cnt in token_prefix_hits.most_common(8)) if token_prefix_hits else "0"
    total_sleep_wait = sum(sleep_cmd_counts.values()) + sum(wait_cmd_counts.values())
    combined_poll_by_sid = Counter(sleep_cmd_counts)
    combined_poll_by_sid.update(wait_cmd_counts)
    total_codex_tokens = sum((v.get("total") or 0) for v in codex_tokens_by_tid.values())

    lines = [
        f"# {BOT_NAME} (`{bot_folder}`, `{BOT_AGENT}`) Execution Digest",
        f"- Snapshot UTC: `{snapshot_utc}` (sessions updated <15m ago marked `in-flight`)",
        f"- Collection health: `{'DEGRADED' if collection_errors else 'OK'}` (errors={len(collection_errors)}, critical={len(critical_errors)})",
        f"- Bot ID: `{BOT_ID}`{dup_name_warn} | Fleet `folder->name`: " + ", ".join(f"`{k}`={v}" for k, v in fleet_folder_map.items()),
        f"- Bot Home: `{bot_home}` ({len(priority_files)+len(bulk_files)} files, {round(total_bytes/1024, 1)} KiB) | Brain scratch: {brain_scratch_files} files ({round(brain_scratch_total_bytes/(1024*1024), 1)} MiB; {brain_scratch_py} non-dep `.py`)",
        f"- Chats (`chats.json`): total={chat_stats['total']} (open={chat_stats['open']}, closed={chat_stats['closed']}; home={chat_stats['home']}, group={chat_stats['group']}, direct_1to1={chat_stats['direct_1to1']}, zero_turn={chat_stats['zero_turn']}, worker_chats_excluded={chat_stats['worker_chats_excluded']})",
        f"- Items: {len(items)} ({dict(status_counts)}) | Forced closures: {forced_closures} | Owner comment/answer events: {raw_owner_comments} | Approx item-hours: " + ", ".join(f"{k}={v:.1f}h" for k, v in state_hours.most_common()),
        f"- Worker dispatches: `bot_work`={len(works)} ({dict(close_reasons)}) | `dispatch_contexts`={orch_dispatches_summary.get('total',0)} (term_workers={orch_dispatches_summary.get('terminal_workers',0)}, statuses={orch_dispatches_summary.get('statuses',{})}, term_release={orch_dispatches_summary.get('term_release',{})}, resume_logs={orch_dispatches_summary.get('resume_transcripts_count',0)}) | Matched structured workers={len(worker_summaries)} -> tools={w_tools_total}, errs={w_errs_total}, sleeps={w_sleeps_total}, waits={w_waits_total}, large_out={w_large_total}, peak_tok={w_peak_tok}, scratch={w_scratch_files} ({w_scratch_py} `.py`)",
        f"- Look-Around config: enabled={la_enabled}, armedAt=`{la_armed_at}`, every=`{la_every}`, focus=`{str(la_focus)[:120]}`, runs={la_runs_cnt}, suggestions={la_sugg_cnt}, open_other_bot_mentions={len(la_open_other_mentions)} | LA coordinator errors: **{la_coord_errs}/{tot_coord_errs} ({la_err_pct}%)** across {la_coord_tools} calls",
        f"- Orchestration: sent={orch_summary.get('sent_requests_total',0)} ({orch_summary.get('sent_outcomes',{})}), recv={orch_summary.get('recv_requests_total',0)} ({orch_summary.get('recv_outcomes',{})}), open_requests={orch_summary.get('open_bot_requests_count',0)}, unanswered_or_pending={orch_summary.get('unanswered_or_pending_count',0)}, unread_worker_reports={orch_summary.get('unread_worker_reports_count',0)}, provider_failures={orch_summary.get('provider_failures_count',0)}",
        f"- Matched Coordinator Orca sessions (exact allowlist): {len(session_summaries)} (providers: {dict(provider_counts)} | runtime model/effort: {dict(model_effort_counts.most_common(8))})",
        f"- Deduplicated Coordinator `journal_items` calls: {sum(tool_counts.values())} | Unique failed calls: {sum(err_counts.values())} | Peak turn tokens: {peak_tokens_overall} | Terminal/limit status events: {len(terminal_failures)} | Combined (coord+workers): calls={sum(tool_counts.values())+w_tools_total}, errs={sum(err_counts.values())+w_errs_total}",
        f"- Large tool outputs (>10 KB): {len(large_outputs)} | Polling commands (sleep/wait): {total_sleep_wait} (sleep={sum(sleep_cmd_counts.values())}, wait={sum(wait_cmd_counts.values())}; top sessions: {combined_poll_by_sid.most_common(5)})",
        f"- Native Claude JSONLs: {len(claude_files)} top-level ({claude_total_mb} MB; `type==assistant` calls={claude_unique_calls}, errs={claude_unique_errs}, hook_denials={claude_hook_denials} {claude_hook_by_tool}) + {len(claude_sub_files)} subagents ({claude_sub_mb} MB; calls={claude_sub_calls}, errs={claude_sub_errs}, hook_denials={claude_sub_hooks} {claude_sub_hook_by_tool})" + (f" | Top-5 image base64: {claude_img_stats}" if claude_img_stats else ""),
        f"- Native Agy transcripts matched: {len(agy_by_nid)} files | Native Codex transcripts matched: {len(codex_by_tid)} files (captured total_tokens={total_codex_tokens:,})",
        f"- Automated Secret-Leak Presence Scan (`~/.config/*`, N={len(secret_candidates)} keys; does NOT cover Keychain/MCP stores): **{len(secret_hits)} matches** | Token-prefix regex hits (presence only): `{prefix_summary}`",
    ]
    if newest_la_prompt_line:
        lines.append(newest_la_prompt_line)
    lines.append("")

    if collection_errors:
        lines.append(f"## Collection Errors ({len(collection_errors)} total, {len(critical_errors)} critical)")
        for ce in collection_errors[:20]:
            sev = "CRITICAL" if ce.get("critical") else "WARN"
            lines.append(f"- [{sev}] `{ce['section']}`: {ce['error']}")
        lines.append("")

    if sibling_open_items:
        lines.append(f"## Open Cross-Bot Items Mentioning {BOT_NAME} ({len(sibling_open_items)})")
        for soi in sibling_open_items[:15]:
            lines.append(f"- **#{soi['number']}** [{soi['bot']} | `{soi['status']}`] {soi['title']}")
        lines.append("")

    if la_open_other_mentions:
        lines.append(f"## Open Cross-Bot Look-Around Suggestions Mentioning {BOT_NAME} ({len(la_open_other_mentions)})")
        for om in la_open_other_mentions[:15]:
            lines.append(f"- [{om.get('botName')} | {om.get('createdAt')} | `{om.get('id')}`] {om.get('title')}")
        lines.append("")

    if secret_hits:
        lines.append("## Secret-Leak Presence Alerts (Values Never Logged)")
        for sh in secret_hits[:30]:
            lines.append(f"- {sh}")
        lines.append("")

    if terminal_failures:
        lines.append(f"## Coordinator Terminal / Limit Status Events (`journal_items.kind == 'status'`, {len(terminal_failures)} total; top 15 newest)")
        for ts_st, s_id, ttl, iid, txt in terminal_failures[:15]:
            lines.append(f"- [{ts_st} | `{s_id}` | {ttl}] `{iid}`: {txt}")
        lines.append("")

    if unlinked_chats_interactive or unlinked_chats_auto:
        lines.append(
            f"## Recent Non-Tidy Chats Without Linked Items "
            f"(interactive={len(unlinked_chats_interactive)}, automation/NO_REPLY={len(unlinked_chats_auto)}; top 10 newest interactive)"
        )
        for uc in unlinked_chats_interactive[:10]:
            fl = " [IN-FLIGHT]" if uc["in_flight"] else ""
            lines.append(f"- **{uc['session_id']}** ({uc['updated']}{fl}, turns={uc['turns']}) | title: {uc['title']}")
            if uc["first_user"]:
                lines.append(f"  - first_user: {uc['first_user']}")
            if uc["last_asst"]:
                lines.append(f"  - last_asst: {uc['last_asst']}")
        if unlinked_chats_auto:
            newest3 = "; ".join(f"{u['session_id'][:12]} ({u['updated']}, {u['title'][:35]})" for u in unlinked_chats_auto[:3])
            lines.append(f"- *(Plus {len(unlinked_chats_auto)} automated/NO_REPLY unlinked chats; newest 3: {newest3})*")
        lines.append("")

    lines.append("## Deduplicated Tool Usage (`journal_items`)")
    for k, v in tool_counts.most_common(20):
        lines.append(f"- `{k}`: {v}")

    lines.append("\n## Tool Error Breakdown (`journal_items`)")
    for k, v in err_counts.most_common(20):
        lines.append(f"- `{k}`: {v}")

    if large_outputs:
        lines.append("\n## Top 10 Largest Tool Outputs (>10 KB)")
        for blen, sid, tname, target in large_outputs[:10]:
            lines.append(f"- {round(blen / 1024, 1)} KB | session `{sid}` | `{tname}` | `{target}`")

    lines.append("\n## Top 20 Command Prefixes")
    for k, v in cmd_prefixes.most_common(20):
        lines.append(f"- `{k}`: {v}")

    lines.append("\n## Recent Orca Sessions (cap 3 newest Look-Around; full map in `sessions_map.json`)")
    shown_sids = set()
    la_shown = 0
    s_to_show = []
    for s in session_summaries:
        is_la = s["session_id"] in la_only_sids
        if is_la:
            if la_shown < 3:
                s_to_show.append(s)
                la_shown += 1
        elif len(s_to_show) < 28 or s["errors"] > 0:
            if len(s_to_show) < 40:
                s_to_show.append(s)
    for s in s_to_show:
        if s["session_id"] in shown_sids:
            continue
        shown_sids.add(s["session_id"])
        npaths = []
        for cid in s.get("chain_agy", []):
            if cid in agy_by_nid:
                npaths.append(f"agy=`{agy_by_nid[cid][0]}` ({agy_by_nid[cid][1]} KB)")
        for tid in s.get("chain_codex", []):
            if tid in codex_by_tid:
                ct = codex_tokens_by_tid.get(tid)
                ct_s = f", tot={ct['total']:,}" if (ct and ct.get("total")) else ""
                npaths.append(f"codex=`{codex_by_tid[tid][0]}` ({codex_by_tid[tid][1]} KB{ct_s})")
        for cid in s.get("chain_claude", []):
            if cid in claude_by_id:
                npaths.append(f"claude=`{claude_by_id[cid][0]}` ({claude_by_id[cid][1]} MB)")
        npath = (" | " + "; ".join(npaths)) if npaths else ""
        fl = " [IN-FLIGHT]" if s["in_flight"] else ""
        lines.append(
            f"- **{s['session_id']}** ({s['provider']}, updated {s['updated']}{fl}, turns={s['turns']}, "
            f"tools={s['tools']}, errs={s['errors']}, peak_tok={s['peak_tokens']}){npath} | title: {s['title'][:90]}"
        )
        if s["session_id"] not in la_only_sids:
            for e in s["sample_errors"][:3]:
                lines.append(f"  - ERR: {e}")

    if claude_files:
        lines.append("\n## Native Claude JSONL Paths (recent/largest 15)")
        for f in claude_files[:15]:
            lines.append(f"- `{f}` ({round(os.path.getsize(f) / (1024 * 1024), 2)} MB, {ts(os.path.getmtime(f))})")

    lines.append("\n## Ranked Deduplicated Coordinator Error Signatures (top 35)")
    for sig, cnt in err_signatures.most_common(35):
        mt, sid, ttl, ex = err_sig_examples[sig]
        sc = err_sig_sessions.get(sig, Counter())
        s_break = ", ".join(f"{k}:{v}" for k, v in sc.most_common(5)) + (f" (+{len(sc) - 5} more)" if len(sc) > 5 else "")
        lines.append(f"- **{cnt}x** [{mt} | sessions: {s_break} | {ttl}] {ex}")

    if worker_summaries:
        lines.append(f"\n## Worker Sessions (`bot_work`, {len(worker_summaries)} matched; top 20 newest)")
        for ws in worker_summaries[:20]:
            home_fl = " [BOT_HOME_WORKSPACE]" if ws.get("worker_in_bot_home_workspace") else ""
            wct_parts = []
            for tid in ws.get("chain_codex", []):
                ct = codex_tokens_by_tid.get(tid)
                if ct:
                    m_s = f", models={ct['models']}" if ct.get("models") else ""
                    t_s = f"tot={ct['total']:,}" if ct.get("total") else ""
                    wct_parts.append(f"codex({t_s}{m_s})")
            wct_s = (" | " + ", ".join(wct_parts)) if wct_parts else ""
            lines.append(
                f"- **{short_sid(ws['session_id'])}** ({ws['provider']} {ws.get('model', 'default')}/{ws.get('effort', 'default')}, "
                f"{ws['updated']}{home_fl}, tools={ws['tools']}, errs={ws['errs']}, sleeps={ws['sleeps']}, waits={ws['waits']}, "
                f"large={ws['large']}, peak_tok={ws['peak_tok']}){wct_s} | native=`{ws['native_id']}` | {ws['title']}"
            )
        if w_err_sigs:
            lines.append("\n### Top Worker Error Signatures (top 15)")
            for sig, cnt in w_err_sigs.most_common(15):
                wsc = w_err_sig_sessions.get(sig, Counter())
                ws_break = ", ".join(f"{k}:{v}" for k, v in wsc.most_common(5)) + (f" (+{len(wsc) - 5} more)" if len(wsc) > 5 else "")
                lines.append(f"- **{cnt}x** [sessions: {ws_break}] {w_err_examples[sig]}")
        if w_scratch_largest:
            lines.append("\n### Largest Worker Brain Scratch Files (top 8)")
            for sz, cid, fn in w_scratch_largest[:8]:
                lines.append(f"- {round(sz / (1024 * 1024), 2)} MB | conv `{cid}` | `{fn}`")

    atomic_write_text(os.path.join(out_dir, "transcript_digest.md"), redact("\n".join(lines) + "\n"))

    status_tag = "WARN" if collection_errors else "OK"
    summary_line = (
        f"{status_tag} {BOT_NAME}: items={len(items)} (owner_comments={raw_owner_comments}), "
        f"work={len(works)} (matched_workers={len(worker_summaries)}), sessions={len(session_summaries)}, "
        f"chats={chat_stats['total']} (excluded_workers={chat_stats['worker_chats_excluded']}), "
        f"tools={sum(tool_counts.values())}, errs={sum(err_counts.values())}, "
        f"term_fails={len(terminal_failures)}, secrets={len(secret_hits)}, "
        f"unlinked_int={len(unlinked_chats_interactive)}, unlinked_auto={len(unlinked_chats_auto)}, "
        f"claude={len(claude_files)}, agy={len(agy_by_nid)}, codex={len(codex_by_tid)} "
        f"(codex_tokens={total_codex_tokens:,}), collection_errors={len(collection_errors)} "
        f"(critical={len(critical_errors)})"
    )
    return {
        "exit_code": 2 if critical_errors else 0,
        "summary_line": summary_line,
        "collection_errors": collection_errors,
        "critical_errors": critical_errors,
        "chat_stats": chat_stats,
        "coordinator_sessions": len(session_summaries),
        "worker_sessions": len(worker_summaries),
        "codex_tokens": total_codex_tokens,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Build a read-only audit dossier for an Orca bot (cross-platform, zero-write against Orca DBs)."
    )
    ap.add_argument("bot_folder", help="Bot folder name under ~/.orca/bots/")
    ap.add_argument("out_dir", help="Destination directory for dossier artifacts")
    ap.add_argument("--bots-root", default=None, help="Override bots root directory (default: ~/.orca/bots)")
    ap.add_argument("--orca-data-dir", default=None, help="Override Orca application data directory")
    ap.add_argument("--claude-projects-dir", default=None, help="Override ~/.claude/projects directory")
    ap.add_argument("--codex-dir", default=None, help="Override ~/.codex directory")
    ap.add_argument(
        "--scan-local-config-keys",
        action="store_true",
        help="Opt-in: also read small ~/.config/*/*key* and *token* files to build exact redaction matchers (values are never logged)",
    )
    args = ap.parse_args(argv)
    try:
        res = build_dossier(
            args.bot_folder,
            args.out_dir,
            bots_root=args.bots_root,
            orca_data_dir=args.orca_data_dir,
            claude_projects_dir=args.claude_projects_dir,
            codex_dir=args.codex_dir,
            scan_local_config_keys=args.scan_local_config_keys,
        )
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(res["summary_line"])
    return res["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
