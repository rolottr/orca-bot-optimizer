#!/usr/bin/env python3
"""Deterministic validator for the orca-bot-optimizer package repository.

  validate_bot.py [--root DIR] [--check-git-authors] [--git-ref REF | --git-range BASE..HEAD]
                  [--extra-patterns FILE]
  validate_bot.py --self-test

Checks:
  1. dev.orca.bot-sharing/bot.json strictly matches Orca bot-sharing schemaVersion 1 (all required
     fields including tools/connectors/schedules/eventSuggestions/memory, valid agentHint enum,
     valid avatar union, length limits, no unknown keys, valid skill names matching skills/*/SKILL.md 1:1).
  2. Every skills/*/SKILL.md opens with strict YAML frontmatter containing only `name` (equal to folder
     name) and non-empty `description`, followed by non-empty markdown instructions.
  3. SOUL.md, README.md, LICENSE, and docs/assets/social-preview.jpg exist; SOUL.md and README.md
     reference every declared skill; relative links and #anchors in ALL markdown files resolve.
  4. Orca bot-text safety checks (secret key-value lines, secret shapes, PEM blocks, URL secret query
     parameters, pipe-to-shell, sudo, curl file uploads, hidden/bidi unicode) return 0 flags on package
     files, and secret/privacy scans cover ALL non-binary repository files (including validate_bot.py).
  5. Generic privacy, local-setup, and hardcoded-model leak scan over all text files (optional custom
     private regexes may be loaded from an untracked file via --extra-patterns or
     BOT_VALIDATOR_EXTRA_PRIVACY_PATTERNS without ever embedding private strings in this repo).
  6. Optional --check-git-authors verifies commit identity hygiene (allows GitHub web merge committers
     while rejecting unexpected personal emails).

Exit 0 clean, 1 findings, 2 usage/git error.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

REQUIRED_TOP_KEYS = {
    "schemaVersion", "name", "purpose", "agentHint",
    "skills", "tools", "connectors", "schedules", "eventSuggestions", "memory",
}
OPTIONAL_TOP_KEYS = {"avatar", "setupNote"}
ALLOWED_TOP_KEYS = REQUIRED_TOP_KEYS | OPTIONAL_TOP_KEYS

BOT_AGENTS = {
    "claude", "codex", "antigravity", "grok", "opencode", "omp", "pi", "cursor",
    "hermes", "copilot", "opencode2", "kimi", "kiro", "aug", "goose", "kilo",
    "mimo-code", "gemini", "droid", "qwen-code", "cline", "devin", "codebuddy",
    "dsh", "qoder-cn",
}
BOT_MASCOT_IDS = {
    "A1", "B1", "D1", "E1", "F1", "G1", "H1", "H2", "I1", "J1",
    "K2", "L2", "M1", "N1", "O1", "P3", "Q1", "R3", "S2", "T1",
}
BOT_PACKAGE_CONNECTORS = {"github", "slack", "linear", "google", "composio"}
BOT_PACKAGE_RESULTS = {"chat", "slack-channel", "linear-issue", "none"}
BOT_PACKAGE_EVENT_RESULTS = BOT_PACKAGE_RESULTS | {"thread"}
BOT_EVENT_SOURCES = {"slack", "github", "linear", "gmail", "calendar", "drive"}

ALLOWED_EMAILS = {"85008132+rolottr@users.noreply.github.com", "noreply@github.com"}
ALLOWED_SNIPPETS = {"user@host", "you@example.org", "<your email>"}
EXPECTED_OWNER_IDENTITY = "rolottr <85008132+rolottr@users.noreply.github.com>"
GITHUB_WEB_COMMITTER = "GitHub <noreply@github.com>"

SKILL_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
PART_ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
AVATAR_COLOR_RE = re.compile(r"^#[0-9a-f]{6}$")
AVATAR_OUTFIT_RE = re.compile(r"^[a-z0-9-]{1,40}$")
TOOL_HEADER_RE = re.compile(r"^[A-Za-z0-9-]+$")
CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

HIDDEN_UNICODE_RE = re.compile(
    r"[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f"
    r"\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
SECRET_LINE_RE = re.compile(
    r"\b(passwords?|passwd|passcodes?|pins?|api ?keys?|secrets?|tokens?|private ?keys?|"
    r"cookies?|credentials?|authorization)\b.*?(:|=|\bis\b)\s*\S|\bbearer\s+\S",
    re.I,
)
SECRET_SHAPE_RE = re.compile(
    r"\b(sk-[\w-]{8,}|sk-ant-[\w-]{8,}|xox[abprse]-[\w-]{8,}|xapp-[\w-]{8,}|"
    r"gh[opusr]_[\w]{8,}|github_pat_\w{8,}|glpat-[\w-]{12,}|AKIA[0-9A-Z]{12,}|"
    r"AIza[\w-]{20,}|tvly-[\w-]{8,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,})"
)
KEY_BLOCK_START_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
SECRET_PARAM_WORDS = {
    "key", "apikey", "token", "secret", "password", "passwd", "pwd",
    "sig", "signature", "auth", "credential", "credentials",
}
PIPE_TO_SHELL_RE = re.compile(
    r"(?:curl(?:\.exe)?|wget(?:\.exe)?|irm|iwr)\b[^\n]*\|\s*(?:[^\n|]*\|\s*)*(?:sudo\s+)?(?:/[\w/.-]+/)?(?:sh|bash|zsh|ksh|dash|fish|cmd(?:\.exe)?|pwsh|powershell|iex|python3?|node|perl|ruby)\b"
    r"|(?:<\(|\$\(|\biex\s*\()\s*(?:curl(?:\.exe)?|wget(?:\.exe)?|irm|iwr)\b",
    re.I,
)
SUDO_CMD_RE = re.compile(r"(?:^|[|;&$]\s*|`|\()sudo\s+\S")
CURL_UPLOAD_RE = re.compile(
    r"\bcurl(?:\.exe)?\b[^\n]*(?:(?:-d|--data(?:-[a-z]+)?|--json)(?:\s+|=)@|(?:-F|--form(?:-string)?)(?:\s+|=)[^=\s]+=[@<]|(?:-T|--upload-file)(?:\s+|=)\S)"
)

SECRET_PRIVACY_KINDS = {"private key", "bearer token", "token shape", "url secret param"}
PRIVACY_PATTERNS = [
    ("email address", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
    ("home path", r"/(?:Users|home)/[A-Za-z0-9._-]+(?:/|\b)"),
    ("encoded home path", r"-(?:Users|home)-[A-Za-z0-9._-]+-"),
    ("windows home path", r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+"),
    ("IPv4 literal", r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"),
    ("orchestrator id", r"\b(?:ctx|msg|task|disp)_[0-9a-f]{10,}\b"),
    ("orchestrator session", r"orca_sessio[n]_id:"),
    ("internal item id", r"\bitem\s+\d{3,}\b"),
    ("internal event id", r"\be\d{4,}\b"),
    ("hardcoded versioned model", r"\b(?:gpt\d*o|gpt-\d[\w.-]*|gemini-\d[\w.-]*|glm-\d[\w.-]*|grok-\d[\w.-]*|o[134]-(?:mini|pro|high)|deepseek-v\d[\w.-]*|claude-(?:(?:opus|sonnet|haiku|fable)-)?\d[\w.-]*)\b"),
    ("macOS CLT python", r"/Library/Developer/" + r"CommandLineTools/usr/bin/python3"),
    ("UUID", r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    ("private key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ("bearer token", r"\b[Bb]earer\s+[A-Za-z0-9._~+/-]{24,}"),
    ("ssh target", r"(?<![\w/.@-])[a-z_][a-z0-9_-]*@(?!v?\d)[a-z][a-z0-9-]*(?![\w.@-])"),
]
COMPILED_PRIVACY = [(n, re.compile(p)) for n, p in PRIVACY_PATTERNS]
ALLOW_RE = re.compile(r"sanitize:\s*allow\(([^)\n]+)\)")


def load_extra_privacy_patterns(extra_file=None):
    """Optionally load local private regexes (one per line) from an untracked file or env var."""
    patterns = []
    path = extra_file or os.environ.get("BOT_VALIDATOR_EXTRA_PRIVACY_PATTERNS")
    if path and os.path.isfile(os.path.expanduser(path)):
        with open(os.path.expanduser(path), "r", encoding="utf-8") as fh:
            for lno, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append((f"custom rule L{lno}", re.compile(line, re.I)))
    return patterns


def _words_of(line):
    return re.sub(r"[_-]", " ", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", line))


def _has_secret_query_param(line):
    for word in line.split():
        cleaned = word.strip("`'\"()[]<>.,;")
        scheme = cleaned.find("://")
        query = cleaned.find("?", scheme) if scheme > 0 else -1
        if query == -1:
            continue
        qstr = cleaned[query + 1:].split("#", 1)[0]
        for name, value in urllib.parse.parse_qsl(qstr, keep_blank_values=True):
            if not value:
                continue
            parts = re.split(r"[\s.]+", _words_of(name).lower())
            if any(part in SECRET_PARAM_WORDS for part in parts):
                return True
    return False


def _extract_allows(line):
    return {m.group(1).strip() for m in ALLOW_RE.finditer(line)}


def parse_frontmatter(text, rel):
    if not text.startswith("---\n"):
        return None, None, ["%s: missing YAML frontmatter opening ---" % rel]
    end = text.find("\n---\n", 4)
    if end == -1:
        return None, None, ["%s: missing YAML frontmatter closing ---" % rel]
    fm_raw = text[4:end]
    body = text[end + 5:]
    keys = {}
    errs = []
    for line_no, raw in enumerate(fm_raw.splitlines(), 2):
        if not raw.strip():
            continue
        if raw.startswith((" ", "\t")):
            errs.append("%s:%d: nested/multiline YAML frontmatter not allowed" % (rel, line_no))
            continue
        if ":" not in raw:
            errs.append("%s:%d: invalid frontmatter line %r" % (rel, line_no, raw))
            continue
        k, v = raw.split(":", 1)
        k, v = k.strip(), v.strip()
        if k == "<<":
            errs.append("%s:%d: YAML merge key not allowed" % (rel, line_no))
            continue
        if k in keys:
            errs.append("%s:%d: duplicate frontmatter key %r" % (rel, line_no, k))
            continue
        if re.match(r"^[&*!]", v):
            errs.append("%s:%d: YAML anchors/aliases/tags not allowed in %s" % (rel, line_no, k))
            continue
        if len(v) >= 2 and v[0] == "'" and v[-1] == "'":
            inner = v[1:-1]
            if "'" in inner.replace("''", ""):
                errs.append("%s:%d: unescaped single quote in %s" % (rel, line_no, k))
            v = inner.replace("''", "'")
        elif len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            v = v[1:-1]
        elif ": " in v or " #" in v:
            errs.append("%s:%d: unquoted %s contains YAML separator" % (rel, line_no, k))
        keys[k] = v
    return keys, body, errs


def scan_bot_safety(text, rel):
    """Parity with Orca's scanBotText: secret lines/shapes/blocks/URL params, risky commands, hidden unicode."""
    errs = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if HIDDEN_UNICODE_RE.search(line):
            errs.append("%s:%d: hidden or bidi unicode character" % (rel, line_no))
        if KEY_BLOCK_START_RE.search(line):
            errs.append("%s:%d: secret key block pattern" % (rel, line_no))
        elif SECRET_SHAPE_RE.search(line):
            errs.append("%s:%d: secret-like token shape" % (rel, line_no))
        elif _has_secret_query_param(line):
            errs.append("%s:%d: URL carries secret query parameter" % (rel, line_no))
        elif SECRET_LINE_RE.search(_words_of(line)):
            errs.append("%s:%d: secret key-value line pattern" % (rel, line_no))
        if PIPE_TO_SHELL_RE.search(line):
            errs.append("%s:%d: pipe-to-shell pattern" % (rel, line_no))
        if SUDO_CMD_RE.search(line):
            errs.append("%s:%d: sudo command pattern" % (rel, line_no))
        if CURL_UPLOAD_RE.search(line):
            errs.append("%s:%d: curl file-upload pattern" % (rel, line_no))
    return errs


def scan_privacy(text, rel, extra_patterns=None):
    errs = []
    all_patterns = COMPILED_PRIVACY + list(extra_patterns or [])
    for line_no, line in enumerate(text.splitlines(), 1):
        allows = _extract_allows(line)
        if SECRET_SHAPE_RE.search(line):
            errs.append("%s:%d: secret finding (token shape): [redacted]" % (rel, line_no))
        if _has_secret_query_param(line):
            errs.append("%s:%d: secret finding (url secret param): [redacted]" % (rel, line_no))
        for kind, rx in all_patterns:
            for m in rx.finditer(line):
                hit = m.group(0)
                if kind == "email address" and (
                    hit in ALLOWED_EMAILS
                    or hit.lower().endswith(("@example.org", "@example.com", "@example.net"))
                ):
                    continue
                if hit in ALLOWED_SNIPPETS:
                    continue
                if kind not in SECRET_PRIVACY_KINDS and hit in allows:
                    continue
                shown = "[redacted, %d chars]" % len(hit) if kind in SECRET_PRIVACY_KINDS else hit[:40]
                errs.append("%s:%d: privacy finding (%s): %s" % (rel, line_no, kind, shown))
    return errs


def _slugify(heading):
    text = re.sub(r"`([^`]*)`", r"\1", heading.strip())
    text = re.sub(r"[^\w\s-]", "", text.lower())
    return re.sub(r"\s+", "-", text).strip("-")


def _heading_anchors(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    counts = {}
    anchors = set()
    for m in re.finditer(r"^#{1,6}\s+(.+?)\s*$", text, re.M):
        base = _slugify(m.group(1))
        if not base:
            continue
        n = counts.get(base, 0)
        anchors.add(base if n == 0 else "%s-%d" % (base, n))
        counts[base] = n + 1
    return anchors


def check_links(path, root, anchor_cache):
    rel = os.path.relpath(path, root).replace("\\", "/")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    text = re.sub(r"<!--.*?-->", "", re.sub(r"```.*?```", "", text, flags=re.S), flags=re.S)
    errs = []
    for m in re.finditer(r"\]\(([^)\s]+)\)", text):
        url = m.group(1)
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url):
            continue
        target, has_hash, frag = url.partition("#")
        full = os.path.normpath(os.path.join(os.path.dirname(path), target)) if target else path
        if not os.path.exists(full):
            errs.append("%s: broken link %s" % (rel, url))
            continue
        if has_hash and frag and os.path.isfile(full) and full.endswith(".md"):
            if full not in anchor_cache:
                anchor_cache[full] = _heading_anchors(full)
            if frag.lower() not in anchor_cache[full]:
                errs.append("%s: broken anchor %s" % (rel, url))
    return errs


def _validate_manifest(bot, manifest_bytes):
    errs = []
    if len(manifest_bytes) > 256 * 1024:
        errs.append("bot.json: exceeds 256 KiB limit")
    if not isinstance(bot, dict):
        return ["bot.json: root must be a JSON object"], []
    missing_keys = sorted(REQUIRED_TOP_KEYS - set(bot))
    if missing_keys:
        errs.append("bot.json: missing required keys: %s" % ", ".join(missing_keys))
    extra_keys = sorted(set(bot) - ALLOWED_TOP_KEYS)
    if extra_keys:
        errs.append("bot.json: unknown keys would be dropped by Orca: %s" % ", ".join(extra_keys))
    if bot.get("schemaVersion") != 1 or isinstance(bot.get("schemaVersion"), bool):
        errs.append("bot.json: schemaVersion must be integer 1")

    name = bot.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 64 or CTRL_CHAR_RE.search(name):
        errs.append("bot.json: name must be 1..64 non-control chars")

    purpose = bot.get("purpose")
    if not isinstance(purpose, str) or len(purpose) > 200:
        errs.append("bot.json: purpose must be a string <= 200 chars")

    agent_hint = bot.get("agentHint")
    if not isinstance(agent_hint, str) or agent_hint not in BOT_AGENTS:
        errs.append("bot.json: agentHint %r not in allowed Orca BOT_AGENTS" % (agent_hint,))

    setup_note = bot.get("setupNote")
    if setup_note is not None and (not isinstance(setup_note, str) or len(setup_note) > 2000):
        errs.append("bot.json: setupNote must be a string <= 2000 chars")

    if "avatar" in bot and bot["avatar"] is not None:
        av = bot["avatar"]
        if not isinstance(av, dict):
            errs.append("bot.json: avatar must be an object")
        elif "mascot" in av:
            bad_av_keys = sorted(set(av) - {"mascot", "color", "outfit"})
            if bad_av_keys:
                errs.append("bot.json: avatar unknown keys: %s" % ", ".join(bad_av_keys))
            if av.get("mascot") not in BOT_MASCOT_IDS:
                errs.append("bot.json: avatar.mascot %r invalid" % (av.get("mascot"),))
            if "color" in av and (not isinstance(av["color"], str) or not AVATAR_COLOR_RE.fullmatch(av["color"])):
                errs.append("bot.json: avatar.color must match #rrggbb")
            if "outfit" in av and (not isinstance(av["outfit"], str) or not AVATAR_OUTFIT_RE.fullmatch(av["outfit"])):
                errs.append("bot.json: avatar.outfit invalid")
        elif "image" in av:
            if set(av) != {"image"} or av.get("image") != "avatar.png":
                errs.append("bot.json: image avatar must be {\"image\": \"avatar.png\"}")
        else:
            errs.append("bot.json: avatar must specify mascot or image")

    part_keys = []
    declared_skills = []
    skills = bot.get("skills")
    if not isinstance(skills, list) or len(skills) > 64:
        errs.append("bot.json: skills must be an array of at most 64 entries")
    else:
        for idx, entry in enumerate(skills):
            if not isinstance(entry, dict) or set(entry) != {"name"} or not isinstance(entry["name"], str):
                errs.append("bot.json: skills[%d] must be {\"name\": \"...\"}" % idx)
                continue
            sname = entry["name"]
            if not SKILL_NAME_RE.fullmatch(sname):
                errs.append("bot.json: invalid skill name %r" % sname)
            declared_skills.append(sname)
            part_keys.append("skill:" + sname)

    tools = bot.get("tools")
    if not isinstance(tools, list) or len(tools) > 32:
        errs.append("bot.json: tools must be an array of at most 32 entries")
    else:
        for idx, entry in enumerate(tools):
            if not isinstance(entry, dict) or set(entry) != {"id", "name", "url", "headerNames"}:
                errs.append("bot.json: tools[%d] invalid shape" % idx)
                continue
            if not isinstance(entry["id"], str) or not PART_ID_RE.fullmatch(entry["id"]):
                errs.append("bot.json: tools[%d].id invalid" % idx)
            if not isinstance(entry["name"], str) or not entry["name"].strip():
                errs.append("bot.json: tools[%d].name invalid" % idx)
            if not isinstance(entry["url"], str) or not entry["url"].startswith(("https://", "http://")):
                errs.append("bot.json: tools[%d].url invalid" % idx)
            elif _has_secret_query_param(entry["url"]):
                errs.append("bot.json: tools[%d].url carries secret query parameter" % idx)
            hn = entry["headerNames"]
            if not isinstance(hn, list) or len(hn) > 16 or not all(isinstance(h, str) and TOOL_HEADER_RE.fullmatch(h) for h in hn):
                errs.append("bot.json: tools[%d].headerNames invalid" % idx)
            part_keys.append("tool:" + str(entry["id"]))

    connectors = bot.get("connectors")
    if not isinstance(connectors, list) or len(connectors) > 8:
        errs.append("bot.json: connectors must be an array of at most 8 entries")
    else:
        for idx, entry in enumerate(connectors):
            if not isinstance(entry, dict) or set(entry) != {"kind"} or entry.get("kind") not in BOT_PACKAGE_CONNECTORS:
                errs.append("bot.json: connectors[%d] invalid" % idx)

    schedules = bot.get("schedules")
    if not isinstance(schedules, list) or len(schedules) > 32:
        errs.append("bot.json: schedules must be an array of at most 32 entries")
    else:
        for idx, entry in enumerate(schedules):
            if not isinstance(entry, dict) or not ({"id", "name", "prompt", "rrule", "results"} <= set(entry) <= {"id", "name", "prompt", "rrule", "timezone", "results"}):
                errs.append("bot.json: schedules[%d] invalid shape" % idx)
                continue
            if not isinstance(entry["id"], str) or not PART_ID_RE.fullmatch(entry["id"]):
                errs.append("bot.json: schedules[%d].id invalid" % idx)
            if not isinstance(entry["name"], str) or not entry["name"].strip() or len(entry["name"]) > 120 or CTRL_CHAR_RE.search(entry["name"]):
                errs.append("bot.json: schedules[%d].name invalid" % idx)
            if not isinstance(entry["prompt"], str) or not entry["prompt"].strip() or len(entry["prompt"]) > 4000:
                errs.append("bot.json: schedules[%d].prompt invalid" % idx)
            if not isinstance(entry["rrule"], str) or not entry["rrule"].strip() or len(entry["rrule"]) > 500 or CTRL_CHAR_RE.search(entry["rrule"]):
                errs.append("bot.json: schedules[%d].rrule invalid" % idx)
            if "timezone" in entry and (not isinstance(entry["timezone"], str) or not entry["timezone"].strip() or len(entry["timezone"]) > 100):
                errs.append("bot.json: schedules[%d].timezone invalid" % idx)
            if not isinstance(entry.get("results"), str) or entry["results"] not in BOT_PACKAGE_RESULTS:
                errs.append("bot.json: schedules[%d].results invalid" % idx)
            part_keys.append("schedule:" + str(entry["id"]))

    events = bot.get("eventSuggestions")
    if not isinstance(events, list) or len(events) > 32:
        errs.append("bot.json: eventSuggestions must be an array of at most 32 entries")
    else:
        for idx, entry in enumerate(events):
            if not isinstance(entry, dict) or not ({"id", "name", "prompt", "source", "event", "results"} <= set(entry) <= {"id", "name", "prompt", "source", "event", "textContains", "results"}):
                errs.append("bot.json: eventSuggestions[%d] invalid shape" % idx)
                continue
            if not isinstance(entry["id"], str) or not PART_ID_RE.fullmatch(entry["id"]):
                errs.append("bot.json: eventSuggestions[%d].id invalid" % idx)
            if not isinstance(entry["name"], str) or not entry["name"].strip() or len(entry["name"]) > 120:
                errs.append("bot.json: eventSuggestions[%d].name invalid" % idx)
            if not isinstance(entry["prompt"], str) or not entry["prompt"].strip() or len(entry["prompt"]) > 4000:
                errs.append("bot.json: eventSuggestions[%d].prompt invalid" % idx)
            if not isinstance(entry.get("source"), str) or entry["source"] not in BOT_EVENT_SOURCES:
                errs.append("bot.json: eventSuggestions[%d].source invalid" % idx)
            if not isinstance(entry.get("event"), str) or not entry["event"].strip():
                errs.append("bot.json: eventSuggestions[%d].event invalid" % idx)
            if not isinstance(entry.get("results"), str) or entry["results"] not in BOT_PACKAGE_EVENT_RESULTS:
                errs.append("bot.json: eventSuggestions[%d].results invalid" % idx)
            part_keys.append("event:" + str(entry["id"]))

    memory = bot.get("memory")
    if not isinstance(memory, list) or len(memory) > 64:
        errs.append("bot.json: memory must be an array of at most 64 entries")
    else:
        for idx, entry in enumerate(memory):
            if not isinstance(entry, dict) or set(entry) != {"topic"} or not isinstance(entry["topic"], str) or not SKILL_NAME_RE.fullmatch(entry["topic"]):
                errs.append("bot.json: memory[%d] invalid" % idx)
                continue
            part_keys.append("memory:" + entry["topic"])

    if len(part_keys) != len(set(part_keys)):
        errs.append("bot.json: duplicate part id or name")

    return errs, declared_skills


def _manifest_strings(value, path=""):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _manifest_strings(item, "%s.%d" % (path, i) if path else str(i))
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _manifest_strings(v, "%s.%s" % (path, k) if path else str(k))


def _is_valid_commit_identity(identity, allow_github_web=False):
    if identity == EXPECTED_OWNER_IDENTITY:
        return True
    if allow_github_web and identity == GITHUB_WEB_COMMITTER:
        return True
    # Allow external contributors using GitHub noreply addresses
    if re.search(r"<(?:\d+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com>$", identity):
        return True
    return False


def _check_git_identities(root, git_ref=None, git_range=None):
    errs = []
    if git_ref and git_range:
        return ["cannot combine --git-ref and --git-range"]
    if git_range:
        if ".." not in git_range:
            return ["invalid --git-range %r (expected BASE..HEAD)" % git_range]
        base, head = git_range.split("..", 1)
        for label, rev in (("base", base), ("head", head)):
            chk = subprocess.run(["git", "-C", root, "cat-file", "-t", rev], capture_output=True, text=True)
            if chk.returncode != 0 or chk.stdout.strip() != "commit":
                errs.append("git %s ref %r is not a valid commit" % (label, rev))
        if errs:
            return errs
        cmd = ["git", "-C", root, "log", "--format=%H\t%an <%ae>\t%cn <%ce>", git_range]
    elif git_ref:
        chk = subprocess.run(["git", "-C", root, "cat-file", "-t", git_ref], capture_output=True, text=True)
        if chk.returncode != 0 or chk.stdout.strip() != "commit":
            return ["git ref %r is not a valid commit" % git_ref]
        cmd = ["git", "-C", root, "log", "--format=%H\t%an <%ae>\t%cn <%ce>", git_ref]
    else:
        cmd = ["git", "-C", root, "log", "--format=%H\t%an <%ae>\t%cn <%ce>"]

    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        return ["git log failed: %s" % p.stderr.strip()]
    lines = p.stdout.splitlines()
    if not lines:
        return ["git commit identity check matched 0 commits"]
    for line in lines:
        sha, author, committer = line.split("\t")
        if not _is_valid_commit_identity(author, allow_github_web=False) or not _is_valid_commit_identity(committer, allow_github_web=True):
            errs.append("git commit %s has unexpected identity: author=%r committer=%r" % (sha[:8], author, committer))
    return errs


def validate(root, check_git_authors=False, git_ref=None, git_range=None, extra_patterns_file=None):
    root = os.path.abspath(root)
    errs = []
    extra_patterns = load_extra_privacy_patterns(extra_patterns_file)

    manifest_path = os.path.join(root, "dev.orca.bot-sharing", "bot.json")
    if not os.path.isfile(manifest_path):
        return ["missing dev.orca.bot-sharing/bot.json"]
    with open(manifest_path, "rb") as fh:
        manifest_bytes = fh.read()
    try:
        bot = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return ["dev.orca.bot-sharing/bot.json: invalid JSON: %s" % exc]

    m_errs, declared_skills = _validate_manifest(bot, manifest_bytes)
    errs.extend(m_errs)
    for field, text in _manifest_strings(bot):
        errs.extend(scan_bot_safety(text, "dev.orca.bot-sharing/bot.json#%s" % field))

    skills_dir = os.path.join(root, "skills")
    disk_skills = sorted(
        d for d in os.listdir(skills_dir) if os.path.isdir(os.path.join(skills_dir, d))
    ) if os.path.isdir(skills_dir) else []
    if sorted(declared_skills) != disk_skills:
        errs.append("skills mismatch: bot.json=%s vs skills/=%s" % (sorted(declared_skills), disk_skills))

    for sname in disk_skills:
        spath = os.path.join(skills_dir, sname, "SKILL.md")
        rel = "skills/%s/SKILL.md" % sname
        if not os.path.isfile(spath):
            errs.append("missing %s" % rel)
            continue
        with open(spath, encoding="utf-8") as fh:
            text = fh.read()
        keys, body, fm_errs = parse_frontmatter(text, rel)
        errs.extend(fm_errs)
        if keys is not None:
            if set(keys) != {"name", "description"}:
                errs.append("%s: frontmatter must contain only 'name' and 'description' (got %s)" % (rel, sorted(keys)))
            if keys.get("name") != sname:
                errs.append("%s: frontmatter name %r != folder %r" % (rel, keys.get("name"), sname))
            if not (keys.get("description") or "").strip():
                errs.append("%s: empty description" % rel)
        if body is not None and not body.strip():
            errs.append("%s: empty body" % rel)
        errs.extend(scan_bot_safety(text, rel))

    for req in ("SOUL.md", "README.md", "LICENSE", "docs/assets/social-preview.jpg"):
        if not os.path.isfile(os.path.join(root, req)):
            errs.append("missing required file: %s" % req)

    soul_path = os.path.join(root, "SOUL.md")
    readme_path = os.path.join(root, "README.md")
    if os.path.isfile(soul_path):
        with open(soul_path, encoding="utf-8") as fh:
            soul_text = fh.read()
        errs.extend(scan_bot_safety(soul_text, "SOUL.md"))
        for sname in disk_skills:
            if sname not in soul_text:
                errs.append("SOUL.md does not mention skill %r" % sname)
    if os.path.isfile(readme_path):
        with open(readme_path, encoding="utf-8") as fh:
            readme_text = fh.read()
        for sname in disk_skills:
            if sname not in readme_text:
                errs.append("README.md does not mention skill %r" % sname)

    # Scan ALL non-binary repository files including validate_bot.py itself (zero self-exemption)
    anchor_cache = {}
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in (".git", "__pycache__"))
        for f in sorted(fn):
            full = os.path.join(dp, f)
            with open(full, "rb") as fh:
                data = fh.read()
            if b"\x00" in data[:8000]:
                continue
            rel = os.path.relpath(full, root).replace("\\", "/")
            text = data.decode("utf-8", "replace")
            errs.extend(scan_privacy(text, rel, extra_patterns=extra_patterns))
            if f.endswith(".md"):
                errs.extend(check_links(full, root, anchor_cache))

    if check_git_authors:
        errs.extend(_check_git_identities(root, git_ref=git_ref, git_range=git_range))

    return errs


def run_self_test(repo_root):
    """Run negative regression fixtures verifying schema, safety, privacy, link/anchor, and git identity checks."""
    with tempfile.TemporaryDirectory() as tmp:
        def copy_repo(name):
            dst = os.path.join(tmp, name)
            shutil.copytree(repo_root, dst, ignore=shutil.ignore_patterns(".git", "__pycache__"))
            return dst

        # 1. badbot: secret line, URL secret param, broken links/anchors, token in README, hardcoded model, encoded home
        badbot = copy_repo("badbot")
        sample_model = "gpt" + "-9.9-sample"
        sample_enc_home = "-Users" + "-alice-project"
        with open(os.path.join(badbot, "SOUL.md"), "a", encoding="utf-8") as fh:
            fh.write(
                "\npass" + "word: FAKE_SAMPLE\n"
                + "https://example.org/?tok" + "en=test\n"
                + "[bad](missing.md)\n[bad-a](#no-such-heading)\n"
                + "Use " + sample_model + "\n"
                + "Path " + sample_enc_home + "\n"
            )
        with open(os.path.join(badbot, "skills", "cli-discovery", "SKILL.md"), "a", encoding="utf-8") as fh:
            fh.write("\n[bad](missing.md)\n")
        with open(os.path.join(badbot, "README.md"), "a", encoding="utf-8") as fh:
            fh.write("\nghp_" + "a" * 36 + "\n")
        e_bad = validate(badbot)
        for needle in (
            "SOUL.md:", "secret key-value line", "URL carries secret query parameter",
            "SOUL.md: broken link missing.md", "SOUL.md: broken anchor #no-such-heading",
            "hardcoded versioned model", "encoded home path",
            "skills/cli-discovery/SKILL.md: broken link missing.md", "README.md:", "token shape",
        ):
            if not any(needle in e for e in e_bad):
                print("SELF-TEST FAIL: badbot missed %r in %s" % (needle, e_bad), file=sys.stderr)
                return 1

        # 2. schema: missing required `tools`, invalid `agentHint`, and malformed schedule
        schema_dir = copy_repo("schema")
        mp = os.path.join(schema_dir, "dev.orca.bot-sharing", "bot.json")
        with open(mp, encoding="utf-8") as fh:
            d = json.load(fh)
        d.pop("tools")
        d["agentHint"] = "unknown"
        d["schedules"] = [{"id": "bad-sched", "name": "", "prompt": "", "rrule": 123, "results": ["chat"]}]
        with open(mp, "w", encoding="utf-8") as fh:
            json.dump(d, fh)
        e_schema = validate(schema_dir)
        for needle in (
            "missing required keys: tools",
            "agentHint 'unknown' not in allowed",
            "schedules[0].name invalid",
            "schedules[0].prompt invalid",
            "schedules[0].rrule invalid",
            "schedules[0].results invalid",
        ):
            if not any(needle in e for e in e_schema):
                print("SELF-TEST FAIL: schema missed %r in %s" % (needle, e_schema), file=sys.stderr)
                return 1

        # 3. GitHub web merge commit passes; personal non-noreply author fails
        pr_dir = copy_repo("pr")
        good_env = dict(os.environ, GIT_AUTHOR_NAME="rolottr", GIT_COMMITTER_NAME="rolottr",
                        GIT_AUTHOR_EMAIL="85008132+rolottr@users.noreply.github.com",
                        GIT_COMMITTER_EMAIL="85008132+rolottr@users.noreply.github.com")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=pr_dir, check=True)
        subprocess.run(["git", "add", "."], cwd=pr_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=pr_dir, env=good_env, check=True)
        base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=pr_dir, text=True).strip()
        with open(os.path.join(pr_dir, "README.md"), "a", encoding="utf-8") as fh:
            fh.write("\n")
        subprocess.run(["git", "commit", "-q", "-am", "pr commit"], cwd=pr_dir, env=good_env, check=True)
        head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=pr_dir, text=True).strip()
        gh_env = dict(good_env, GIT_COMMITTER_NAME="GitHub", GIT_COMMITTER_EMAIL="noreply@github.com")
        synth = subprocess.check_output(
            ["git", "commit-tree", "HEAD^{tree}", "-p", base_sha, "-p", head_sha, "-m", "Merge PR"],
            cwd=pr_dir, env=gh_env, text=True,
        ).strip()
        subprocess.run(["git", "checkout", "-q", "--detach", synth], cwd=pr_dir, check=True)
        e_merge_ok = validate(pr_dir, check_git_authors=True)
        if e_merge_ok:
            print("SELF-TEST FAIL: GitHub web merge commit unexpectedly failed: %s" % e_merge_ok, file=sys.stderr)
            return 1
        bad_env = dict(good_env, GIT_AUTHOR_NAME="other", GIT_AUTHOR_EMAIL="other" + "@personal.invalid")
        subprocess.run(["git", "checkout", "-q", head_sha], cwd=pr_dir, check=True)
        with open(os.path.join(pr_dir, "README.md"), "a", encoding="utf-8") as fh:
            fh.write("\n")
        subprocess.run(["git", "commit", "-q", "-am", "bad pr commit"], cwd=pr_dir, env=bad_env, check=True)
        bad_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=pr_dir, text=True).strip()
        e_pr_bad = validate(pr_dir, check_git_authors=True, git_range="%s..%s" % (base_sha, bad_head))
        if not any("unexpected identity" in e for e in e_pr_bad):
            print("SELF-TEST FAIL: bad PR head missed: %s" % e_pr_bad, file=sys.stderr)
            return 1

    print("validate_bot self-test: PASS")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--check-git-authors", action="store_true")
    ap.add_argument("--git-ref", help="check commit identities reachable from this commit ref")
    ap.add_argument("--git-range", help="check commit identities in BASE..HEAD (e.g. PR commits)")
    ap.add_argument("--extra-patterns", default=None, help="optional untracked file with extra local privacy regexes")
    ap.add_argument("--self-test", action="store_true", help="run negative regression fixtures")
    a = ap.parse_args(argv)
    if a.self_test:
        return run_self_test(a.root)
    errs = validate(
        a.root,
        check_git_authors=a.check_git_authors,
        git_ref=a.git_ref,
        git_range=a.git_range,
        extra_patterns_file=a.extra_patterns,
    )
    for e in errs:
        print(e)
    print("validate_bot: %d finding(s)" % len(errs))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
