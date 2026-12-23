#!/usr/bin/env python3
"""Discover installed Orca agent CLIs and models and propose a cross-family BotOptimizer roster."""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone


FAMILY_PATTERNS = (
    ("anthropic", re.compile(r"\b(?:claude|opus|sonnet|haiku|fable)\b", re.I)),
    ("openai", re.compile(r"\b(?:codex|chatgpt\d*|gpt\d*[a-z]?|o1|o3|o4)\b", re.I)),
    ("google", re.compile(r"\b(?:antigravity|gemini\d*|gemma\d*)\b", re.I)),
    ("xai", re.compile(r"\bgrok\d*\b", re.I)),
    ("zhipu", re.compile(r"\bglm\d*\b", re.I)),
    ("deepseek", re.compile(r"\b(?:deepseek\d*|dsh)\b", re.I)),
    ("qwen", re.compile(r"\bqwen\d*\b", re.I)),
    ("moonshot", re.compile(r"\bkimi\d*\b", re.I)),
    ("meta", re.compile(r"\bllama\d*\b", re.I)),
    ("mistral", re.compile(r"\b(?:mistral|mixtral|codestral)\d*\b", re.I)),
)

# Preference order for flagship native CLIs over multi-provider wrappers when choosing one per family
NATIVE_AGENT_PRIORITY = {
    "claude": 100,
    "codex": 100,
    "antigravity": 100,
    "gemini": 90,
    "grok": 85,
    "opencode2": 75,
    "opencode": 70,
    "omp": 65,
    "pi": 65,
    "cursor": 60,
    "copilot": 55,
    "qwen-code": 55,
    "dsh": 55,
    "kimi": 55,
}

EFFORT_RANK_STANDARD = ("high", "medium", "xhigh", "max", "low")
EFFORT_RANK_META = ("xhigh", "max", "high", "medium", "low")
DISABLED_EFFORTS = {"none", "off", "disabled", "minimal"}

FLAGSHIP_TOKENS = {"opus", "pro", "toughest", "capable", "flagship", "complex", "max", "ultra"}
LIGHTWEIGHT_TOKENS = {"mini", "lite", "nano", "haiku", "flash", "fast", "small", "cheap", "tiny"}


def _tokens_of(text):
    return set(re.findall(r"[a-z0-9]+", str(text or "").lower()))


def infer_family(agent_id, model_id=None):
    """Infer underlying model family from model_id first, then agent_id. Returns 'unknown' if unmatched."""
    for candidate in (model_id or "", agent_id or ""):
        text = re.sub(r"[_/.-]+", " ", str(candidate))
        for family, rx in FAMILY_PATTERNS:
            if rx.search(text):
                return family
    return "unknown"


def normalize_effort_name(raw):
    s = re.sub(r"[\s_-]+", "", str(raw or "").strip().lower())
    if s in ("xhigh", "extrahigh"):
        return "xhigh"
    if s in ("max", "maximum"):
        return "max"
    if s in ("high", "medium", "low", "none", "off", "disabled", "minimal", "ultra"):
        return s
    return str(raw or "").strip().lower()


def extract_effort_values(model_obj):
    if not isinstance(model_obj, dict):
        return []
    raw = model_obj.get("efforts") or []
    vals = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            vals.append(item.strip())
        elif isinstance(item, dict) and isinstance(item.get("value"), str) and item["value"].strip():
            vals.append(item["value"].strip())
    return vals


def pick_effort(efforts, prefer_order):
    """Return the provider's original effort string matching prefer_order, never selecting none/off."""
    norm_map = {}
    for orig in efforts:
        norm = normalize_effort_name(orig)
        if norm not in norm_map:
            norm_map[norm] = orig
    for want in prefer_order:
        if want in norm_map:
            return norm_map[want]
    for orig in efforts:
        if normalize_effort_name(orig) not in DISABLED_EFFORTS:
            return orig
    return None


def score_model(model_obj):
    """Rank models within an agent/family catalog using whole-token matching (never matching 'mini' in 'gemini')."""
    if not isinstance(model_obj, dict):
        return -1000
    tokens = (
        _tokens_of(model_obj.get("id"))
        | _tokens_of(model_obj.get("label"))
        | _tokens_of(model_obj.get("description"))
    )
    score = 0
    if model_obj.get("isDefault"):
        score += 40
    norm_efforts = {normalize_effort_name(e) for e in extract_effort_values(model_obj)}
    if "high" in norm_efforts:
        score += 20
    if "xhigh" in norm_efforts or "max" in norm_efforts:
        score += 15
    if tokens & FLAGSHIP_TOKENS:
        score += 18
    if tokens & LIGHTWEIGHT_TOKENS:
        score -= 25
    return score


def select_best_model(models):
    valid = [m for m in (models or []) if isinstance(m, dict) and isinstance(m.get("id"), str) and m["id"].strip()]
    if not valid:
        return None
    return max(valid, key=lambda m: (score_model(m), 1 if m.get("isDefault") else 0, m["id"]))


def _run_orca_json(orca_cmd, args):
    res = subprocess.run([orca_cmd] + args, capture_output=True, text=True, timeout=45)
    if res.returncode != 0:
        raise RuntimeError(f"{orca_cmd} {' '.join(args)} exited {res.returncode}: {(res.stderr or res.stdout)[:200]}")
    return json.loads(res.stdout) if res.stdout.strip() else {}


def load_installed_and_models(installed_json=None, models_json=None, orca_cmd=None):
    cmd = orca_cmd or os.environ.get("ORCA_CLI_COMMAND", "orca")
    if installed_json:
        with open(installed_json, "r", encoding="utf-8") as fh:
            inst_raw = json.load(fh)
    else:
        inst_raw = _run_orca_json(cmd, ["agent", "installed", "--json"])

    if models_json:
        with open(models_json, "r", encoding="utf-8") as fh:
            mod_raw = json.load(fh)
    else:
        mod_raw = _run_orca_json(cmd, ["agent", "models", "--json"])

    inst_res = inst_raw.get("result", inst_raw) if isinstance(inst_raw, dict) else {}
    agents = inst_res.get("agents", []) if isinstance(inst_res, dict) else []

    mod_res = mod_raw.get("result", mod_raw) if isinstance(mod_raw, dict) else mod_raw
    models_by_agent = {}
    errors_by_agent = {}
    entries = mod_res if isinstance(mod_res, list) else ([mod_res] if isinstance(mod_res, dict) and mod_res.get("agent") else [])
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("agent"):
            continue
        aid = str(entry["agent"])
        models_by_agent[aid] = entry.get("models") or []
        if entry.get("error"):
            errors_by_agent[aid] = str(entry["error"])

    return agents, models_by_agent, errors_by_agent


def build_roster(agents, models_by_agent, errors_by_agent=None):
    """Build an adaptive cross-family BotOptimizer roster from installed agents and model catalogs."""
    errors_by_agent = errors_by_agent or {}
    candidates = []
    skipped_agents = []

    for ag in agents:
        if not isinstance(ag, dict) or not ag.get("id"):
            continue
        aid = str(ag["id"])
        aname = str(ag.get("name") or aid)
        is_default_agent = bool(ag.get("default"))

        if aid in errors_by_agent:
            skipped_agents.append({"agent": aid, "name": aname, "reason": errors_by_agent[aid]})
            continue

        catalog = [m for m in (models_by_agent.get(aid) or []) if isinstance(m, dict) and isinstance(m.get("id"), str) and m["id"].strip()]
        agent_native_fam = infer_family(aid, None)

        if catalog:
            # Group catalog models by inferred family so multi-provider CLIs (e.g. cursor, opencode)
            # can supply genuinely cross-family roles when needed.
            grouped = {}
            for m in catalog:
                fam = infer_family(aid, m["id"])
                grouped.setdefault(fam, []).append(m)

            for fam, fam_models in sorted(grouped.items()):
                best = select_best_model(fam_models)
                model_id = best["id"]
                model_label = best.get("label") or model_id
                efforts = extract_effort_values(best)
                std_effort = pick_effort(efforts, EFFORT_RANK_STANDARD)
                meta_effort = pick_effort(efforts, EFFORT_RANK_META)
                native_bonus = 25 if (agent_native_fam != "unknown" and fam == agent_native_fam) else 0
                priority = (
                    50
                    + NATIVE_AGENT_PRIORITY.get(aid, 50)
                    + native_bonus
                    + (15 if normalize_effort_name(meta_effort) in ("xhigh", "max") else 0)
                    + (10 if is_default_agent else 0)
                )
                slug = aid if fam == agent_native_fam or len(grouped) == 1 else f"{aid}-{fam}"
                candidates.append({
                    "agent": aid,
                    "name": aname,
                    "family": fam,
                    "model": model_id,
                    "model_label": model_label,
                    "effort": std_effort,
                    "meta_effort": meta_effort,
                    "available_efforts": efforts,
                    "is_default_agent": is_default_agent,
                    "catalog_count": len(catalog),
                    "priority": priority,
                    "pass_file": f"{slug}-pass.md",
                })
        else:
            # No model catalog returned (and no explicit error) — keep as default-model candidate,
            # but only count as an independent family when the agent itself maps to a known family.
            priority = NATIVE_AGENT_PRIORITY.get(aid, 40) + (10 if is_default_agent else 0)
            candidates.append({
                "agent": aid,
                "name": aname,
                "family": agent_native_fam,
                "model": None,
                "model_label": "provider default",
                "effort": None,
                "meta_effort": None,
                "available_efforts": [],
                "is_default_agent": is_default_agent,
                "catalog_count": 0,
                "priority": priority,
                "pass_file": f"{aid}-pass.md",
            })

    # Pick strongest representative per distinct KNOWN model family (never count 'unknown' as distinct)
    by_family = {}
    for c in sorted(candidates, key=lambda x: (-x["priority"], x["agent"], x["family"])):
        fam = c["family"]
        if fam == "unknown":
            continue
        if fam not in by_family:
            by_family[fam] = c

    family_reps = sorted(by_family.values(), key=lambda x: (-x["priority"], x["agent"], x["family"]))
    distinct_families = len(family_reps)

    if distinct_families >= 3:
        mode = "multi-family-3"
        audit_passes = [dict(c) for c in family_reps[:3]]
        meta_pick = max(
            family_reps,
            key=lambda x: (
                1 if normalize_effort_name(x["meta_effort"]) in ("xhigh", "max") else 0,
                1 if x["model"] else 0,
                x["priority"],
            ),
        )
        meta_reviewer = dict(meta_pick, effort=meta_pick["meta_effort"] or meta_pick["effort"])
        fixer = max(
            family_reps,
            key=lambda x: (1 if x["family"] in ("openai", "anthropic") else 0, x["priority"]),
        )
        validator_pool = [c for c in family_reps if c["family"] != fixer["family"]]
        validator = max(
            validator_pool,
            key=lambda x: (1 if x["family"] in ("anthropic", "google", "openai") else 0, x["priority"]),
        )
        used_keys = {(p["agent"], p["family"]) for p in audit_passes}
        fallbacks = [
            c for c in sorted(candidates, key=lambda x: (-x["priority"], x["agent"], x["family"]))
            if (c["agent"], c["family"]) not in used_keys
        ]
    elif distinct_families == 2:
        mode = "multi-family-2"
        audit_passes = [dict(c) for c in family_reps[:2]]
        meta_pick = max(
            family_reps,
            key=lambda x: (1 if normalize_effort_name(x["meta_effort"]) in ("xhigh", "max") else 0, x["priority"]),
        )
        meta_reviewer = dict(meta_pick, effort=meta_pick["meta_effort"] or meta_pick["effort"])
        fixer = family_reps[0]
        validator = family_reps[1]
        used_keys = {(p["agent"], p["family"]) for p in audit_passes}
        fallbacks = [
            c for c in sorted(candidates, key=lambda x: (-x["priority"], x["agent"], x["family"]))
            if (c["agent"], c["family"]) not in used_keys
        ]
    elif distinct_families == 1 or candidates:
        mode = "single-family-split"
        only = family_reps[0] if family_reps else max(candidates, key=lambda x: (x["priority"], x["agent"]))
        audit_passes = [
            dict(only, pass_file=f"{only['agent']}-runtime-pass.md", focus="runtime logs, scripts, security, and automations"),
            dict(only, pass_file=f"{only['agent']}-config-pass.md", focus="SOUL.md, MEMORY.md, skills, items, and workspace hygiene"),
        ]
        meta_reviewer = dict(only, effort=only["meta_effort"] or only["effort"])
        fixer = dict(only)
        validator = dict(only, note="Same or unverified model family (fresh read-only context); enable a second verified CLI in Orca for cross-family validation.")
        fallbacks = [c for c in candidates if (c["agent"], c["family"]) != (only["agent"], only["family"])]
    else:
        mode = "none-detected"
        audit_passes = []
        meta_reviewer = None
        fixer = None
        validator = None
        fallbacks = []

    return {
        "verified_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "mode": mode,
        "distinct_families": distinct_families,
        "detected_agents": candidates,
        "skipped_agents": skipped_agents,
        "audit_passes": audit_passes,
        "meta_reviewer": meta_reviewer,
        "fixer": fixer,
        "validator": validator,
        "fallbacks": fallbacks,
    }


def _fmt_entry(c):
    model = c["model"] or "default"
    effort = c["effort"] or "default"
    extra = f" | focus: {c['focus']}" if c.get("focus") else ""
    note = f" | note: {c['note']}" if c.get("note") else ""
    return (
        f"agent: `{c['agent']}` | family: `{c['family']}` | model: `{model}` | "
        f"effort: `{effort}` | pass_file: `{c['pass_file']}`{extra}{note}"
    )


def render_markdown(roster):
    lines = [
        "# Configured CLI & Model Roster",
        "",
        f"Last verified: `{roster['verified_utc']}`  ",
        f"Mode: `{roster['mode']}` ({roster['distinct_families']} distinct known model famil{'y' if roster['distinct_families'] == 1 else 'ies'} detected)",
        "",
        "## Audit Passes (parallel, read-only)",
    ]
    if roster["audit_passes"]:
        for idx, p in enumerate(roster["audit_passes"], 1):
            lines.append(f"{idx}. {_fmt_entry(p)}")
    else:
        lines.append("- *(No usable Orca agent CLIs detected. Enable and sign in to at least one CLI in Orca Settings -> Agents.)*")

    lines.extend(["", "## Meta-Reviewer (read-only)"])
    if roster["meta_reviewer"]:
        m = roster["meta_reviewer"]
        lines.append(
            f"- agent: `{m['agent']}` | family: `{m['family']}` | model: `{m['model'] or 'default'}` | effort: `{m['effort'] or 'default'}`"
        )
    else:
        lines.append("- *(None detected)*")

    lines.extend(["", "## Fix Implementer"])
    if roster["fixer"]:
        f = roster["fixer"]
        lines.append(
            f"- agent: `{f['agent']}` | family: `{f['family']}` | model: `{f['model'] or 'default'}` | effort: `{f['effort'] or 'default'}`"
        )
    else:
        lines.append("- *(None detected)*")

    lines.extend(["", "## Independent Validator (read-only)"])
    if roster["validator"]:
        v = roster["validator"]
        note = f" — {v['note']}" if v.get("note") else ""
        lines.append(
            f"- agent: `{v['agent']}` | family: `{v['family']}` | model: `{v['model'] or 'default'}` | effort: `{v['effort'] or 'default'}`{note}"
        )
    else:
        lines.append("- *(None detected)*")

    lines.extend(["", "## Fallbacks (priority order)"])
    if roster["fallbacks"]:
        for fb in roster["fallbacks"][:10]:
            lines.append(
                f"- `{fb['agent']}` / `{fb['model'] or 'default'}` / `{fb['effort'] or 'default'}` (family: `{fb['family']}`, catalog: {fb['catalog_count']} models)"
            )
    else:
        lines.append("- *(No additional fallback CLIs installed)*")

    if roster.get("skipped_agents"):
        lines.extend(["", "## Skipped / Unavailable CLIs"])
        for sk in roster["skipped_agents"]:
            lines.append(f"- `{sk['agent']}` ({sk['name']}): {sk['reason']}")

    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Discover installed Orca CLIs/models and propose a BotOptimizer roster.")
    ap.add_argument("--installed-json", default=None, help="Read `orca agent installed --json` output from a file")
    ap.add_argument("--models-json", default=None, help="Read `orca agent models --json` output from a file")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ap.add_argument("--out", default=None, help="Optional output file path (written atomically with 0600 permissions)")
    args = ap.parse_args(argv)

    try:
        agents, models_by_agent, errors_by_agent = load_installed_and_models(
            installed_json=args.installed_json,
            models_json=args.models_json,
        )
        roster = build_roster(agents, models_by_agent, errors_by_agent=errors_by_agent)
        output = json.dumps(roster, indent=2) + "\n" if args.format == "json" else render_markdown(roster)
        if args.out:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            from _orca_paths import atomic_write_text
            atomic_write_text(os.path.abspath(os.path.expanduser(args.out)), output, mode=0o600)
            print(f"OK wrote roster -> {args.out}")
        else:
            sys.stdout.write(output)
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
