#!/usr/bin/env python3
"""Generate a read-only meta-review prompt by dynamically discovering audit pass reports."""

import argparse
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _orca_paths import atomic_write_text, detect_bot_home

SLUG_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
EXCLUDED_PASS_PREFIXES = ("fixes-", "implementation-", "validation-")
EXCLUDED_PASS_NAMES = {"report.md", "meta-review.md"}


def validate_slug(bot_slug):
    if (
        not isinstance(bot_slug, str)
        or not bot_slug
        or not SLUG_RE.match(bot_slug)
        or bot_slug in (".", "..")
        or ".." in bot_slug
    ):
        raise ValueError(f"Invalid bot_slug: {bot_slug!r}")
    return bot_slug


def is_audit_pass_file(name):
    low = name.lower()
    if low in EXCLUDED_PASS_NAMES or low.startswith(EXCLUDED_PASS_PREFIXES):
        return False
    return low.endswith("-pass.md")


def discover_reports(audit_dir):
    if not os.path.isdir(audit_dir):
        raise FileNotFoundError(f"Audit directory not found: {audit_dir}")
    passes = []
    for path in sorted(glob.glob(os.path.join(audit_dir, "*.md"))):
        name = os.path.basename(path)
        if not is_audit_pass_file(name):
            continue
        size = os.path.getsize(path)
        passes.append({"name": name, "path": path, "bytes": size, "empty": size == 0})
    report_path = os.path.join(audit_dir, "report.md")
    report_info = {
        "name": "report.md",
        "path": report_path,
        "exists": os.path.isfile(report_path),
        "bytes": os.path.getsize(report_path) if os.path.isfile(report_path) else 0,
    }
    return passes, report_info


def resolve_default_playbook():
    for cand in (
        os.path.join(detect_bot_home(), "skills", "audit-playbook", "SKILL.md"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills", "audit-playbook", "SKILL.md"),
    ):
        if os.path.isfile(cand):
            return cand
    return os.path.join(detect_bot_home(), "skills", "audit-playbook", "SKILL.md")


def build_meta_prompt(bot_name, bot_slug, dossier_dir, audits_root=None, playbook_path=None):
    validate_slug(bot_slug)
    audits_root = os.path.abspath(os.path.expanduser(audits_root or os.path.join(detect_bot_home(), "memory", "audits")))
    playbook_path = os.path.abspath(os.path.expanduser(playbook_path or resolve_default_playbook()))
    real_root = os.path.realpath(audits_root)
    audit_dir = os.path.join(audits_root, bot_slug)
    real_audit_dir = os.path.realpath(audit_dir)
    if os.path.commonpath([real_root, real_audit_dir]) != real_root or real_audit_dir == real_root:
        raise ValueError(f"bot_slug escapes audits_root: {bot_slug!r}")
    passes, report_info = discover_reports(audit_dir)

    report_lines = []
    for p in passes:
        if p["empty"]:
            report_lines.append(f"   - `{p['path']}` (**0 bytes — EMPTY / FAILED PASS**)")
        else:
            report_lines.append(f"   - `{p['path']}` ({p['bytes']:,} bytes)")
    if not passes:
        report_lines.append("   - *(No individual pass `.md` files found in audit directory!)*")

    if report_info["exists"]:
        flag = " (**0 bytes — EMPTY**)" if report_info["bytes"] == 0 else f" ({report_info['bytes']:,} bytes)"
        report_lines.append(f"   - Aggregated report: `{report_info['path']}`{flag}")
    else:
        report_lines.append(f"   - Aggregated report: `{report_info['path']}` (**MISSING**)")

    discovered_block = "\n".join(report_lines)

    prompt = f"""You are a **strictly READ-ONLY** meta-auditor reviewing the audit just completed on **{bot_name}** (`{bot_slug}`).

Your job is to evaluate the quality of the audit pipeline on this round and surface concrete, high-leverage improvements to apply before the next bot audit.

## Files to Inspect (Read-Only)
1. Current Audit Playbook: `{playbook_path}`
2. Pre-extracted dossier: `{dossier_dir}/` (`transcript_digest.md`, `items_summary.md`, `work.json`, `look-around.json`, `automations.json`, `home_inventory.json`, `collection_health.json`, `audit_prompt.md`, plus any `.err` or `run-manifest.json` logs in `{dossier_dir}/`)
3. Discovered independent audit passes + aggregated report in `{audit_dir}/`:
{discovered_block}

## What to Evaluate
1. **Signal vs Blind Spots:** What high-impact findings did only 1 pass catch (and why did other passes miss it)? Did all passes miss anything obvious in the dossier or bot home? Note any provider substitutions or 0-byte failed passes.
2. **Dossier Extraction Gaps:** What data was missing, noisy, truncated, or misleading in the dossier?
3. **Prompt & Playbook Improvements:** What 2–5 concrete additions or tightenings should be applied before the next audit round?
4. **Accuracy / Hallucination / Aggregation Check:** Flag any unsupported claims, double-counted metrics, or dropped high-value nuances in `report.md`.
5. **Runtime & Efficiency:** Note any CLI slowdowns, permission/sandbox friction, or token waste visible in the logs/outputs.

## Output Format (Concise, <=100 lines)
Return ONLY Markdown with:
- **Round Score & Key Critique** (3 bullets)
- **What Each Pass Uniquely Caught / Missed** (brief table)
- **Concrete Upgrades for Next Round** (exact actionable bullets)
- **Fixes Needed in `{bot_slug}/report.md`** (if any factual or aggregation slip was spotted; otherwise `None`)
"""
    return prompt, passes, report_info


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate a read-only meta-review prompt for an audit round.")
    ap.add_argument("bot_name")
    ap.add_argument("bot_slug")
    ap.add_argument("dossier_dir")
    ap.add_argument("out_prompt_path")
    ap.add_argument("--audits-root", default=None)
    ap.add_argument("--playbook", default=None)
    args = ap.parse_args(argv)
    try:
        prompt, passes, _ = build_meta_prompt(
            args.bot_name,
            args.bot_slug,
            args.dossier_dir,
            audits_root=args.audits_root,
            playbook_path=args.playbook,
        )
        atomic_write_text(args.out_prompt_path, prompt, mode=0o600)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    empty_cnt = sum(1 for p in passes if p["empty"])
    print(f"Wrote meta-review prompt for {args.bot_name} -> {args.out_prompt_path} ({len(passes)} pass files, {empty_cnt} empty)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
