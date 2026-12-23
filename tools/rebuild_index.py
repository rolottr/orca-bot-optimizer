#!/usr/bin/env python3
"""Deterministically rebuild memory/audits/INDEX.md with 0600 atomic writes."""

import argparse
import glob
import json
import os
import re
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _orca_paths import atomic_write_text, default_bots_root, default_orca_data_dir, detect_bot_home, ro_conn

CAMPAIGN_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-")
DATED_SLUG_SUFFIX_RE = re.compile(r"-\d{4}-\d{2}-\d{2}$")
EXCLUDED_PASS_PREFIXES = ("fixes-", "implementation-", "validation-")
EXCLUDED_PASS_NAMES = {"report.md", "meta-review.md"}


def is_audit_pass_file(name):
    low = name.lower()
    if low in EXCLUDED_PASS_NAMES or low.startswith(EXCLUDED_PASS_PREFIXES):
        return False
    return low.endswith("-pass.md")


def ts_date(ms):
    if not ms:
        return "—"
    val = ms / 1000.0 if ms > 1e11 else ms
    return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d")


def load_bot_meta(bots_root):
    by_folder = {}
    for bp in sorted(glob.glob(os.path.join(bots_root, "*", "bot.json"))):
        try:
            with open(bp, "r", encoding="utf-8") as fh:
                m = json.load(fh)
            folder = os.path.basename(os.path.dirname(bp))
            by_folder[folder] = m
        except Exception:
            continue
    return by_folder


def resolve_self_bot_id(self_bot=None, bots_root=None, bot_meta_by_folder=None):
    if self_bot and bot_meta_by_folder and self_bot in bot_meta_by_folder:
        return bot_meta_by_folder[self_bot].get("id")
    home_json = os.path.join(detect_bot_home(), "bot.json")
    if os.path.isfile(home_json):
        try:
            with open(home_json, "r", encoding="utf-8") as fh:
                return json.load(fh).get("id")
        except Exception:
            pass
    return None


def render_index(audits_dir=None, bots_root=None, items_db=None, self_bot=None):
    audits_dir = os.path.abspath(os.path.expanduser(audits_dir or os.path.join(detect_bot_home(), "memory", "audits")))
    bots_root = os.path.abspath(os.path.expanduser(bots_root or default_bots_root()))
    items_db = os.path.abspath(os.path.expanduser(items_db or os.path.join(default_orca_data_dir(), "bot-items.sqlite")))

    bot_meta_by_folder = load_bot_meta(bots_root)
    self_bot_id = resolve_self_bot_id(self_bot=self_bot, bots_root=bots_root, bot_meta_by_folder=bot_meta_by_folder)
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d UTC")

    entries = sorted(os.listdir(audits_dir))
    bot_audit_dirs = []
    campaign_dirs_present = []
    standalone_docs = []

    for name in entries:
        if name == "INDEX.md" or name.startswith("."):
            continue
        full = os.path.join(audits_dir, name)
        if os.path.isdir(full):
            if CAMPAIGN_DIR_RE.match(name):
                file_cnt = sum(len(fs) for _, _, fs in os.walk(full))
                campaign_dirs_present.append((name, file_cnt))
            else:
                base_folder = DATED_SLUG_SUFFIX_RE.sub("", name)
                meta = bot_meta_by_folder.get(base_folder) or {}
                bot_name = meta.get("name", name)
                agent = meta.get("agent", "unknown")
                has_report = os.path.isfile(os.path.join(full, "report.md"))
                has_meta = os.path.isfile(os.path.join(full, "meta-review.md"))
                pass_files = sorted(
                    os.path.basename(p)
                    for p in glob.glob(os.path.join(full, "*.md"))
                    if is_audit_pass_file(os.path.basename(p))
                )
                validation_files = sorted(
                    os.path.basename(p) for p in glob.glob(os.path.join(full, "validation-*.md"))
                )
                fix_files = sorted(
                    os.path.basename(p)
                    for p in glob.glob(os.path.join(full, "fixes-*.md"))
                    + glob.glob(os.path.join(full, "implementation-*.md"))
                )
                if validation_files:
                    rem_status = "Validated"
                elif fix_files:
                    rem_status = "Fixes logged"
                else:
                    rem_status = "Audit only"
                bot_audit_dirs.append({
                    "slug": name,
                    "bot_name": bot_name,
                    "agent": agent,
                    "has_report": has_report,
                    "has_meta": has_meta,
                    "passes": pass_files,
                    "remediation_status": rem_status,
                })
        elif os.path.isfile(full) and name.endswith(".md"):
            standalone_docs.append(name)

    items = []
    if self_bot_id and os.path.exists(items_db):
        ci = ro_conn(items_db)
        items = [
            dict(r)
            for r in ci.execute(
                "SELECT number, status, title, created_at, closed_at FROM items WHERE owner_bot_id=? ORDER BY number DESC",
                (self_bot_id,),
            )
        ]
        ci.close()

    lines = [
        "# BotOptimizer — Fleet Audit Index",
        "",
        f"**Updated:** `{today_utc}` (generated deterministically by `rebuild_index.py`)",
        "",
        f"## Audited Bot Folders ({len(bot_audit_dirs)})",
        "",
        "| # | Bot | Folder | Agent | Passes | Report | Meta-Review | Remediation |",
        "|---:|---|---|---|---|---|---|---|",
    ]

    for idx, b in enumerate(bot_audit_dirs, 1):
        slug = b["slug"]
        rep_cell = f"[report.md]({slug}/report.md)" if b["has_report"] else "—"
        meta_cell = f"[meta-review.md]({slug}/meta-review.md)" if b["has_meta"] else "—"
        passes_cell = ", ".join(f"`{p}`" for p in b["passes"]) if b["passes"] else "—"
        rem_cell = b["remediation_status"]
        lines.append(
            f"| {idx} | {b['bot_name']} | `{slug}` | `{b['agent']}` | {passes_cell} | {rep_cell} | {meta_cell} | {rem_cell} |"
        )

    if campaign_dirs_present:
        lines.extend(["", f"## Campaigns & Special Reviews ({len(campaign_dirs_present)} folders)", ""])
        for cname, fcnt in campaign_dirs_present:
            lines.append(f"- `{cname}/` ({fcnt} files)")

    if standalone_docs:
        lines.extend(["", f"## Standalone Reports ({len(standalone_docs)} files)", ""])
        for doc in standalone_docs:
            lines.append(f"- [{doc}]({doc})")

    lines.extend(["", f"## Tracking Items Ledger ({len(items)} items)", ""])
    if items:
        lines.append("| Item | Status | Created | Closed | Title |")
        lines.append("|---:|---|---|---|---|")
        for it in items:
            ttl = str(it.get("title") or "").replace("|", "/")
            lines.append(
                f"| #{it['number']} | `{it['status']}` | {ts_date(it.get('created_at'))} | "
                f"{ts_date(it.get('closed_at'))} | {ttl} |"
            )
    else:
        lines.append("*(No items loaded from bot-items.sqlite.)*")

    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Rebuild memory/audits/INDEX.md deterministically.")
    ap.add_argument("--audits-dir", default=None)
    ap.add_argument("--bots-root", default=None)
    ap.add_argument("--items-db", default=None)
    ap.add_argument("--self-bot", default=None, help="Bot folder name for tracking-item ledger lookup (optional)")
    ap.add_argument("--out", default=None, help="Output INDEX.md path (default: <audits-dir>/INDEX.md)")
    args = ap.parse_args(argv)

    audits_dir = os.path.abspath(os.path.expanduser(args.audits_dir or os.path.join(detect_bot_home(), "memory", "audits")))
    out_path = os.path.abspath(os.path.expanduser(args.out)) if args.out else os.path.join(audits_dir, "INDEX.md")
    try:
        content = render_index(
            audits_dir=audits_dir,
            bots_root=args.bots_root,
            items_db=args.items_db,
            self_bot=args.self_bot,
        )
        atomic_write_text(out_path, content, mode=0o600)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"OK rebuilt {out_path} ({len(content)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
