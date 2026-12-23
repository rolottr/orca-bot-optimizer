#!/usr/bin/env python3
"""Generate a read-only CLI audit prompt for an Orca bot from skills/audit-playbook/SKILL.md."""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _orca_paths import atomic_write_text, claude_project_slug, default_bots_root, detect_bot_home

BOT_FOLDER_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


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


def _strip_frontmatter(text):
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            return text[end + 5:].lstrip()
    return text


def resolve_playbook_path(playbook_path=None):
    if playbook_path:
        return os.path.abspath(os.path.expanduser(playbook_path))
    env_p = os.environ.get("BOT_OPTIMIZER_PLAYBOOK")
    if env_p:
        return os.path.abspath(os.path.expanduser(env_p))
    candidates = [
        os.path.join(detect_bot_home(), "skills", "audit-playbook", "SKILL.md"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills", "audit-playbook", "SKILL.md"),
    ]
    for cand in candidates:
        if os.path.isfile(cand):
            return cand
    raise FileNotFoundError(f"Audit playbook SKILL.md not found in: {candidates}")


def load_playbook(playbook_path=None):
    path = resolve_playbook_path(playbook_path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Playbook missing: {path}")
    with open(path, "r", encoding="utf-8") as fh:
        return _strip_frontmatter(fh.read()).strip()


def build_prompt(bot_folder, dossier_dir, bots_root=None, playbook_path=None, claude_projects_dir=None, focus=None):
    validate_bot_folder(bot_folder)
    bots_root = os.path.abspath(os.path.expanduser(bots_root or default_bots_root()))
    claude_projects_dir = os.path.abspath(os.path.expanduser(claude_projects_dir or "~/.claude/projects"))
    real_bots_root = os.path.realpath(bots_root)
    bot_home = os.path.join(bots_root, bot_folder)
    real_bot_home = os.path.realpath(bot_home)
    if os.path.commonpath([real_bots_root, real_bot_home]) != real_bots_root or real_bot_home == real_bots_root:
        raise ValueError(f"bot_folder escapes bots_root: {bot_folder!r}")
    bot_json_path = os.path.join(bot_home, "bot.json")
    if not os.path.isfile(bot_json_path):
        raise FileNotFoundError(f"bot.json missing: {bot_json_path}")
    with open(bot_json_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    bot_name = meta["name"]
    bot_id = meta["id"]
    bot_agent = meta.get("agent", "unknown")

    playbook = load_playbook(playbook_path=playbook_path)
    claude_proj = os.path.join(claude_projects_dir, claude_project_slug(real_bot_home))
    claude_note = (
        f"- Native Claude JSONLs: `{claude_proj}`"
        if os.path.isdir(claude_proj)
        else "- No native Claude project folder detected for this bot."
    )
    focus_block = f"\n\n## Pass Focus Lens\nPrioritize deep inspection of: {focus}\n" if focus else ""

    prompt = f"""You are conducting a thorough, **strictly READ-ONLY** operational audit of the Orca bot **{bot_name}** (`bot:{bot_id}`, agent=`{bot_agent}`, folder=`{bot_folder}`).

## Strict Rules
- **READ-ONLY ONLY.** Do NOT edit, create, or delete any files anywhere. Do NOT run any mutating `orca`, `git`, `gh`, or external commands (exempting a supervised worker's own completion report back to its coordinator). Only read files and run read-only inspection commands (`ls`, `grep`, `git -C <repo> status --short -uall`, read-only Python).
- Every finding MUST cite concrete evidence (exact file paths, item numbers, session IDs, counts, or quotes). Distinguish observed facts from hypotheses.
- **Length budget:** Target **`<=180` lines** (**hard cap `<=200` lines**). Keep your final report crisp, dense, and directly actionable with zero preamble or closing methodology footer.

## Where to Inspect
1. **Bot home directory:** `{bot_home}/`
   - `SOUL.md`, `MEMORY.md`, `bot.json`, `AGENTS.md`
   - `memory/` (topic files, journals, broken links, stale or contradictory entries)
   - `skills/` (freshness, bloat, broken paths, missing skills)
   - `scripts/` and `.orca/bot-tools.json` (audit executable scripts for bugs; report MCP tool config shape only without raw values)
   - `work/` or `scratch/` (recurring specs, fix rounds, stale artifacts)
2. **Pre-extracted Orca dossier:** `{dossier_dir}/`
   - `home_inventory.json` and `collection_health.json`
   - `transcript_digest.md` and `sessions_map.json`
   - `items_summary.md` and `items.json`
   - `work.json`, `chats.json`, `look-around.json`, `automations.json`, and `orchestration_summary.json`
3. **Native execution logs (targeted inspection only — never dump huge raw JSONLs):**
   {claude_note}
   - Any native transcript paths listed inside `{dossier_dir}/transcript_digest.md`.
4. **Repos/projects this bot touches (read-only `git status --short -uall` / `git log` if referenced in SOUL/MEMORY/items).**
{focus_block}
## Audit Playbook
{playbook}

## Output
Return ONLY your final structured Markdown audit report following the Output Contract above (`<=180` lines target, hard cap `<=200` lines).
"""
    return bot_name, prompt


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate a read-only CLI audit prompt for an Orca bot.")
    ap.add_argument("bot_folder")
    ap.add_argument("dossier_dir")
    ap.add_argument("out_prompt_path")
    ap.add_argument("--bots-root", default=None)
    ap.add_argument("--playbook", default=None)
    ap.add_argument("--focus", default=None, help="Optional lens for single-family split passes")
    args = ap.parse_args(argv)
    try:
        bot_name, prompt = build_prompt(
            args.bot_folder,
            args.dossier_dir,
            bots_root=args.bots_root,
            playbook_path=args.playbook,
            focus=args.focus,
        )
        atomic_write_text(args.out_prompt_path, prompt, mode=0o600)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote audit prompt for {bot_name} -> {args.out_prompt_path} ({len(prompt)} chars)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
