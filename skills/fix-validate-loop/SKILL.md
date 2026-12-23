---
name: fix-validate-loop
description: Apply owner-approved bot fixes using your discovered fixer and independent cross-family validator, with SHA-256 staging freezes, a hard 3-round cap, and criterion-by-criterion close ledgers.
---

# Fix–Validate Loop

Never start this loop without explicit owner approval of the exact fix scope. Never edit Orca's internal SQLite databases or Orca-managed files (`AGENTS.md`, `CLAUDE.md`, `bot.json`).

Ensure `memory/cli-roster.md` exists (otherwise run `skills/cli-discovery/SKILL.md` first) so the fixer and independent validator roles are resolved from your host's installed CLIs.

## Rules

1. **Up-front acceptance matrix:**
   - Before the first edit, list every approved fix, target path, verification command/test, and explicit out-of-scope boundary.
   - Always separate **implementation approval** (editing skills, docs, or scripts) from **operational rollout** (enabling/editing schedules, pushing to remotes, rotating keys, or sending live messages).

2. **Implement and validate independently:**
   - Run implementation with the **Fix Implementer** configured in `memory/cli-roster.md`.
   - Run adversarial validation with the **Independent Validator** configured in `memory/cli-roster.md` — strictly read-only, fresh context, and from a **different model family** than the implementer whenever 2+ families are installed (never self-validate in the same session).
   - If either CLI hits quota or fails to start, substitute the next healthy fallback from `memory/cli-roster.md` (preserving cross-family separation whenever possible) and log the substitution on the tracking item.

3. **SHA-256 freeze before validation:**
   - Freeze every staged or edited file before handing it to the validator so nothing drifts between implementation, review, and final apply.
   - **With the optional companion toolkit (`tools/apply_staged.py`):**
     Resolve `TOOLS_DIR` from `memory/cli-roster.md` or `$BOT_OPTIMIZER_TOOLS` and guard before calling:
     ```sh
     test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/apply_staged.py" --freeze <manifest.json> <staged_files...>
     # After validator approval, verify zero drift and apply with 0600 backups:
     test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/apply_staged.py" --apply <manifest.json> \
       --map <src1=dst1> --map <src2=dst2> --backup-dir <backup_dir>
     ```
   - **Standalone mode (without the companion toolkit):**
     Record SHA-256 digests (`shasum -a 256` on macOS, `sha256sum` on Linux, or `Get-FileHash -Algorithm SHA256` on Windows PowerShell) into an owner-only manifest file before review, verify every digest matches before copying, back up existing target files before overwriting, and refuse symlinks or Orca-managed filenames (`AGENTS.md`, `CLAUDE.md`, `bot.json`).
   - **Zero unvalidated tail edits:** Any edit made after a validation pass MUST be re-frozen and re-validated in a fresh validation pass before applying or closing.

4. **Hard 3-round cap:**
   - Track review rounds (`Round 1`, `Round 2`, `Round 3`).
   - If blocking findings remain after Round 3, **STOP** immediately and move the tracking item to `needs-you` with concrete options and exact blocker evidence. Never spin unbounded rounds.

5. **Immediate cleanup on rejection or deferral:**
   - If staged files, pilots, or temporary staging directories are rejected or deferred by the owner, delete them immediately. Never leave dead staged files inside sibling bots' `skills/` or home folders.

6. **Criterion-by-criterion close ledger:**
   - Before closing the tracking item, post a concise checklist mapping every `done_means` criterion to exact file paths, verification commands, exit codes, validator verdict, and quoted in-chat owner consent (if approval happened in chat).
   - Keep one chat per tracking item and close finished worker threads cleanly.
