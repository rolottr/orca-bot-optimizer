---
name: fleet-audit
description: Run a reproducible multi-CLI read-only Orca bot audit using your discovered CLI roster, dossier extraction, independent passes, conflict verification, meta-review, and privacy/permission checks.
---

# Fleet Audit

Strictly read-only against the target bot, its repositories, and Orca's databases. Read `skills/audit-playbook/SKILL.md` before starting, and make sure `memory/cli-roster.md` exists (if not, run `skills/cli-discovery/SKILL.md` first).

> **Multi-provider data notice:** Running audit passes sends sanitized excerpts of the target bot's config, items, and transcripts to each selected AI provider in `memory/cli-roster.md`. Confirm provider consent with your owner before auditing bots that handle sensitive or customer data.

## Procedure

1. **Roster & quota precheck:**
   - Read `memory/cli-roster.md` (including any saved local `Toolkit path`) and verify `"${ORCA_CLI_COMMAND:-orca}" agent installed --json` confirms every planned audit CLI is still enabled.
   - If a configured CLI is unavailable, signed out, hits quota, or fails to start, substitute the next healthy fallback from `memory/cli-roster.md` (or re-run `cli-discovery`) and record the substitution on the tracking item.

2. **Extract a read-only dossier for the target bot:**
   - Identify the target bot folder under `~/.orca/bots/<bot_folder>` and read its `bot.json` for exact `id`, display `name`, and configured `agent`.
   - Create an owner-only dossier folder (`chmod 700` on POSIX) under your scratch directory or `memory/audits/<slug>/`.
   - **If the optional companion toolkit (`tools/`) is cloned locally** (resolve `TOOLS_DIR` from `memory/cli-roster.md` or `$BOT_OPTIMIZER_TOOLS`; guard with `test -n "$TOOLS_DIR"`):
     ```sh
     test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/build_bot_dossier.py" <bot_folder> <dossier_dir>
     ```
     Check stdout and `collection_health.json` for warnings or collection errors before proceeding.
   - **Standalone mode (when installed via Orca share link without the companion toolkit):**
     Gather the equivalent read-only evidence using Orca CLI and bounded Python queries (`sqlite3` URI `?mode=ro` with `PRAGMA query_only = ON`; never write to Orca's SQLite files):
     - Bot home inventory: `SOUL.md`, `MEMORY.md`, `bot.json`, `AGENTS.md`, `skills/`, `scripts/`, `memory/`, and `.orca/bot-tools.json` (report tool names and shape only; never print raw values).
     - Chats: `"${ORCA_CLI_COMMAND:-orca}" bot chats --bot "<bot_uuid>" --all --json` (prefer the UUID from `bot.json` to avoid duplicate-name collisions).
     - Items: `"${ORCA_CLI_COMMAND:-orca}" bot item list --bot "<bot_uuid>" --all --limit 100 --json` and follow `--cursor` until no next page remains (never omit `--bot`, otherwise Orca lists your own items instead of the target bot's).
     - Automations: `"${ORCA_CLI_COMMAND:-orca}" automations list --json` and filter in Python by `(a.get("bot") or {}).get("botId") == bot_id` (there is no `--bot` flag).
     - Work history (`bot-work.sqlite`), Look-Around state (`bot-look-around.json`), orchestration handoffs (`orchestration.db`), and recent session journals (`agent-session-domain.db` -> `journal_items`), capped to `<=4 KB` per probe.

3. **Prepare the read-only audit prompt:**
   - Combine the target bot identity, dossier paths, bot home path, and the full charter, 6 operational dimensions, and Output Contract from `skills/audit-playbook/SKILL.md`.
   - With the companion toolkit:
     ```sh
     test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/make_audit_prompt.py" <bot_folder> <dossier_dir> <dossier_dir>/audit_prompt.md
     ```

4. **Run parallel independent read-only audit passes:**
   - Launch one fresh, isolated session per audit pass configured in `memory/cli-roster.md`.
   - **Recommended tracked execution via Orca workers:**
     ```sh
     "${ORCA_CLI_COMMAND:-orca}" orchestration worker-start \
       --worktree current --agent "<agent>" --model "<model>" --effort "<effort>" \
       --spec-file "<dossier_dir>/audit_prompt.md"
     ```
     (Omit `--model` and `--effort` only when the roster entry uses `default`.)
     - Note: `worker-start` has no hard read-only sandbox flag — read-only behavior is enforced by the audit prompt and verified afterward. Exempt standard worker completion reporting (`worker_done` / orchestration reply) from the prompt's ban on mutating `orca` commands.
     - Once each worker finishes, collect its final report into `memory/audits/<slug>/<pass_file>` using `"${ORCA_CLI_COMMAND:-orca}" orchestration worker-read --dispatch "<dispatch_id>" --source auto` (always suffix pass filenames with `-pass.md`; never name a file `claude.md`).
   - **Alternative raw CLI execution:** If launching configured CLIs directly in non-interactive read-only mode, write `<dossier_dir>/run-manifest.json` recording agent, family, model, effort, start/end UTC, exit code, output path, byte size, and any substitution so crashes or 0-byte outputs are caught immediately.

5. **Spot-verify conflicts and single-pass claims:**
   - Reconcile discrepancies across passes and verify high-severity single-pass claims directly against the dossier or raw bot files:
     - Verify `tool-call` inputs from `agent-session-domain.db` `journal_items.payload_json["body"]["input"]` (never top-level `payload_json`).
     - Verify `once` automations via `once.by` and `enabled` (never treat `nextRunAt: null` on a `once` automation as broken).
     - Reconcile pending `msg_item_*` handoffs against sibling `bot-items.sqlite` statuses before flagging them open.
     - Filter non-PII email patterns (`example.com`, `example.org`, `users.noreply.github.com`, `iam.gserviceaccount.com`, semver strings) out of PII counts.

6. **Aggregate into `memory/audits/<slug>/report.md`:**
   - Follow the Output Contract in `skills/audit-playbook/SKILL.md` strictly (`<=180` lines target, hard cap `<=200` lines).
   - Tag every finding with which passes surfaced it and mark live-verified items as `verified`.

7. **Run an independent meta-review:**
   - Use the **Meta-Reviewer** configured in `memory/cli-roster.md` (read-only, fresh context) to inspect the playbook, dossier, individual `*-pass.md` files, and `report.md`.
   - With the companion toolkit:
     ```sh
     test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/make_meta_prompt.py" "<Bot Name>" <slug> <dossier_dir> <dossier_dir>/meta_prompt.md
     ```
   - Save the meta-review to `memory/audits/<slug>/meta-review.md` (`<=100` lines), fix any factual, arithmetic, or aggregation slips in `report.md`, and record durable local process lessons in `memory/audit-lessons.md` (keeping `SOUL.md` unchanged unless your owner asks).

8. **Lock permissions, verify hygiene, and summarize:**
   - On POSIX hosts, lock audit artifacts to owner-only access (`chmod -R go-rwx memory/audits`).
   - Verify zero 0-byte `.md` files, zero leaked sensitive patterns, and zero unexpected external emails using `skills/hygiene-check/SKILL.md` (or `"$TOOLS_DIR/audit_pii_lint.py" --strict memory/audits` and `"$TOOLS_DIR/rebuild_index.py"` when `TOOLS_DIR` is configured).
   - Post a concise prioritized summary (P0 / P1 / P2) on the tracking item and wait for explicit owner approval before changing anything on the audited bot.
