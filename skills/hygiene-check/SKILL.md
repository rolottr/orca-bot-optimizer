---
name: hygiene-check
description: Run read-only hygiene checks for expired waiting-item wakes, stale open bot_work rows, stale Look-Around suggestions, external PII or secret leaks, 0-byte markdown files, and loose permissions.
---

# Hygiene Check

Strictly read-only. Use this skill after finishing an audit, before closing a tracking item, or when your owner asks for a fleet or self-hygiene check.

## Checks to Run

1. **Stale waits, open work rows, and Look-Around suggestions:**
   - **With the companion toolkit** (resolve `TOOLS_DIR` from `memory/cli-roster.md` or `$BOT_OPTIMIZER_TOOLS`):
     ```sh
     test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/stale_wait_check.py" --bot <bot_folder> --strict
     ```
   - **Standalone mode:**
     - List all automations (`"${ORCA_CLI_COMMAND:-orca}" automations list --json`) and cross-check every `waiting` item for `<bot_folder>` in `bot-items.sqlite` (read-only `?mode=ro`): flag linked wakes that are missing, disabled, or have `once.by` in the past.
     - Cross-check open `bot_work` rows (`closed_at IS NULL` in `bot-work.sqlite`) against `dispatch_contexts.status` in `orchestration.db` (`?mode=ro`): flag rows whose dispatch is already terminal (`completed`, `released`, `failed`, `circuit_broken`, `canceled`).
     - Inspect open Look-Around suggestions in `bot-look-around.json` for references to already `done` or `canceled` item numbers (ignoring PR/issue references like `PR #123` or `org/repo#45`).

2. **PII, sensitive patterns, 0-byte files, and file permissions:**
   - **With the companion toolkit:**
     ```sh
     test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/audit_pii_lint.py" --strict memory/audits
     ```
     Pass `--allow-domain <your-domain>` (repeatable) or set `BOT_OPTIMIZER_ALLOW_DOMAINS` if your organization uses internal domains that are expected in private reports.
   - **Standalone mode:**
     - On POSIX hosts, verify every directory and file under `memory/audits/` has owner-only permissions (`0700` dirs / `0600` files, zero `go+rwx` bits).
     - Flag any 0-byte `.md` or artifact files (which indicate silent CLI crashes or failed redirects).
     - Scan text files for unexpected external email domains (filtering standard non-PII domains such as `example.com`, `example.org`, `users.noreply.github.com`, `iam.gserviceaccount.com`, and semver strings) and known API key prefixes without ever printing matched values in full.

3. **Audit index freshness (optional):**
   - When maintaining a fleet audit index under `memory/audits/INDEX.md`, rebuild it deterministically (`test -n "$TOOLS_DIR" && python3 -B "$TOOLS_DIR/rebuild_index.py"` if available) and keep it `0600`.

## Reporting

Report exact counts and affected item numbers or relative paths in plain language. Never mutate items, work rows, or files during a hygiene check until your owner approves the cleanup.
