---
name: audit-playbook
description: Evidence-backed operational audit charter, 6 review dimensions, Orca CLI/SQLite accounting rules, and strict output contract for read-only Orca bot audits.
---

# Orca Bot Audit Playbook

Use this playbook as the standing standard for every read-only audit pass and final aggregated report.

## Core Read-Only Audit Charter

1. **Strictly read-only and local-only.**
   - Never create, edit, or delete files on the target bot or its repositories.
   - Never run mutating `orca`, `git`, `gh`, or external commands (exempting a supervised worker's own completion report back to its coordinator), and avoid live network probes.
   - Cap total shell commands per pass to `<=15` (including `<=12` small independent one-shot Python batches of `<=2 KB` each). Bundle file reads and grep checks into compact scripts rather than burning one command per `cat`/`sed`/`awk` call.
   - Cap each command's stdout to `<=4 KB` / `<=80` lines of structured summary, and guard nullable JSON fields (`(obj.get("title") or "")`).
   - Scope repository scans strictly to repositories referenced in the target bot's `SOUL.md`, `MEMORY.md`, or items.
   - Never print raw auth values, keys, or refs from `.orca/bot-tools.json` or config files; report presence and structural shape only.

2. **Evidence-backed claims only.**
   - Cite exact file paths, line numbers, item numbers, session IDs, counts, or direct quotes.
   - Label all timestamps in UTC and distinguish observed facts from hypotheses.
   - Verify the enclosing heading before flagging a doc line as wrong, and check `.git/FETCH_HEAD` before attributing defects to a cached remote branch.

3. **Deep operational and security verification:**
   - **Bot-owned and repo-resident scripts:** Inspect executable scripts in `scripts/`, `skills/*/scripts/`, and bot-authored repo scripts for pre-render deletes, unintended global mutations, swallowed errors, or regex bypasses; run in-memory negative tests when reviewing classifiers.
   - **Consent, destructive ordering, and read-only side effects:** Check exact chat turns before and after destructive or remote actions (including `You said in chat:` entries), verify pre/post state deltas, and flag supposedly read-only probes that mutate state.
   - **Automations and `once` semantics:** `nextRunAt: null` is normal on Orca `once` automations; inspect `once.by` (epoch ms) and `enabled` instead. When an automation switched agent or model, compare pre- vs post-switch output completeness, item-creation parity, and token cost. Inspect exit-0 mutating commands for masked errors (such as a trailing command hiding a failed kill or remove).
   - **Closed-loop remediation and item hygiene:** Verify confirmed P0/P1 findings have linked follow-ups; inspect every open `planned` item for missing handoff or wake; parse `items.json` status events via `json.loads` to check `"forced": true` closures; check recent `done` items against their `done_means` criteria; flag large-file read truncations (`46,080` bytes) on review bots.
   - **Untrusted-input boundaries:** For bots ingesting external mail, webhooks, PRs, or scraped web content with write/shell/send access, audit permission profiles, untrusted-data framing in prompts, and autonomous mutation guardrails.
   - **Cross-bot and shared-template consistency:** Verify sibling bots' names against `~/.orca/bots/*/bot.json`, reconcile pending `msg_item_*` handoffs against sibling item statuses, check whether a fix in one repo left a shared starter/template unpatched, and check Look-Around dismissals before escalating replaced suggestions.
   - **Privacy, permissions, and redaction:** Audit `memory/`, scratch artifacts, and open items for leaked customer emails (filtering non-PII domains like `example.com`, `example.org`, `users.noreply.github.com`, `iam.gserviceaccount.com`, and semver strings), sensitive key prefixes, and loose file permissions (`0644` vs `0600` on sensitive files).

4. **Accurate transcript and metric accounting (coordinator + workers):**
   - Separate coordinator sessions from worker sessions (`bot-work.sqlite` `bot_work` / `orchestration.db` `dispatch_contexts`) and never classify multi-bot group rooms (`bot-group-member-*`) as 1:1 chats.
   - Reconcile ranked error signatures against per-session error counts for both coordinators and workers before blaming a single session.
   - **Session journal SQLite layout:** Orca stores session journals in `agent-session-domain.db` (table `journal_items`, key columns `session_id`, `ordinal`, `kind`, `payload_json`, `output_blob`, plus `agent_session_records` for session metadata). Parse `tool-call` inputs from `payload_json["body"]["input"]` (never top-level `payload_json`), decompress zstd `output_blob` before treating empty heads as unknown errors, and in native Claude JSONL logs count `tool_use` only on `type == "assistant"` records.

## Six Operational Dimensions to Audit

1. **Recurring Issues & Hiccups:** Owner pushback or corrections, untracked chat requests, repeated rework rounds, tool/hook/CLI failures, stale handoffs, provider stalls, context bloat (peak tokens, outputs >10 KB, image base64 bloat, polling loops).
2. **Validations -> Scripts / Linters / Static Analysis:** Manual checks, repeated review failures, or drifted helper scripts that should become single deterministic scripts or validators.
3. **Skills Audit (Existing & Missing):** Freshness, bloat, broken links, stale rules contradicting newer `MEMORY.md` facts, or repeated boilerplate that deserves a concise skill.
4. **`SOUL.md`, `MEMORY.md` & `memory/` Audit:** Contradictions with recent owner decisions, stale facts, dead links, duplicate journal entries, and memory bloat.
5. **Schedules, Look-Around & Automations:** Look-Around cadence/focus (`orca bot look-around set`), ROI, repeated suggestion loops, hook rejection rates (separate Orca harness issues from bot-local bugs), automation ownership vs mentions, `precheck` opportunities (pair SHA prechecks with rotating coverage if unchanged-head runs still catch real defects), and chat/dispatch hygiene (preserve active multi-bot group rooms).
6. **Repo, Workspace & Privacy Hygiene:** Always run `git status --short -uall`, check extra branches across managed repos while distinguishing unmerged vs squash-merged branches, check commit authors before attributing uncommitted work to the bot, and flag stale scratch dirs, unclosed dispatches, loose permissions, or expiring OAuth setups.

## Verified Orca CLI & Read-Only SQLite Quirks

- `orca automations list --json` has **no `--bot` flag** — list all and filter by `(a.get("bot") or {}).get("botId")` in Python.
- `orca bot item list` requires `--bot <bot_uuid>` to inspect another bot's items (default page size 50; pass `--limit 100 --all --json` and follow `--cursor`).
- `orca bot item show` paginates with **`--after`** (not `--cursor`).
- `orca bot chats --bot <bot_uuid_or_name> --all --json` accepts either UUID or display name — prefer the **UUID** from `bot.json` so duplicate display names never collide.
- `orca bot look-around set --off | --on | --every <interval> | --focus '<text>'` (there is no `look-around show` subcommand).
- `orca orchestration send` never accepts `--item` and `--chat` together; pick one target. For blind validation or a fresh independent audit pass, always start a fresh worker (`worker-start`) rather than continuing an earlier worker session.
- Cross-bot `orca bot work` is denied — each bot only manages its own work rows.
- `orca bot memory forget --fact '<exact words>'` — always single-quote the value in POSIX shells (write an apostrophe as `'\''`).
- Read-only SQLite access must verify the file exists and open via SQLite URI `?mode=ro` with `PRAGMA query_only = ON` (falling back to `?mode=ro&immutable=1` only on `"unable to open database file"` when no `-wal` sidecar exists, never on `"database is locked"`).
- Orca data directory by OS (overrideable via `ORCA_DATA_DIR` or Orca's `ORCA_USER_DATA_PATH`): macOS `~/Library/Application Support/orca`, Linux `${XDG_CONFIG_HOME:-~/.config}/orca` (or `~/.local/share/orca`), Windows `%APPDATA%\orca`.

## Output Contract (STRICT)

- Target **`<=180` lines**, hard cap **`<=200` lines**.
- Zero conversational preamble, zero closing methodology/audit-limits footer, zero follow-up skill offers.
- Required sections:
  1. **Executive Summary** (3–5 bullet takeaways with verified metrics)
  2. **Top Prioritized Improvements** (P0 / P1 / P2 — each with Problem + Evidence, Concrete Fix, Expected Impact)
  3. **Category Breakdown:**
     - 1. Recurring Issues & Hiccups
     - 2. Validations -> Scripts / Static Analysis
     - 3. Skills (Create / Update / Retire)
     - 4. `SOUL.md` & `MEMORY.md` Updates
     - 5. Schedules, Automations & Hygiene
