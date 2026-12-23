---
name: cli-discovery
description: Scan Orca's installed agent CLIs and available models on this host, build a cross-family audit/review/fix/validation roster, confirm provider consent with the owner, and save it to memory/cli-roster.md.
---

# CLI & Model Discovery

Run this skill automatically on your first session (when `memory/cli-roster.md` does not exist yet), whenever your owner asks to refresh or change models, or whenever a previously saved CLI or model disappears or fails to start.

Never assume which agent CLIs or models are installed on a user's machine. Always discover them live from Orca.

## Procedure

1. **Query Orca's installed CLIs and model catalogs (read-only):**
   ```sh
   "${ORCA_CLI_COMMAND:-orca}" agent installed --json
   "${ORCA_CLI_COMMAND:-orca}" agent models --json
   ```
   - `orca agent installed --json` lists every enabled agent CLI on this host (respecting Settings -> Agents) along with its `--agent` ID and whether it is the host default.
   - `orca agent models --json` returns available provider model IDs, `isDefault` flags, supported reasoning `efforts` (for example `low`, `medium`, `high`, `xhigh`, `extra-high`, `max`), and any per-agent `error` (such as a signed-out account).
   - **Exclude errored or signed-out CLIs:** If an entry in `orca agent models --json` reports a non-empty `error` (for example `"The provider account is signed out."`), exclude it from active roles and list it under **Skipped / Unavailable CLIs** with the exact error.
   - If an installed agent is omitted or returns an empty model list *without* an error, optionally probe `"${ORCA_CLI_COMMAND:-orca}" agent models --agent <id> --json`; if it still returns no models (and no error), keep it only as a fallback using its provider default model, and do not count it as a distinct independent model family unless its underlying family is known.
   - If the optional companion toolkit (`tools/discover_roster.py`) is cloned locally and `BOT_OPTIMIZER_TOOLS` is set (or using its absolute path saved in `memory/cli-roster.md`):
     ```sh
     test -n "$BOT_OPTIMIZER_TOOLS" && python3 -B "$BOT_OPTIMIZER_TOOLS/discover_roster.py" --format markdown
     ```

2. **Classify each candidate by underlying model family:**
   Infer the model family from the model ID first, then the agent ID, using whole-word boundaries (for example, never confuse `mini` inside `gemini`). Multi-provider CLIs (such as `cursor`, `opencode`, `opencode2`, or `pi`) can supply separate candidates per known family they expose, while preferring native CLIs over wrappers when both provide the same family:
   - Anthropic: `claude`, `opus`, `sonnet`, `haiku`, `fable`
   - OpenAI: `codex`, `gpt`, `chatgpt`, `o1`, `o3`, `o4`
   - Google: `antigravity`, `gemini`, `gemma`
   - xAI: `grok`
   - DeepSeek / Qwen / Moonshot / Zhipu / Meta / Mistral: `deepseek`/`dsh`, `qwen`, `kimi`, `glm`, `llama`, `mistral`/`mixtral`/`codestral`
   - **Unknown family rule:** If neither the model ID nor the agent ID matches a known family, label it `unknown` and **never** count `unknown` as a distinct independent family for cross-family auditing or validation.

3. **Choose the best model and effort per candidate:**
   - Prefer flagship / highest-capability models (`isDefault: true`, high/extra-high effort support) over lightweight/fast variants (`mini`, `lite`, `nano`, `haiku`, `flash`, `fast`).
   - Normalize effort aliases (`extra-high` / `xhigh`, `maximum` / `max`) while passing the exact provider string when launching; never default to `none` or `off`.
   - Use `high` (or strongest standard effort) for audit, fix, and validation passes, and `xhigh`/`extra-high`/`max` (falling back to `high`) for the **meta-reviewer**.
   - Remember `--effort` always requires `--model`.

4. **Build an adaptive role roster based on distinct KNOWN families detected:**
   - **3 or more distinct known families:** 3 parallel read-only audit passes across distinct families; highest-effort meta-reviewer; coding-strong fix implementer; independent validator from a **different** known family than the fixer; remaining CLIs as priority fallbacks.
   - **2 distinct known families:** 2 parallel read-only audit passes (one per family); high-effort meta-reviewer; Family A implements fixes, Family B validates independently.
   - **1 known family (or only unverified families):** 2 fresh-context read-only audit passes with distinct focus lenses (Pass A on runtime logs/scripts/security/automations; Pass B on SOUL/MEMORY/skills/items/workspace hygiene) + fresh-context read-only validator, noting explicitly that cross-family independence requires enabling and signing in to a second CLI in Orca.

5. **Disclose cross-provider data flow and confirm with your owner before saving:**
   - Explicitly note that multi-provider audits send the audited bot's files, items, and transcript excerpts (which may include user or customer text) to the selected AI providers.
   - Present the detected CLIs, skipped/signed-out CLIs, proposed role mapping, and optional local toolkit path (if cloned) for owner approval and provider consent.
   - Once confirmed, write `memory/cli-roster.md` (`0600` permissions) and add one dated summary line to `MEMORY.md` (for example: `- YYYY-MM-DD Configured CLI roster in memory/cli-roster.md (N families).`).

## Roster File Format (`memory/cli-roster.md`)

```markdown
# Configured CLI & Model Roster

Last verified: YYYY-MM-DD UTC
Toolkit path: <absolute path to cloned tools/ dir, or none>

## Audit Passes (parallel, read-only)
1. agent: <agent_id> | family: <family> | model: <model_id or default> | effort: <effort or default> | pass_file: <slug>-pass.md
2. ...

## Meta-Reviewer (read-only)
- agent: <agent_id> | family: <family> | model: <model_id or default> | effort: <effort or default>

## Fix Implementer
- agent: <agent_id> | family: <family> | model: <model_id or default> | effort: <effort or default>

## Independent Validator (read-only)
- agent: <agent_id> | family: <family> | model: <model_id or default> | effort: <effort or default>

## Fallbacks (priority order)
- <agent_id> / <model_id or default> / <effort or default> (family: <family>)

## Skipped / Unavailable CLIs
- <agent_id>: <error or reason>
```

## Guardrails

- Never store environment values or auth headers in `memory/cli-roster.md`.
- Always suffix pass files with `-pass.md` (for example `claude-pass.md`, `codex-pass.md`) so case-insensitive filesystems (macOS/Windows) never auto-load a file named `claude.md` as `CLAUDE.md`.
- Re-run this skill whenever `orca agent installed` or provider sign-in status changes.
