![BotOptimizer: an Octopus Engineer mascot in brass goggles and a utility vest tuning sliders, wrenching a gear on a mini cube-bot, and inspecting a diagnostic checkmark card in front of a glowing telemetry board](docs/assets/social-preview.jpg)

# BotOptimizer for Orca

A shareable [Orca](https://github.com/stablyai/orca) bot package for **BotOptimizer**, an operational auditor and optimizer for your Orca bots.

Unlike machine-specific setups that hardcode local CLIs, model versions, or paths, **BotOptimizer discovers the agent CLIs and models configured in your own Orca installation on first run** (`orca agent installed` and `orca agent models`) and adapts its multi-model audit, meta-review, fix, and cross-family validation roster to whatever you actually have installed.

> **Orca Share Link (1-click install):** https://share.orca.dev/bots/share/7eb83ac634f14770b2c85db866013d8e

## What is included

This repository follows Orca's bot-sharing package layout (`dev.orca.bot-sharing/bot.json`, `SOUL.md`, and `skills/<name>/SKILL.md`), plus an optional cross-platform Python companion toolkit (`tools/`) and package validator (`scripts/validate_bot.py`):

| Path | Purpose |
| --- | --- |
| `dev.orca.bot-sharing/bot.json` | Orca bot-sharing manifest (`schemaVersion: 1`): bot name, mascot look, purpose, agent hint, all 5 declared skills, included daily bot-improvement schedule (`FREQ=DAILY;BYHOUR=9;BYMINUTE=0`), and first-run setup note |
| `SOUL.md` | Generic BotOptimizer persona, dynamic first-run CLI/model discovery flow, operational rules, 3-round fix–validate cap, and strict read-only guardrails |
| `skills/cli-discovery/SKILL.md` | Scans `orca agent installed --json` and `orca agent models --json`, excludes signed-out/errored CLIs, classifies models by underlying family, proposes an adaptive role roster (3+, 2, or 1 family), confirms provider data consent with the owner, and saves `memory/cli-roster.md` |
| `skills/fleet-audit/SKILL.md` | End-to-end read-only bot audit workflow: roster precheck, dossier collection, parallel independent passes across configured families, conflict verification, concise `report.md` (`<=200` lines), meta-review, and owner-only permissions |
| `skills/audit-playbook/SKILL.md` | Self-contained operational audit charter, 6 review dimensions, transcript/SQLite (`agent-session-domain.db`) read-only accounting rules, Orca CLI quirks, and strict output contract |
| `skills/fix-validate-loop/SKILL.md` | Owner-approved remediation loop: up-front acceptance matrix, independent cross-family validation, SHA-256 staging freeze, zero unvalidated tail edits, hard 3-round cap, and criterion-by-criterion close ledger |
| `skills/hygiene-check/SKILL.md` | Read-only sweep for expired waiting-item wakes, stale open `bot_work` rows, stale Look-Around suggestions, external PII/key leaks, 0-byte markdown files, and loose permissions |
| `tools/` | Optional cross-platform Python 3.9+ companion scripts (`discover_roster.py`, `build_bot_dossier.py`, `make_audit_prompt.py`, `make_meta_prompt.py`, `apply_staged.py`, `audit_pii_lint.py`, `rebuild_index.py`, `stale_wait_check.py`) with unit tests |
| `scripts/validate_bot.py` | Deterministic validator checking Orca `schemaVersion: 1`, safety patterns, privacy/PII leaks, hardcoded model/local-setup leakage, markdown links/anchors, git identity hygiene, and `--self-test` |

No personal memory, chat history, credentials, machine-specific paths, private domains, or hardcoded model versions are included.

> **Multi-provider privacy note:** When you approve a multi-model roster, BotOptimizer sends excerpts of the audited bot's files, items, and transcripts (which may include user or customer text) to the selected AI providers. BotOptimizer discloses this and asks for your confirmation during initial setup before sending anything.

## Dynamic CLI and model setup

On its first turn (or whenever you ask it to rescan), BotOptimizer inspects your local Orca host automatically:

1. Runs `orca agent installed --json` to list every agent CLI enabled in **Settings → Agents**.
2. Runs `orca agent models --json` to inspect available model IDs, defaults, supported reasoning efforts (`low`, `medium`, `high`, `xhigh`, `extra-high`, `max`), and any provider sign-in errors (signed-out CLIs are excluded and reported).
3. Groups detected models by underlying **model family** (including multi-provider CLIs like Cursor or OpenCode) so independent audit passes and fix/validation reviews do not accidentally share the same family or count unverified CLIs as distinct families.
4. Adapts cleanly to your setup:
   - **3+ known model families:** 3 parallel read-only audit passes across distinct families + high-effort meta-review + cross-family fixer/validator + fallback order.
   - **2 known model families:** 2 parallel read-only audit passes + meta-review + Family A fixer / Family B independent validator.
   - **1 known model family:** 2 focused fresh-context read-only audit passes + fresh-context adversarial validator (noting when cross-family review is unavailable).
5. Asks you to confirm or customize the roster and provider data consent before saving it to `memory/cli-roster.md`.

## Included daily improvement schedule

The Orca bot package (`dev.orca.bot-sharing/bot.json`) includes a read-only **Daily bot improvement audit** schedule (`FREQ=DAILY;BYHOUR=9;BYMINUTE=0`, in your local timezone). Orca imports packaged schedules **paused** by default so nothing runs before you review and turn it on in **Settings → Automations** (note: if you install via Option 2 or Option 3 by copying only `SOUL.md` and `skills/`, create the schedule manually in Orca or use the Orca Share Link / import flow to receive it automatically):

- Verifies `memory/cli-roster.md` exists (prompting for first-run CLI discovery, provider consent, and eligible bots if not).
- Runs a quick hygiene sweep (`hygiene-check`) and reports any hygiene findings separately without triggering unnecessary full audits.
- Picks the single owner-approved local Orca bot with no audit within the last 7 days (skipping group folders, sensitive bots without consent, and bots with open audits awaiting owner input) and runs one read-only `fleet-audit`, posting a concise P0/P1/P2 summary for your review.
- Stays completely quiet (`NO_REPLY`) when no eligible bot is older than 7 days and hygiene is clean, and never modifies another bot, repo, or schedule without your explicit approval.

## Install in Orca

Every skill in `skills/*/SKILL.md` is self-contained and works immediately even when installed via an Orca share link alone (without cloning this repository). Shell examples in skills target POSIX shells (macOS, Linux, Git Bash, or WSL); on native Windows PowerShell, use `Get-FileHash -Algorithm SHA256` and `python`.

### Option 1: Install via Orca Share Link (recommended)

Open Orca → **+** → **New bot** → **From a link…** and paste:

```text
https://share.orca.dev/bots/share/7eb83ac634f14770b2c85db866013d8e
```

Orca installs `SOUL.md`, all 5 skills, and the paused **Daily bot improvement audit** schedule cleanly.

### Option 2: Import from a local clone (recommended for GitHub users)

1. Clone this repository on your **local computer**:
   ```sh
   git clone https://github.com/rolottr/orca-bot-optimizer.git
   ```
2. In Orca's sidebar **Bots** section, click **+** → **New bot** → **Import from another app…**.
   - Select your **local computer** as the target host.
   - If Orca detects bots from other apps, click **From export** to switch to folder import.
3. Choose the cloned `orca-bot-optimizer` folder.
4. Name the bot `BotOptimizer`, choose any installed Orca agent you prefer, and click **Import**.
5. Review and approve the import plan in the bot's first chat so Orca installs `SOUL.md` and all 5 skills cleanly.

### Option 3: Copy directly into an Orca bot home

1. In Orca, create a new bot (**+** → **New bot** → **Start from scratch**) named `BotOptimizer` and note its home directory (for example `BOT_HOME="$HOME/.orca/bots/botoptimizer"`).
2. Clone this repository and copy `SOUL.md` and `skills/` into the new bot home:
   ```sh
   git clone https://github.com/rolottr/orca-bot-optimizer.git
   BOT_HOME="$HOME/.orca/bots/botoptimizer"   # replace with your bot's actual home folder
   test ! -e "$BOT_HOME/SOUL.md" && test ! -e "$BOT_HOME/skills"   # preflight: stop if files already exist
   cp orca-bot-optimizer/SOUL.md "$BOT_HOME/SOUL.md"
   mkdir -p "$BOT_HOME/skills"
   cp -R orca-bot-optimizer/skills/. "$BOT_HOME/skills/"
   ```
3. Orca links `skills/` into the agent skill directories automatically.

### Optional: Pair with the companion Python toolkit

If you cloned this repository and want deterministic dossier extraction, SHA-256 staged apply, PII linting, or stale-wait checks, tell BotOptimizer the absolute path to your cloned `tools/` directory during setup so it records `Toolkit path:` inside `memory/cli-roster.md` (desktop apps do not always inherit interactive shell `export`s). From a terminal you can also run them directly:

```sh
BOT_OPTIMIZER_TOOLS="/path/to/orca-bot-optimizer/tools"
test -n "$BOT_OPTIMIZER_TOOLS" && python3 -B "$BOT_OPTIMIZER_TOOLS/discover_roster.py" --format markdown
```

All scripts use Python 3.9+ standard library only (zero third-party pip packages required) and auto-detect Orca's data directory across macOS, Linux, and Windows (`ORCA_DATA_DIR`, Orca's `ORCA_USER_DATA_PATH`, or OS defaults, plus `--orca-data-dir`).

### Re-sharing via an Orca Share Link

From your installed bot's **Settings → Share** page, Orca exports a filtered bot package (`dev.orca.bot-sharing/bot.json`, `SOUL.md`, and `skills/<name>/` files), excluding repository-only directories such as `README.md`, `LICENSE`, `tools/`, `scripts/`, `docs/`, and `.github/`.

## Validation & Tests

Run the repository validator, its built-in negative self-tests, and the companion toolkit unit tests locally (also enforced in GitHub Actions CI across Linux, macOS, and Windows):

```sh
python3 scripts/validate_bot.py
python3 scripts/validate_bot.py --self-test
python3 -B -m unittest discover -s tools/tests -p 'test_*.py' -v
```

## License

MIT License — see [LICENSE](LICENSE).
