---
name: setting-up-cyber-verification
description: "Sets up Anthropic Cyber Verification Program (Defense Access) access: workspace-scoped API key, shell env vars on macOS zsh and Windows PowerShell, opt-in cvp/cvp-off switch, and a key-safe verify check. Use when onboarding, rotating an expiring key, or debugging 401/404/Ineligible CVP errors."
---

# Setting Up Cyber Verification

## Contents

- [Constraints](#constraints) • [Quick start](#quick-start) • [Workflow](#workflow) • [Verification](#verification)

## Constraints

1. **Never** ask for, paste, print, log or commit an API key. The script reads keys only from the environment and reports `set`/`empty`.
2. Account values (org ID, workspace ID, expiry, status notes) go in gitignored `docs/private/`, never in committed files.
3. The key lives in the user's shell config (`~/.zshrc`, Windows user env vars), not in the repo. Use the opt-in `cvp` function so the key does not override subscription login in every shell.
4. Do not recommend `cvp` + `claude` directly as the normal path; it is uncapped pay-per-token. Point users to `headless` first and warn about cost if they insist.
5. Console steps (workspace, grant toggle, key creation) are done by the user; the agent cannot run `cvp` for them because it changes only their own shell.

## Operating model (recommended)

The user works in a normal **Pro-login** session. The agent in that session runs any CVP
(Defense Access) work only through `headless`, never by exporting the key or running `cvp`:

1. The key stays in `~/.zshrc` as `CVP_ANTHROPIC_API_KEY`; `headless` passes it to one child process only.
2. Each run is capped (default 10 turns, $1; hard ceiling 25 turns, $5) and read-only (`Read Grep Glob`).
3. The agent must **not**: use `--allow-over-cap`, widen `--allowed-tools`, raise caps, use `--dangerously-skip-permissions`, export `ANTHROPIC_API_KEY`, or chain unattended runs. Those need an explicit human instruction per run.
4. Full output goes to gitignored `evidence/cvp-runs/`; the agent relays a short summary and the file path, not the whole output.
5. After every run the agent reminds the user to check Console > Settings > Workspaces > `security-testing` (This month) and Spending & usage, and reports the key-expiry note.

## Quick start

```bash
python3 scripts/setting_up_cyber_verification.py status          # which vars are set
python3 scripts/setting_up_cyber_verification.py setup --dry-run # preview; idempotent
python3 scripts/setting_up_cyber_verification.py setup           # macOS/Linux zsh
python3 scripts/setting_up_cyber_verification.py setup --shell powershell [--profile PATH]
python3 scripts/setting_up_cyber_verification.py verify          # one tiny API call
python3 scripts/setting_up_cyber_verification.py headless "<prompt>" [--max-turns 10] [--max-budget-usd 1]  # capped run
python3 scripts/setting_up_cyber_verification.py cli             # tiny `claude -p` call (needs cvp)
```

## Workflow

1. Read [references/setup-guide.md](references/setup-guide.md) for the Console steps (dedicated workspace, grant Active, workspace-scoped key with expiry) and have the user complete them.
2. Run `setup --dry-run`, then `setup`. It only adds what is missing (vars with empty values, `cvp`, `cvp-off`) and never overwrites.
3. The user fills in the values in their shell config, opens a **new** terminal, runs `cvp`, then starts `claude` from that shell and checks `/status`.
4. Run `verify`. HTTP 200 proves only that the key authenticates; confirm the grant is **Active** in Console > Settings > Programs.
5. Record account specifics in `docs/private/cvp-setup.local.md` (confirm `.gitignore` covers `/docs/private/`).

## Cost safety

A spend limit may only alert, so enforce hard caps: use `headless` (turn and dollar caps per run), keep the prepaid balance small with auto-reload off, and check the workspace spend after every run. Details in [references/setup-guide.md](references/setup-guide.md).

## Verification

- `status` shows the CVP vars `set` and expiry days left; `verify` prints `OK: HTTP 200`.
- Failures: see the troubleshooting table in [references/setup-guide.md](references/setup-guide.md) (401, 404, Ineligible, Programs tab missing).
- Rotation: recreate the key before `CVP_KEY_EXPIRY`, update the env var, rerun `verify`.
