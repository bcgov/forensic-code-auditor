# CVP Setup Guide

## Contents

- [Why](#why) • [Steps](#steps) • [Key handling](#key-handling) • [Verify](#verify) •
  [Hard caps for API-billed runs](#hard-caps-for-api-billed-runs) •
  [Recommended workflow](#recommended-workflow-pro-session-orchestrates-cvp-runs-headless) •
  [Reading /status](#reading-status-which-credential-is-this-session-using) •
  [Troubleshooting](#troubleshooting) • [Containment](#containment)

Generic, shareable steps for using Anthropic's Cyber Verification Program
(Defense Access) with this project. **No account identifiers or secrets belong
in this file.** Account-specific values live in `docs/private/` (gitignored).

## Why
Defense Access lets approved orgs run security work (vulnerability triage,
malware analysis, detection engineering, IR) through a dedicated workspace.
Approval alone does nothing: the grant must be assigned to a workspace and be
**Active**, and traffic must be sent through that workspace.

## Steps
1. Sign in to the Claude Console as an org Admin/Owner.
2. **Workspaces** (Settings > Workspaces): create a dedicated workspace. The
   Default workspace cannot use the program.
3. **Programs** (Settings > Programs): open *Cyber Verification Program*.
4. In the *Workspaces* table click your workspace > **Add grant** > select
   Defense Access > set **Active**.
5. **Make the workspace eligible (observed 2026-12-01).** On Settings > Programs the
   workspace showed **Not active**, and on the grant page it showed **Ineligible**
   even with Access toggled on. Click the workspace and set its API key
   expiry (a short one, e.g. 7 days, worked). The badge then cleared. Re-open
   Settings > Programs afterwards and confirm no "Not active" / "Ineligible" badge.
   Rotating the key means redoing this check.
6. Check the *Qualifications* panel; fix any unmet requirement it flags.
   The grant page (Settings > Programs > CVP) shows an **Access** toggle and an
   **API key expiry** column per workspace. A workspace can be toggled on yet
   still show **Ineligible** until its requirements are met. The expiry column
   (shows a warning when "Not set") is the likely one: click **Set expiry** for
   the workspace and choose a date, then re-check the status.
7. In Console > API keys, create a key **scoped to that workspace**.
8. Store the key outside the repo (see below), then verify.

## Key handling
- Put the key in your shell profile, never in a tracked file:
  ```sh
  # ~/.zshrc
  export ANTHROPIC_API_KEY="sk-ant-..."   # workspace-scoped CVP key
  ```
  Then `source ~/.zshrc`.
- `.env` / `.env.*` are already gitignored in this repo.
- Claude Code: a Console API key overrides subscription login; run `/status`
  to confirm which credential is in use.

### Windows (PowerShell)
```powershell
setx CVP_ANTHROPIC_API_KEY "sk-ant-..."   # new terminals only; do not commit
setx CVP_WORKSPACE_ID "wrkspc_..."
setx CVP_KEY_EXPIRY "YYYY-MM-DD"
```
Then add the `cvp` / `cvp-off` functions to `$PROFILE`
(`python3 scripts/setting_up_cyber_verification.py setup --shell powershell` prints them).
Restart the terminal and IDE after changing variables; running processes keep old values.

### macOS (zsh)
`setup` appends the variables and functions to `~/.zshrc`; fill in the values,
`source ~/.zshrc`, run `cvp`, then launch `claude` from that shell.

## Verify
```sh
curl -s https://api.anthropic.com/v1/messages \
  -H "x-api-key: $ANTHROPIC_API_KEY" \
  -H "anthropic-version: 2023-06-01" \
  -H "content-type: application/json" \
  -d '{"model":"claude-sonnet-5-5","max_tokens":16,"messages":[{"role":"user","content":"ping"}]}'
```
A 401 means the key/SSO is wrong or not workspace-scoped; a 404 on the model
means the request is not hitting the grant's workspace.

## Hard caps for API-billed runs
A workspace spend limit may only send an email; it may not stop requests. Do not rely on
it. Layer these:
- **Prepaid balance, auto-reload off** (Console > Billing): the balance is the ceiling. Keep it small.
- **Per-run caps** for headless runs: `claude -p "..." --max-turns 10 --max-budget-usd 1`
  (the budget flag only works with `-p` and is checked client-side between turns), or use
  `python3 scripts/setting_up_cyber_verification.py headless "<prompt>"`, which applies
  defaults and prints a spend-check reminder when the run ends.
- **Baseline cost (observed):** a one-word `say hi` run exceeded a $0.05 budget, because the
  session loads a large system prompt, rules and MCP tools. Real audits cost far more; start
  with `--max-budget-usd 1` and adjust from the dashboard.
- **After every run**, open Console > Settings > Workspaces > `security-testing` (This month)
  or Spending & usage. Make this a habit for the first runs to learn what one audit costs.
- **Do not** use `--dangerously-skip-permissions` for long unattended runs.
- **Kill switch:** delete the key in Console > Keys; use stops immediately.
- A usage/cost Admin API exists for organizations, but it needs a separate admin key with
  broad powers and may be unavailable on individual orgs, so this skill does not call it.
  Check the dashboard manually instead.

## Recommended workflow: Pro session orchestrates, CVP runs headless
Work interactively on your Pro login. Ask the Pro session to run CVP jobs through
`headless`: it injects the CVP key into a single child process (no `cvp`, no exported key),
enforces turn and dollar caps with hard ceilings, restricts tools to read-only, saves output
to `evidence/cvp-runs/`, and ends with a spend-check reminder. Raising caps or adding
write/shell tools requires you to say so explicitly for that run. Trade-off: the Pro
session sees the run's short summary, so keep sensitive detail in the saved output file.

## Reading `/status` (which credential is this session using?)

> **Cost caution.** A Claude Pro/Max subscription has a flat fee, so sessions on the
> Pro login add no per-request charge. A session on the CVP API key is **pay-per-token**
> and is billed to the Console organization on top of any subscription. It is easy to
> forget which mode a terminal is in, especially with `claude -p`, background jobs and
> long agentic audits that read many files. Before a long run: check `/status`, set a
> spend limit on the `security-testing` workspace in the Console, watch Spending & usage,
> and run `cvp-off` (or close the terminal) when finished.

**Check spend (observed in the Console, 2026-12-01):**
1. Console > Settings > Workspaces.
2. Click the workspace (`security-testing`). The side panel shows **This month** spend
   and **Limit** (it read "No workspace limit" until one is set).
3. For history, use Console > Spending & usage and filter to the workspace.

**Set a limit:** in that same side panel click **Spend limits ->** and enter a monthly
cap for the workspace (start small, e.g. a few dollars, and raise it deliberately).
The panel also links **Rate limits** (default: Org default). Also check the org-wide
limits under Console > Settings > Limits if you want a hard ceiling for the account.
Re-open the panel afterwards: **Limit** should show your value, not "No workspace limit".

Run `/status` in each Claude Code session. Fields that matter:

| Field | Meaning |
|---|---|
| `Login method: Claude Pro account` | Subscription billing, no Defense Access, claude.ai connectors available |
| `API key: ANTHROPIC_API_KEY` + `Auth token: claude.ai · not in use` | API billing on the key's workspace (CVP) |
| `cwd` | Folder the session was started in; it cannot be changed, restart from the right folder |
| `Session kind: background job · attached` | Job may keep running after the terminal closes; stop it from the agents view |

- `cvp` only sets `ANTHROPIC_API_KEY` in that one shell; start `claude` from it, then approve "Use custom API key" once in `/config`.
- A session started without `cvp` has no key and stays on the Pro login.
- Every request from a key session (including background jobs and `claude -p`) bills the key's workspace, so do not point it at unrelated projects.
- "Both claude.ai and ANTHROPIC_API_KEY set" warning is safe to ignore; the key wins and claude.ai connectors are disabled in that session.
- Console > Spending & usage for the workspace is the authoritative check.

## Troubleshooting
| Symptom | Fix |
|---|---|
| Toggle on but "Ineligible" | Click workspace > Qualifications; set API key expiry |
| Workspace shows "Not active" | Open workspace on the program page, read Qualifications |
| Programs tab missing | Not an org Admin, or no grant issued yet |
| Assignment blocked | You picked the Default workspace; create a new one |
| Over seat cap | Reduce members counted toward the grant |

## Containment
Review Anthropic's agent containment best practices before pointing agents at
live systems. Run audits against local/cloned code, not production.
