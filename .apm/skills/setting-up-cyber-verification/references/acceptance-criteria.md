# Acceptance criteria

Setup is acceptable only when all of the following hold; see [setup-guide.md](setup-guide.md) for
commands and troubleshooting.

- `python3 scripts/setting_up_cyber_verification.py status` shows the CVP variables `set` and a
  non-expired `CVP_KEY_EXPIRY`.
- `python3 scripts/setting_up_cyber_verification.py verify` prints `OK: HTTP 200`.
- `/status` in a Claude Code session launched after `cvp` shows `API key: ANTHROPIC_API_KEY`, not the
  Pro/Max login, confirming the key is actually in effect for that session.
- No API key, workspace ID or org ID is ever written to a tracked file; `docs/private/` stays
  gitignored.
- `headless` runs stay within its default or explicitly raised caps and write full output only to the
  gitignored `evidence/cvp-runs/` directory, never printing the key.
