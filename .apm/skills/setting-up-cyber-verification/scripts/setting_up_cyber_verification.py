#!/usr/bin/env python3
"""CVP (Defense Access) setup helper: status, setup, verify.

Stdlib only. Never accepts a key on the command line and never prints key
values; it only reports whether a variable is set. Run `--help` per command.
"""
import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request

KEY, WS, EXP = "CVP_ANTHROPIC_API_KEY", "CVP_WORKSPACE_ID", "CVP_KEY_EXPIRY"
MODEL = "claude-sonnet-5-5"

ZSH_VARS = {
    KEY: 'export CVP_ANTHROPIC_API_KEY=""   # workspace-scoped key (sk-ant-...)',
    WS: 'export CVP_WORKSPACE_ID=""   # wrkspc_... (Console > Workspaces)',
    EXP: 'export CVP_KEY_EXPIRY=""   # YYYY-MM-DD, must match Console expiry',
}
ZSH_FUNCS = '''
# Opt in per shell: `cvp`, then run claude / curl / scripts.
cvp() {
  if [ -z "$CVP_ANTHROPIC_API_KEY" ]; then
    echo "CVP_ANTHROPIC_API_KEY is empty" >&2; return 1
  fi
  export ANTHROPIC_API_KEY="$CVP_ANTHROPIC_API_KEY"
  echo "CVP key active in this shell (workspace ${CVP_WORKSPACE_ID:-unset})"
  echo "WARNING: everything in this shell now bills per token with NO caps. Prefer the capped 'headless' command; run cvp-off when done." >&2
}
cvp-off() { unset ANTHROPIC_API_KEY; echo "CVP key cleared"; }
'''
PS_SNIPPET = '''# Persist values once (new terminals only); paste your real values, do not commit:
#   setx CVP_ANTHROPIC_API_KEY "sk-ant-..."
#   setx CVP_WORKSPACE_ID "wrkspc_..."
#   setx CVP_KEY_EXPIRY "YYYY-MM-DD"
# Add to $PROFILE:
function cvp {
  if (-not $env:CVP_ANTHROPIC_API_KEY) { Write-Error "CVP_ANTHROPIC_API_KEY is empty"; return }
  $env:ANTHROPIC_API_KEY = $env:CVP_ANTHROPIC_API_KEY
  Write-Host "CVP key active in this shell (workspace $env:CVP_WORKSPACE_ID)"
  Write-Warning "Everything in this shell now bills per token with NO caps. Prefer the capped headless command; run cvp-off when done."
}
function cvp-off { Remove-Item Env:ANTHROPIC_API_KEY -ErrorAction SilentlyContinue; Write-Host "CVP key cleared" }
'''


def expiry_note():
    raw = os.environ.get(EXP, "").strip()
    if not raw:
        return f"{EXP}: not set (cannot warn before key expires)"
    try:
        days = (dt.date.fromisoformat(raw) - dt.date.today()).days
    except ValueError:
        return f"{EXP}: not YYYY-MM-DD"
    if days < 0:
        return f"{EXP}: EXPIRED {-days} days ago, rotate the key"
    if days <= 30:
        return f"{EXP}: expires in {days} days, plan rotation"
    return f"{EXP}: {days} days left"


def cmd_status(_):
    for v in (KEY, WS, EXP, "ANTHROPIC_API_KEY"):
        print(f"{v}: {'set' if os.environ.get(v) else 'empty'}")
    print(expiry_note())
    return 0


def cmd_setup(a):
    if a.shell == "powershell":
        if a.profile:
            existing = open(a.profile).read() if os.path.exists(a.profile) else ""
            if "function cvp " in existing or "function cvp{" in existing:
                print("cvp already in profile; nothing to do")
                return 0
            if not a.dry_run:
                with open(a.profile, "a") as f:
                    f.write("\n" + PS_SNIPPET)
            print(("would append to " if a.dry_run else "appended to ") + a.profile)
        else:
            print(PS_SNIPPET)
        return 0
    rc = os.path.expanduser(a.rc)
    text = open(rc).read() if os.path.exists(rc) else ""
    add = [line for name, line in ZSH_VARS.items() if f"{name}=" not in text]
    block = ("\n# --- Claude Console: Cyber Verification Program ---\n" + "\n".join(add) + "\n") if add else ""
    if "cvp()" not in text:
        block += ZSH_FUNCS
    if not block:
        print("rc file already has all CVP variables and functions; nothing to do")
        return 0
    if a.dry_run:
        print(f"would append to {rc}:\n{block}")
    else:
        with open(rc, "a") as f:
            f.write(block)
        print(f"appended to {rc}. Fill in empty values, then: source {rc} && cvp")
    return 0


def cmd_verify(_):
    key = os.environ.get(KEY) or os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        print("FAIL: no key in CVP_ANTHROPIC_API_KEY or ANTHROPIC_API_KEY"); return 2
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=json.dumps({"model": MODEL, "max_tokens": 16,
                         "messages": [{"role": "user", "content": "ping"}]}).encode(),
        headers={"x-api-key": key, "anthropic-version": "2023-06-01",
                 "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            print(f"OK: HTTP {r.status}, key authenticates")
            code = 0
    except urllib.error.HTTPError as e:
        hint = {401: "key invalid/expired or wrong workspace", 404: "model not visible to this workspace"}
        print(f"FAIL: HTTP {e.code} ({hint.get(e.code, 'see Console')})"); code = 1
    except urllib.error.URLError as e:
        print(f"FAIL: network error: {e.reason}"); code = 1
    print(expiry_note())
    print("NOTE: HTTP 200 does not prove the grant is Active; check Console > Settings > Programs.")
    return code


def cmd_cli(_):
    import shutil, subprocess
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("FAIL: ANTHROPIC_API_KEY empty; run `cvp` first, then retry"); return 2
    if not shutil.which("claude"):
        print("FAIL: claude CLI not on PATH"); return 2
    r = subprocess.run(["claude", "-p", "say hi", "--max-turns", "1"],
                       capture_output=True, text=True, timeout=120)
    print("OK" if r.returncode == 0 else f"FAIL rc={r.returncode}", "-", (r.stdout or r.stderr).strip()[:120])
    print("Confirm: Console > Spending & usage > security-testing shows a few cents.")
    return r.returncode


HARD_MAX_TURNS, HARD_MAX_USD = 25, 5.0
READ_ONLY_TOOLS = ["Read", "Grep", "Glob"]


def cmd_headless(a):
    """Run one capped, read-only `claude -p` job on the CVP key; never exports the key."""
    import shutil, subprocess, pathlib
    key = os.environ.get(KEY)
    if not key:
        print(f"FAIL: {KEY} empty (set it in ~/.zshrc; `cvp` is not needed)"); return 2
    if not shutil.which("claude"):
        print("FAIL: claude CLI not on PATH"); return 2
    if (a.max_turns > HARD_MAX_TURNS or a.max_budget_usd > HARD_MAX_USD) and not a.allow_over_cap:
        print(f"FAIL: caps above {HARD_MAX_TURNS} turns / ${HARD_MAX_USD} need --allow-over-cap "
              "(human decision)"); return 2
    top = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True).stdout.strip()
    base = pathlib.Path(top or ".")
    out = pathlib.Path(a.out) if a.out else base / "evidence" / "cvp-runs" / f"{dt.datetime.now():%Y%m%d-%H%M%S}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    tools = a.allowed_tools or READ_ONLY_TOOLS
    cmd = ["claude", "-p", a.prompt, "--max-turns", str(a.max_turns),
           "--max-budget-usd", str(a.max_budget_usd), "--allowedTools", *tools]
    # Key lives only in the child's environment; the calling (Pro) session is untouched.
    env = dict(os.environ, ANTHROPIC_API_KEY=key)
    print(f"CVP run: <= {a.max_turns} turns, <= ${a.max_budget_usd}, tools={','.join(tools)}")
    r = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    out.write_text(r.stdout or r.stderr)
    print(f"exit={r.returncode}; full output saved to {out} (gitignored /evidence/)")
    print("summary:", (r.stdout or r.stderr).strip()[:300].replace("\n", " "))
    print("\nREMINDER: check Console > Settings > Workspaces > security-testing (This month) "
          "and Spending & usage now. The budget cap is client-side, checked between turns.")
    print(expiry_note())
    return r.returncode


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="show which vars are set (never values)").set_defaults(f=cmd_status)
    s = sub.add_parser("setup", help="add missing vars/functions to shell config")
    s.add_argument("--shell", choices=["zsh", "powershell"], default="zsh")
    s.add_argument("--rc", default="~/.zshrc")
    s.add_argument("--profile", help="PowerShell $PROFILE path to append to")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(f=cmd_setup)
    sub.add_parser("cli", help="tiny claude -p call using the key (run cvp first)").set_defaults(f=cmd_cli)
    h = sub.add_parser("headless", help="capped read-only `claude -p` job on the CVP key (no cvp needed)")
    h.add_argument("prompt")
    h.add_argument("--max-turns", type=int, default=10)
    h.add_argument("--max-budget-usd", type=float, default=1.0)
    h.add_argument("--allowed-tools", nargs="+", help="default: Read Grep Glob (read-only)")
    h.add_argument("--out", help="output file (default evidence/cvp-runs/<timestamp>.md)")
    h.add_argument("--allow-over-cap", action="store_true", help="human-approved: exceed hard caps")
    h.set_defaults(f=cmd_headless)
    sub.add_parser("verify", help="one tiny API call; prints status only").set_defaults(f=cmd_verify)
    a = p.parse_args()
    sys.exit(a.f(a))


if __name__ == "__main__":
    main()
