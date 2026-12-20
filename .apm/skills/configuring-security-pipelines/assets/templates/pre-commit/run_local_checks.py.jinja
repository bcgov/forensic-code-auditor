#!/usr/bin/env python3
"""
run_local_checks.py — Cross-platform shift-left pre-commit security runner.
===========================================================================

Purpose:
    Wraps local shift-left security hooks (Trivy, Gitleaks, Semgrep) so
    contributors on macOS, Linux, and Windows receive clear install hints when
    optional local binaries are absent, while failing closed in CI or when
    SECURITY_HOOKS_STRICT=1 is set.

Key Input Dependencies:
    - Optional local binaries: trivy, gitleaks, semgrep
    - Environment flags: SECURITY_HOOKS_STRICT=1 or CI=true

Usage:
    python3 security/run_local_checks.py --check trivy
    python3 security/run_local_checks.py --check gitleaks
    python3 security/run_local_checks.py --check semgrep [files...]

Key Functions:
    - is_strict_mode(): return True when SECURITY_HOOKS_STRICT=1 or CI=true.
    - run_check(check_name, files): execute the requested local security check.
    - main(argv): CLI entry point returning the tool exit code.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from typing import Dict, List, Optional

INSTALL_HINTS: Dict[str, str] = {
    "trivy": "macOS: 'brew install trivy' | Windows: 'winget install AquaSecurity.Trivy'",
    "gitleaks": "macOS: 'brew install gitleaks' | Windows: 'winget install Gitleaks.Gitleaks'",
    "semgrep": "Locked Python install: 'python3 -m pip install -r security/requirements-security.txt'",
    "actionlint": "macOS: 'brew install actionlint' | Windows: 'winget install rhysd.actionlint'",
    "zizmor": "macOS: 'brew install zizmor' | Cargo/pipx: 'pipx install zizmor'",
    "pre-commit": "macOS: 'brew install pre-commit' | Python: 'pipx install pre-commit'",
}


# Inspect workstation tool availability and print OS-friendly install guidance
def check_environment() -> int:
    """Report installed vs missing local security tools with installation commands."""
    missing = 0
    for tool, hint in INSTALL_HINTS.items():
        path = shutil.which(tool)
        if path:
            print(f"[OK]      {tool}: {path}")
        else:
            missing += 1
            print(f"[MISSING] {tool} -> {hint}")
    return 1 if (missing and is_strict_mode()) else 0


# Determine whether missing local binaries should fail the commit hook
def is_strict_mode() -> bool:
    """Return True if SECURITY_HOOKS_STRICT=1 or CI=true is set in environment."""
    return os.environ.get("SECURITY_HOOKS_STRICT", "").strip() == "1" or os.environ.get("CI", "").strip().lower() == "true"


# Execute one shift-left security check with graceful missing-binary handling
def run_check(check_name: str, files: List[str]) -> int:
    """Run trivy, gitleaks, or semgrep locally; fail closed if strict mode is active."""
    if not shutil.which(check_name):
        hint = INSTALL_HINTS.get(check_name, f"Install '{check_name}' on PATH.")
        if is_strict_mode():
            print(f"ERROR: '{check_name}' not found and strict mode is enabled. {hint}", file=sys.stderr)
            return 1
        print(f"WARN: '{check_name}' not installed; skipping local pre-commit check (set SECURITY_HOOKS_STRICT=1 to enforce). {hint}")
        return 0

    commands: Dict[str, List[str]] = {
        "trivy": ["trivy", "fs", "--scanners", "misconfig", "--severity", "CRITICAL,HIGH", "--exit-code", "1", "."],
        "gitleaks": ["gitleaks", "protect", "--staged", "--redact"],
        "semgrep": ["semgrep", "--config", "security/rules/semgrep", "--error", "--metrics=off", *(files or ["."])],
    }
    return subprocess.run(commands[check_name]).returncode


# Parse CLI arguments and run the selected pre-commit check or environment readiness audit
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for local shift-left security hooks and tool-readiness checks."""
    parser = argparse.ArgumentParser(description="Cross-platform local security pre-commit hook runner.")
    parser.add_argument("--check-env", action="store_true", help="Check local security tool availability and print install commands.")
    parser.add_argument("--check", choices=("trivy", "gitleaks", "semgrep"), help="Run one shift-left security check.")
    parser.add_argument("files", nargs="*", help="Optional staged file paths.")
    args = parser.parse_args(argv)
    if args.check_env:
        return check_environment()
    if not args.check:
        parser.error("Provide --check <tool> or --check-env.")
    return run_check(args.check, args.files)


if __name__ == "__main__":
    raise SystemExit(main())
