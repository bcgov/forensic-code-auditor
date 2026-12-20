#!/usr/bin/env python3
"""
run_local_checks.py — Cross-platform shift-left pre-commit security runner.
===========================================================================

Purpose:
    Wraps local shift-left security hooks (Trivy, Gitleaks, Semgrep, and
    GitHub Actions actionlint/zizmor) so contributors on macOS, Linux, and
    Windows receive clear install hints when optional binaries are absent,
    skip gitignored/vendor directories during Trivy scans, isolate broken
    Docker credential helpers, and fail closed in CI or SECURITY_HOOKS_STRICT=1.

Key Input Dependencies:
    - Optional local binaries: trivy, gitleaks, semgrep, actionlint, zizmor
    - Optional .gitignore at repository root
    - Environment flags: SECURITY_HOOKS_STRICT=1 or CI=true

Usage:
    python3 security/run_local_checks.py --check-env
    python3 security/run_local_checks.py --check trivy|gitleaks|semgrep|workflows [files...]

Key Functions:
    - is_strict_mode(): return True when SECURITY_HOOKS_STRICT=1 or CI=true.
    - check_environment(): report installed vs missing tools with install commands.
    - _collect_trivy_skip_dirs(): read .gitignore top-level dirs plus standard noise dirs.
    - _trivy_env(): isolate DOCKER_CONFIG if docker-credential-desktop is unavailable.
    - _run_workflow_checks(files): run actionlint and zizmor on workflow YAML files.
    - run_check(check_name, files): execute the requested local security check.
    - main(argv): CLI entry point returning the tool exit code.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Set

INSTALL_HINTS: Dict[str, str] = {
    "trivy": "macOS: 'brew install trivy' | Windows: 'winget install AquaSecurity.Trivy'",
    "gitleaks": "macOS: 'brew install gitleaks' | Windows: 'winget install Gitleaks.Gitleaks'",
    "semgrep": "Locked Python install: 'python3 -m pip install -r security/requirements-security.txt'",
    "actionlint": "macOS: 'brew install actionlint' | Windows: 'winget install rhysd.actionlint'",
    "zizmor": "macOS: 'brew install zizmor' | Cargo/pipx: 'pipx install zizmor'",
    "pre-commit": "macOS: 'brew install pre-commit' | Python: 'pipx install pre-commit'",
}

DEFAULT_SKIP_DIRS: Set[str] = {
    "temp", "repos", "versions", "codebase-memory", "apm_modules",
    "node_modules", ".venv", "venv", "dist", "build", ".git",
}


# Determine whether missing local binaries should fail the commit hook
def is_strict_mode() -> bool:
    """Return True if SECURITY_HOOKS_STRICT=1 or CI=true is set in environment."""
    return os.environ.get("SECURITY_HOOKS_STRICT", "").strip() == "1" or os.environ.get("CI", "").strip().lower() == "true"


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


# Collect top-level gitignored and standard cache/vendor directories to skip in Trivy fs scans
def _collect_trivy_skip_dirs(root: Path = Path(".")) -> List[str]:
    """Return sorted directory names to pass to Trivy --skip-dirs."""
    dirs = set(DEFAULT_SKIP_DIRS)
    gi = root / ".gitignore"
    if gi.is_file():
        for line in gi.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s and not s.startswith(("#", "!")) and "*" not in s:
                cleaned = s.strip("/")
                if cleaned and "/" not in cleaned and (root / cleaned).is_dir():
                    dirs.add(cleaned)
    return sorted(d for d in dirs if (root / d).is_dir())


# Return subprocess env isolating broken Docker Desktop credential helpers on macOS
def _trivy_env() -> Dict[str, str]:
    """Return environment with isolated DOCKER_CONFIG when docker-credential-desktop is absent."""
    env = dict(os.environ)
    if not shutil.which("docker-credential-desktop") and "DOCKER_CONFIG" not in env:
        empty_dir = Path(tempfile.gettempdir()) / "trivy-empty-docker-config"
        empty_dir.mkdir(parents=True, exist_ok=True)
        env["DOCKER_CONFIG"] = str(empty_dir)
    return env


# Run actionlint and zizmor on GitHub Actions workflow files
def _run_workflow_checks(files: List[str]) -> int:
    """Execute actionlint and zizmor on changed or all workflow files."""
    wf_files = files or sorted(str(p) for p in Path(".github/workflows").glob("*.y*ml"))
    if not wf_files:
        return 0
    rc = 0
    for tool, cmd in (
        ("actionlint", ["actionlint", *wf_files]),
        ("zizmor", ["zizmor", *wf_files]),
    ):
        if not shutil.which(tool):
            if is_strict_mode():
                print(f"ERROR: '{tool}' not found. {INSTALL_HINTS[tool]}", file=sys.stderr)
                return 1
            print(f"WARN: '{tool}' not installed; skipping. {INSTALL_HINTS[tool]}")
            continue
        res = subprocess.run(cmd)
        if res.returncode != 0:
            rc = res.returncode
    return rc


# Execute one shift-left security check with graceful missing-binary handling
def run_check(check_name: str, files: List[str]) -> int:
    """Run trivy, gitleaks, semgrep, or workflows check locally."""
    if check_name == "workflows":
        return _run_workflow_checks(files)
    if not shutil.which(check_name):
        hint = INSTALL_HINTS.get(check_name, f"Install '{check_name}' on PATH.")
        if is_strict_mode():
            print(f"ERROR: '{check_name}' not found and strict mode is enabled. {hint}", file=sys.stderr)
            return 1
        print(f"WARN: '{check_name}' not installed; skipping local pre-commit check (set SECURITY_HOOKS_STRICT=1 to enforce). {hint}")
        return 0

    if check_name == "trivy":
        skip_args: List[str] = []
        for d in _collect_trivy_skip_dirs():
            skip_args.extend(["--skip-dirs", d])
        return subprocess.run(
            ["trivy", "fs", "--scanners", "misconfig", "--severity", "CRITICAL,HIGH", "--exit-code", "1", *skip_args, "."],
            env=_trivy_env(),
        ).returncode
    if check_name == "gitleaks":
        return subprocess.run(["gitleaks", "protect", "--staged", "--redact"]).returncode
    return subprocess.run(
        ["semgrep", "--config", "security/rules/semgrep", "--exclude", "security/rules/semgrep", "--error", "--metrics=off", *(files or ["."])]
    ).returncode


# Parse CLI arguments and run the selected pre-commit check or environment readiness audit
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for local shift-left security hooks and tool-readiness checks."""
    parser = argparse.ArgumentParser(description="Cross-platform local security pre-commit hook runner.")
    parser.add_argument("--check-env", action="store_true", help="Check local security tool availability and print install commands.")
    parser.add_argument("--check", choices=("trivy", "gitleaks", "semgrep", "workflows"), help="Run one shift-left security check.")
    parser.add_argument("files", nargs="*", help="Optional staged file paths.")
    args = parser.parse_args(argv)
    if args.check_env:
        return check_environment()
    if not args.check:
        parser.error("Provide --check <tool> or --check-env.")
    return run_check(args.check, args.files)


if __name__ == "__main__":
    raise SystemExit(main())
