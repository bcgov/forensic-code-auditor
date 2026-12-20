#!/usr/bin/env python3
"""
validate_security_pipeline.py — Security pipeline hardening and policy validator.
=================================================================================

Purpose:
    Audits a target repository's GitHub Actions workflows, .pre-commit-config.yaml,
    security/policy.yaml, and security/exceptions.yaml. Rejects empty repos
    (NOT_CONFIGURED), missing mandatory controls (INCOMPLETE_COVERAGE), malformed
    YAML, unpinned actions, unpinned pip installs, missing persist-credentials,
    mandatory scanner continue-on-error, missing rule directories, and expired
    exceptions.

Key Input Dependencies:
    - scripts/yaml_lite.py (strict stdlib YAML syntax validator and parser)
    - Target repository files under .github/workflows/, .pre-commit-config.yaml,
      security/policy.yaml, and security/exceptions.yaml.

Usage:
    python3 scripts/validate_security_pipeline.py /path/to/repo [--json] [--today YYYY-MM-DD]

Key Functions:
    - _issue(severity, path, line, code, message): build normalized finding dict.
    - _rel(path, repo_root): compute POSIX relative path inside repo_root.
    - _audit_workflow_line(rel, lineno, line): audit one workflow line.
    - _audit_workflow_blocks(rel, text, repo_root): check checkout creds, continue-on-error, rule dirs.
    - audit_workflow_file(path, repo_root): audit one GitHub Actions workflow file.
    - audit_pre_commit_file(path, repo_root): audit .pre-commit-config.yaml syntax and revs.
    - _audit_policy_paths(data, rel, repo_root): verify scan_paths and Dockerfiles exist.
    - audit_policy_file(path, repo_root): validate security/policy.yaml fields and paths.
    - _audit_single_exception(exc, idx, rel, today): validate one exception entry.
    - audit_exceptions_file(path, repo_root, today): validate all entries in exceptions.yaml.
    - _collect_workflow_findings(resolved): audit all workflow YAML files.
    - _check_mandatory_coverage(resolved, checked_files): detect NOT_CONFIGURED / INCOMPLETE_COVERAGE.
    - validate_repository(repo_root, today): run all audits and return status summary.
    - main(argv): CLI entry point; exits 0 only when status == PASS.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from yaml_lite import load_yaml_strict, validate_yaml_syntax  # noqa: E402

USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
PERMISSIONS_RE = re.compile(r"^permissions\s*:", re.MULTILINE)
WRITE_ALL_RE = re.compile(r"permissions\s*:\s*write-all\b")
UNTRUSTED_INTERP_RE = re.compile(
    r"\$\{\{\s*github\.event\.(pull_request\.(title|body)|issue\.(title|body)|comment\.body|head_ref)"
)
PIP_INSTALL_RE = re.compile(r"\bpip\s+install\b")
PIP_REQUIREMENT_FLAG_RE = re.compile(r"(?:\s|^)(?:-r|--requirement)\s+")
PRE_COMMIT_REPO_RE = re.compile(r"^\s*-\s*repo:\s*(\S+)")
PRE_COMMIT_REV_RE = re.compile(r"^\s*rev:\s*['\"]?([^'\"\s#]+)['\"]?")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

FORBIDDEN_WORKFLOW_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("public-network-access Enabled", "temporary public state storage access is forbidden"),
    ("StrictHostKeyChecking=no", "StrictHostKeyChecking=no is forbidden; use pinned known_hosts"),
    ("--insecure", "--insecure TLS bypass is forbidden"),
    ("curl -k ", "curl -k TLS bypass is forbidden"),
)

REQUIRED_EXCEPTION_FIELDS: Tuple[str, ...] = (
    "id", "package", "justification", "approver", "expires_at", "remediation_ref",
)


# Construct a normalized validation finding record
def _issue(severity: str, path: str, line: Optional[int], code: str, message: str) -> Dict[str, Any]:
    """Create a normalized finding dictionary."""
    return {"severity": severity, "path": path, "line": line, "code": code, "message": message}


# Compute a stable POSIX path relative to repo_root
def _rel(path: Path, repo_root: Path) -> str:
    """Return POSIX relative path when inside repo_root."""
    try:
        return path.relative_to(repo_root).as_posix()
    except ValueError:
        return str(path)


# Check a single non-comment workflow line for unpinned actions, injection, pip, and forbidden flags
def _audit_workflow_line(rel: str, lineno: int, line: str) -> List[Dict[str, Any]]:
    """Return findings for one non-comment line of a GitHub Actions workflow."""
    findings: List[Dict[str, Any]] = []
    match = USES_RE.match(line)
    if match:
        ref = match.group(1).strip("'\"")
        if not ref.startswith(("./", "docker://")) and not SHA_PIN_RE.match(ref):
            findings.append(_issue("error", rel, lineno, "workflow.unpinned_action", f"Action '{ref}' must be pinned to a 40-char commit SHA."))
    if UNTRUSTED_INTERP_RE.search(line):
        findings.append(_issue("error", rel, lineno, "workflow.script_injection", "Untrusted GitHub event field interpolated directly; pass via env:."))
    if PIP_INSTALL_RE.search(line) and not PIP_REQUIREMENT_FLAG_RE.search(line):
        findings.append(_issue("error", rel, lineno, "workflow.unpinned_pip_install", "Ad-hoc pip install detected; install from a pip-compile locked -r file."))
    for needle, msg in FORBIDDEN_WORKFLOW_PATTERNS:
        if needle in line:
            findings.append(_issue("error", rel, lineno, "workflow.forbidden_pattern", msg))
    return findings


# Audit multi-line workflow blocks: checkout credentials, continue-on-error, and rule dirs
def _audit_workflow_blocks(rel: str, text: str, repo_root: Path) -> List[Dict[str, Any]]:
    """Check checkout persist-credentials, continue-on-error on scanners, and Semgrep rule dirs."""
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        window = "\n".join(lines[idx : min(len(lines), idx + 6)])
        if "actions/checkout@" in line and "persist-credentials: false" not in window:
            findings.append(_issue("error", rel, idx + 1, "workflow.checkout_persist_credentials", "actions/checkout must set 'persist-credentials: false'."))
        if "continue-on-error: true" in line and "upload-sarif" not in window:
            findings.append(_issue("error", rel, idx + 1, "workflow.suppressed_scanner_failure", "Do not set 'continue-on-error: true' on mandatory security jobs or steps."))
    if "security/rules/semgrep" in text and not (repo_root / "security" / "rules" / "semgrep").is_dir():
        findings.append(_issue("error", rel, None, "workflow.missing_semgrep_rules_dir", "Workflow references 'security/rules/semgrep' which does not exist."))
    return findings


# Audit a GitHub Actions workflow YAML file for syntax and security hardening
def audit_workflow_file(path: Path, repo_root: Path) -> List[Dict[str, Any]]:
    """Audit a single GitHub Actions workflow YAML file for syntax and security hardening."""
    rel = _rel(path, repo_root)
    text = path.read_text(encoding="utf-8")
    syntax_errors = validate_yaml_syntax(text)
    if syntax_errors:
        return [_issue("error", rel, 1, "workflow.malformed_yaml", "; ".join(syntax_errors))]
    findings: List[Dict[str, Any]] = []
    if not PERMISSIONS_RE.search(text):
        findings.append(_issue("error", rel, 1, "workflow.missing_permissions", "Missing explicit top-level 'permissions:' block."))
    if WRITE_ALL_RE.search(text):
        findings.append(_issue("error", rel, 1, "workflow.write_all", "'permissions: write-all' violates least privilege."))
    if "pull_request_target" in text and "pull_request.head" in text:
        findings.append(_issue("error", rel, 1, "workflow.pwn_request", "pull_request_target combined with pull_request.head checkout is unsafe."))
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.lstrip().startswith("#"):
            findings.extend(_audit_workflow_line(rel, lineno, line))
    findings.extend(_audit_workflow_blocks(rel, text, repo_root))
    return findings


# Check one external pre-commit repo revision string for floating or non-SHA tags
def _check_pre_commit_rev(rel: str, lineno: int, repo_url: str, rev: str) -> Optional[Dict[str, Any]]:
    """Return a finding if an external pre-commit rev is floating or not a 40-char SHA."""
    if rev.lower() in ("main", "master", "head", "latest"):
        return _issue("error", rel, lineno, "precommit.floating_rev", f"External pre-commit repo '{repo_url}' uses floating rev '{rev}'.")
    if not HEX40_RE.match(rev):
        return _issue("warning", rel, lineno, "precommit.non_sha_rev", f"External pre-commit repo '{repo_url}' rev '{rev}' is not a 40-char SHA.")
    return None


# Audit .pre-commit-config.yaml for valid YAML syntax, pinned revs, and existing rule dirs
def audit_pre_commit_file(path: Path, repo_root: Path) -> List[Dict[str, Any]]:
    """Audit .pre-commit-config.yaml for malformed YAML, floating revs, and missing rule dirs."""
    rel = _rel(path, repo_root)
    text = path.read_text(encoding="utf-8")
    syntax_errors = validate_yaml_syntax(text)
    if syntax_errors:
        return [_issue("error", rel, 1, "precommit.malformed_yaml", "; ".join(syntax_errors))]
    findings: List[Dict[str, Any]] = []
    current_repo: Optional[str] = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        repo_match = PRE_COMMIT_REPO_RE.match(line)
        if repo_match:
            current_repo = repo_match.group(1).strip("'\"")
            continue
        rev_match = PRE_COMMIT_REV_RE.match(line)
        if rev_match and current_repo and current_repo != "local":
            issue = _check_pre_commit_rev(rel, lineno, current_repo, rev_match.group(1))
            if issue:
                findings.append(issue)
    if "security/rules/semgrep" in text and not (repo_root / "security" / "rules" / "semgrep").is_dir():
        findings.append(_issue("error", rel, None, "precommit.missing_semgrep_rules_dir", "Pre-commit hook references missing 'security/rules/semgrep' directory."))
    return findings


# Verify declared scan_paths and image Dockerfiles in security/policy.yaml exist on disk
def _audit_policy_paths(data: Dict[str, Any], rel: str, repo_root: Path) -> List[Dict[str, Any]]:
    """Check that scan_paths entries and image Dockerfiles declared in policy.yaml exist."""
    findings: List[Dict[str, Any]] = []
    scan_paths = data.get("scan_paths")
    if isinstance(scan_paths, dict):
        for group, entries in scan_paths.items():
            for entry in entries if isinstance(entries, list) else []:
                if not (repo_root / str(entry)).exists():
                    findings.append(_issue("error", rel, None, "policy.missing_scan_path", f"scan_paths.{group} entry does not exist: {entry}"))
    for image in data.get("images") or []:
        dockerfile = image.get("dockerfile") if isinstance(image, dict) else None
        if dockerfile and not (repo_root / str(dockerfile)).is_file():
            findings.append(_issue("error", rel, None, "policy.missing_dockerfile", f"Declared image Dockerfile does not exist: {dockerfile}"))
    return findings


# Validate security/policy.yaml syntax, enforcement mode, severity_actions, and paths
def audit_policy_file(path: Path, repo_root: Path) -> List[Dict[str, Any]]:
    """Validate security/policy.yaml structure and verify declared paths exist."""
    rel = _rel(path, repo_root)
    try:
        data = load_yaml_strict(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [_issue("error", rel, 1, "policy.malformed_yaml", str(exc))]
    if not isinstance(data, dict):
        return [_issue("error", rel, 1, "policy.invalid_root", "policy.yaml must be a YAML mapping.")]
    findings: List[Dict[str, Any]] = []
    mode = str(data.get("enforcement_mode", "")).strip()
    if mode not in ("enforce", "report-only"):
        findings.append(_issue("error", rel, None, "policy.invalid_mode", f"enforcement_mode must be 'enforce' or 'report-only' (got '{mode}')."))
    if not isinstance(data.get("severity_actions"), dict):
        findings.append(_issue("error", rel, None, "policy.missing_severity_actions", "Missing 'severity_actions' mapping."))
    findings.extend(_audit_policy_paths(data, rel, repo_root))
    return findings


# Validate metadata and expiry of a single exception entry
def _audit_single_exception(exc: Any, idx: int, rel: str, today: dt.date) -> List[Dict[str, Any]]:
    """Return validation findings for one entry in security/exceptions.yaml."""
    if not isinstance(exc, dict):
        return [_issue("error", rel, None, "exceptions.invalid_entry", f"Exception #{idx + 1} must be a mapping.")]
    missing = [f for f in REQUIRED_EXCEPTION_FIELDS if not str(exc.get(f, "")).strip()]
    if not str(exc.get("image", exc.get("target", ""))).strip():
        missing.append("image/target")
    if missing:
        return [_issue("error", rel, None, "exceptions.missing_fields", f"Exception #{idx + 1} missing fields: {', '.join(missing)}.")]
    findings: List[Dict[str, Any]] = []
    if str(exc["id"]).strip() == "*":
        findings.append(_issue("error", rel, None, "exceptions.wildcard_id", f"Exception #{idx + 1} cannot use wildcard id '*'."))
    try:
        expires = dt.date.fromisoformat(str(exc["expires_at"]).strip())
    except ValueError:
        return [_issue("error", rel, None, "exceptions.invalid_date", f"Exception '{exc['id']}' has invalid ISO date '{exc['expires_at']}'.")]
    if expires < today:
        findings.append(_issue("warning", rel, None, "exceptions.expired", f"Exception '{exc['id']}' expired on {expires.isoformat()}."))
    return findings


# Validate all exception records in security/exceptions.yaml
def audit_exceptions_file(path: Path, repo_root: Path, today: dt.date) -> List[Dict[str, Any]]:
    """Validate security/exceptions.yaml syntax, required fields, and expiration dates."""
    rel = _rel(path, repo_root)
    try:
        data = load_yaml_strict(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [_issue("error", rel, 1, "exceptions.malformed_yaml", str(exc))]
    if not isinstance(data, dict) or not isinstance(data.get("exceptions"), list):
        return [_issue("error", rel, 1, "exceptions.invalid_root", "'exceptions' must be a YAML list.")]
    findings: List[Dict[str, Any]] = []
    for idx, exc in enumerate(data["exceptions"]):
        findings.extend(_audit_single_exception(exc, idx, rel, today))
    return findings


# Audit all workflow YAML files under .github/workflows/
def _collect_workflow_findings(resolved: Path) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Return (checked_files, findings) across .github/workflows/*.y*ml."""
    wf_dir = resolved / ".github" / "workflows"
    if not wf_dir.is_dir():
        return [], []
    checked: List[str] = []
    findings: List[Dict[str, Any]] = []
    for wf in sorted(wf_dir.iterdir()):
        if wf.is_file() and wf.suffix.lower() in (".yml", ".yaml"):
            checked.append(_rel(wf, resolved))
            findings.extend(audit_workflow_file(wf, resolved))
    return checked, findings


# Check mandatory control presence to distinguish NOT_CONFIGURED and INCOMPLETE_COVERAGE
def _check_mandatory_coverage(resolved: Path, checked_files: List[str]) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """Return (override_status_or_None, coverage_findings) for mandatory controls."""
    if not checked_files:
        return "NOT_CONFIGURED", [_issue("error", ".", None, "pipeline.not_configured", "No security workflows, policy.yaml, or pre-commit config found.")]
    missing: List[Dict[str, Any]] = []
    mandatory = [
        (resolved / "security" / "policy.yaml", "security/policy.yaml"),
        (resolved / "security" / "exceptions.yaml", "security/exceptions.yaml"),
        (resolved / ".pre-commit-config.yaml", ".pre-commit-config.yaml"),
    ]
    for path, label in mandatory:
        if not path.is_file():
            missing.append(_issue("error", label, None, "pipeline.missing_mandatory_control", f"Mandatory security control missing: {label}"))
    if not any(f.startswith(".github/workflows/") for f in checked_files):
        missing.append(_issue("error", ".github/workflows", None, "pipeline.missing_workflows", "No GitHub Actions workflows found under .github/workflows/."))
    return ("INCOMPLETE_COVERAGE", missing) if missing else (None, [])


# Run all security pipeline validations against a target repository root
def validate_repository(repo_root: Path, today: Optional[dt.date] = None) -> Dict[str, Any]:
    """Run all security pipeline validations and distinguish PASS, FAIL, NOT_CONFIGURED, INCOMPLETE_COVERAGE."""
    resolved = repo_root.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"Target repository path is not a directory: {resolved}")
    ref_date = today or dt.date.today()
    checked_files, findings = _collect_workflow_findings(resolved)
    optional_checks = [
        (resolved / ".pre-commit-config.yaml", lambda p: audit_pre_commit_file(p, resolved)),
        (resolved / "security" / "policy.yaml", lambda p: audit_policy_file(p, resolved)),
        (resolved / "security" / "exceptions.yaml", lambda p: audit_exceptions_file(p, resolved, ref_date)),
    ]
    for target_file, auditor in optional_checks:
        if target_file.is_file():
            checked_files.append(_rel(target_file, resolved))
            findings.extend(auditor(target_file))

    cov_status, cov_findings = _check_mandatory_coverage(resolved, checked_files)
    file_errors = sum(1 for f in findings if f["severity"] == "error")
    findings.extend(cov_findings)
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    status = "FAIL" if file_errors > 0 else (cov_status or "PASS")
    return {
        "repository": resolved.name, "status": status, "checked_files": checked_files,
        "error_count": error_count, "warning_count": warning_count, "findings": findings,
    }


# Parse CLI flags, run validation, and exit 0 only when status == PASS
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for validating repository security pipelines."""
    parser = argparse.ArgumentParser(description="Audit GitHub Actions, pre-commit, policy.yaml, and exceptions.yaml.")
    parser.add_argument("target_repo", help="Path to the target repository root.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    parser.add_argument("--today", help="Override current date (YYYY-MM-DD) for deterministic expiry checks.")
    args = parser.parse_args(argv)

    try:
        ref_date = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
        result = validate_repository(Path(args.target_repo), today=ref_date)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['status']}: {result['repository']} ({len(result['checked_files'])} files, {result['error_count']} errors, {result['warning_count']} warnings)")
        for item in result["findings"]:
            loc = f"{item['path']}:{item['line']}" if item["line"] else item["path"]
            print(f"  [{item['severity'].upper()}] {loc} ({item['code']}): {item['message']}")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
