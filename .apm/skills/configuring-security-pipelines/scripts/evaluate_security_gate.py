#!/usr/bin/env python3
"""
evaluate_security_gate.py — Deterministic central security policy gate.
=======================================================================

Purpose:
    Consumes security/policy.yaml, security/exceptions.yaml, and scanner JSON
    reports (Trivy, Semgrep, Gitleaks, pip-audit, or SARIF) to render a
    deterministic merge decision distinguishing PASS, FAIL, NOT_CONFIGURED,
    NOT_RUN, and INCOMPLETE_COVERAGE. Unfixed vulnerabilities always remain
    visible in the output risk report.

Key Input Dependencies:
    - scripts/yaml_lite.py (strict YAML parsing without mandatory PyYAML)
    - security/policy.yaml and security/exceptions.yaml in target repository
    - Scanner JSON report file(s) with execution exit code metadata

Usage:
    python3 scripts/evaluate_security_gate.py --policy security/policy.yaml --exceptions security/exceptions.yaml --report trivy.json --tool trivy --target repo --scanner-exit-code 0 [--json]

Key Functions:
    - normalize_severity(raw): map scanner-specific severity strings to CRITICAL..UNKNOWN.
    - _extract_trivy(data): normalize Trivy JSON vulnerabilities, misconfigs, and secrets.
    - _extract_semgrep(data): normalize Semgrep JSON findings and scanned path counts.
    - _extract_gitleaks(data): normalize Gitleaks JSON secret findings.
    - _extract_pip_audit(data): normalize pip-audit JSON vulnerability findings.
    - _extract_sarif(data): normalize SARIF 2.1.0 results.
    - load_scanner_report(report_path, tool): parse scanner JSON and return (findings, targets_scanned).
    - match_active_exception(finding, exceptions, target, today): check scoped, non-expired exception.
    - evaluate_gate(...): evaluate policy, exceptions, execution status, and coverage.
    - main(argv): CLI entry point; exits 0 only on PASS, 1 otherwise.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from yaml_lite import load_yaml_strict  # noqa: E402

SEVERITY_MAP: Dict[str, str] = {
    "CRITICAL": "CRITICAL", "ERROR": "HIGH", "HIGH": "HIGH",
    "WARNING": "MEDIUM", "MEDIUM": "MEDIUM", "MODERATE": "MEDIUM",
    "LOW": "LOW", "INFO": "LOW", "NOTE": "LOW", "UNKNOWN": "UNKNOWN",
}

REQUIRED_EXCEPTION_KEYS = ("id", "package", "justification", "approver", "expires_at", "remediation_ref")


# Map tool-specific severity strings to normalized CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN
def normalize_severity(raw: Any) -> str:
    """Normalize scanner severity labels into standard severity tiers."""
    return SEVERITY_MAP.get(str(raw or "UNKNOWN").strip().upper(), "UNKNOWN")


# Normalize one Trivy Results entry into vulnerability, misconfig, and secret findings
def _extract_trivy_result(res: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract normalized findings from a single Trivy Results block."""
    tgt = str(res.get("Target", "unknown"))
    items: List[Dict[str, Any]] = []
    for vuln in res.get("Vulnerabilities") or []:
        items.append({
            "tool": "trivy", "kind": "vulnerability",
            "id": str(vuln.get("VulnerabilityID", "UNKNOWN")),
            "severity": normalize_severity(vuln.get("Severity")),
            "package": str(vuln.get("PkgName", "unknown")),
            "fixed_version": str(vuln.get("FixedVersion", "")).strip(),
            "target": tgt,
        })
    for mis in res.get("Misconfigurations") or []:
        if str(mis.get("Status", "")).upper() != "PASS":
            items.append({
                "tool": "trivy", "kind": "misconfiguration",
                "id": str(mis.get("ID", "UNKNOWN")),
                "severity": normalize_severity(mis.get("Severity")),
                "package": str(mis.get("Title", tgt)),
                "fixed_version": "config-fix", "target": tgt,
            })
    for sec in res.get("Secrets") or []:
        items.append({
            "tool": "trivy", "kind": "secret", "id": str(sec.get("RuleID", "SECRET")),
            "severity": normalize_severity(sec.get("Severity", "CRITICAL")),
            "package": tgt, "fixed_version": "rotate-secret", "target": tgt,
        })
    return items


# Extract normalized findings and target count from a Trivy JSON report
def _extract_trivy(data: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Return (findings, scanned_target_count) from Trivy JSON output."""
    if not isinstance(data, dict) or "Results" not in data:
        raise ValueError("Malformed Trivy report: missing 'Results' list.")
    results = [r for r in (data.get("Results") or []) if isinstance(r, dict)]
    findings = [item for res in results for item in _extract_trivy_result(res)]
    return findings, len(results)


# Extract normalized findings and scanned file count from a Semgrep JSON report
def _extract_semgrep(data: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Return (findings, scanned_target_count) from Semgrep JSON output."""
    if not isinstance(data, dict) or "results" not in data:
        raise ValueError("Malformed Semgrep report: missing 'results' list.")
    findings: List[Dict[str, Any]] = []
    for item in data.get("results") or []:
        extra = item.get("extra") or {}
        findings.append({
            "tool": "semgrep", "kind": "sast",
            "id": str(item.get("check_id", "UNKNOWN")),
            "severity": normalize_severity(extra.get("severity", "HIGH")),
            "package": str(item.get("path", "unknown")),
            "fixed_version": "code-fix",
            "target": str(item.get("path", "unknown")),
        })
    scanned = (data.get("paths") or {}).get("scanned") or []
    return findings, len(scanned)


# Extract normalized secret findings from a Gitleaks JSON report
def _extract_gitleaks(data: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Return (findings, observed_file_count) from Gitleaks JSON array (0 when empty)."""
    if not isinstance(data, list):
        raise ValueError("Malformed Gitleaks report: expected JSON array.")
    findings = [
        {
            "tool": "gitleaks", "kind": "secret",
            "id": str(item.get("RuleID", "GITLEAKS")),
            "severity": "CRITICAL",
            "package": str(item.get("File", "unknown")),
            "fixed_version": "rotate-secret",
            "target": str(item.get("File", "unknown")),
        }
        for item in data if isinstance(item, dict)
    ]
    return findings, len({f["target"] for f in findings})


# Extract normalized findings from a pip-audit JSON report
def _extract_pip_audit(data: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Return (findings, scanned_target_count) from pip-audit JSON output."""
    if not isinstance(data, dict) or "dependencies" not in data:
        raise ValueError("Malformed pip-audit report: missing 'dependencies' list.")
    deps = data.get("dependencies") or []
    findings: List[Dict[str, Any]] = []
    for dep in deps:
        pkg = str(dep.get("name", "unknown"))
        for vuln in dep.get("vulns") or []:
            fixes = vuln.get("fix_versions") or []
            findings.append({
                "tool": "pip-audit", "kind": "vulnerability",
                "id": str(vuln.get("id", "UNKNOWN")),
                "aliases": [str(a) for a in (vuln.get("aliases") or [])],
                "severity": "HIGH",
                "package": pkg,
                "fixed_version": ",".join(str(x) for x in fixes),
                "target": pkg,
            })
    return findings, len(deps)


# Extract normalized findings from a SARIF 2.1.0 JSON report
def _extract_sarif(data: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Return (findings, scanned_target_count) from SARIF 2.1.0 output."""
    if not isinstance(data, dict) or "runs" not in data:
        raise ValueError("Malformed SARIF report: missing 'runs' list.")
    runs = data.get("runs") or []
    findings: List[Dict[str, Any]] = []
    for run in runs:
        for res in run.get("results") or []:
            findings.append({
                "tool": "sarif", "kind": "sast",
                "id": str(res.get("ruleId", "UNKNOWN")),
                "severity": normalize_severity(res.get("level", "HIGH")),
                "package": "sarif", "fixed_version": "code-fix", "target": "sarif",
            })
    return findings, len(runs)


# Load and normalize a scanner JSON report based on tool format
def load_scanner_report(report_path: Path, tool: str) -> Tuple[List[Dict[str, Any]], int]:
    """Parse a scanner JSON report and return (normalized_findings, scanned_targets)."""
    if not report_path.is_file():
        raise FileNotFoundError(f"Scanner report not found: {report_path}")
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    extractors = {
        "trivy": _extract_trivy, "semgrep": _extract_semgrep,
        "gitleaks": _extract_gitleaks, "pip-audit": _extract_pip_audit, "sarif": _extract_sarif,
    }
    if tool not in extractors:
        raise ValueError(f"Unsupported scanner tool format: {tool}")
    return extractors[tool](raw)


# Check whether a finding matches an active, scoped, non-expired exception
def match_active_exception(
    finding: Dict[str, Any],
    exceptions: List[Dict[str, Any]],
    target: str,
    today: dt.date,
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Return (matching_exception_or_None, expired_or_invalid_reasons)."""
    notes: List[str] = []
    finding_ids = {finding["id"], *(finding.get("aliases") or [])}
    for exc in exceptions:
        if not isinstance(exc, dict) or str(exc.get("id", "")).strip() not in finding_ids:
            continue
        if any(not str(exc.get(k, "")).strip() for k in REQUIRED_EXCEPTION_KEYS):
            notes.append(f"Exception '{finding['id']}' ignored: incomplete metadata.")
            continue
        if str(exc.get("package", "*")).strip() not in ("*", finding["package"]):
            continue
        if str(exc.get("image", exc.get("target", "*"))).strip() not in ("*", target, finding["target"]):
            continue
        expires = dt.date.fromisoformat(str(exc["expires_at"]).strip())
        if expires < today:
            notes.append(f"Exception '{finding['id']}' expired on {expires.isoformat()} and was ignored.")
            continue
        return exc, notes
    return None, notes


# Classify findings against policy thresholds, exceptions, and fix availability
def _classify_findings(
    findings: List[Dict[str, Any]],
    severity_actions: Dict[str, str],
    ignore_unfixed: bool,
    exceptions: List[Dict[str, Any]],
    target: str,
    today: dt.date,
) -> Dict[str, Any]:
    """Partition findings into blocking, unfixed_risk, excepted, warn, and report buckets."""
    buckets: Dict[str, List[Any]] = {
        "blocking": [], "unfixed_risk": [], "excepted": [], "warnings": [], "informational": [], "exception_notes": [],
    }
    for f in findings:
        action = str(severity_actions.get(f["severity"], "report")).lower()
        exc, notes = match_active_exception(f, exceptions, target, today)
        buckets["exception_notes"].extend(notes)
        if exc:
            buckets["excepted"].append({**f, "approver": exc["approver"], "expires_at": str(exc["expires_at"])})
            continue
        is_unfixed = f["kind"] == "vulnerability" and not f["fixed_version"]
        if is_unfixed:
            buckets["unfixed_risk"].append(f)
            if ignore_unfixed:
                continue
        if action == "fail":
            buckets["blocking"].append(f)
        elif action == "warn":
            buckets["warnings"].append(f)
        else:
            buckets["informational"].append(f)
    return buckets


# Load policy.yaml and exceptions.yaml or return a gate error dictionary
def _load_gate_configs(policy_path: Path, exceptions_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Return (policy, exceptions_doc, error_result_or_None)."""
    if not policy_path.is_file() or not exceptions_path.is_file():
        return None, None, {"status": "NOT_CONFIGURED", "reason": "Missing security/policy.yaml or security/exceptions.yaml."}
    try:
        policy = load_yaml_strict(policy_path.read_text(encoding="utf-8"))
        exc_doc = load_yaml_strict(exceptions_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return None, None, {"status": "FAIL", "reason": f"Malformed policy or exceptions YAML: {exc}"}
    if not isinstance(policy, dict) or not isinstance(exc_doc, dict):
        return None, None, {"status": "FAIL", "reason": "Policy and exceptions files must be YAML mappings."}
    return policy, exc_doc, None


# Evaluate policy, exceptions, scanner exit code, and coverage into a deterministic decision
def evaluate_gate(
    policy_path: Path,
    exceptions_path: Path,
    report_path: Optional[Path],
    tool: str,
    target: str,
    scanner_exit_code: int = 0,
    min_targets: int = 1,
    today: Optional[dt.date] = None,
    scanned_targets_override: Optional[int] = None,
    not_applicable: bool = False,
) -> Dict[str, Any]:
    """Evaluate scanner output against policy.yaml and exceptions.yaml with strict status semantics."""
    if not_applicable:
        return {"status": "NOT_APPLICABLE", "tool": tool, "target": target, "reason": "Control explicitly marked NOT_APPLICABLE for repository profile."}
    policy, exc_doc, cfg_err = _load_gate_configs(policy_path, exceptions_path)
    if cfg_err is not None:
        return cfg_err
    assert policy is not None and exc_doc is not None
    if scanner_exit_code not in (0, 1):
        return {"status": "FAIL", "reason": f"Scanner '{tool}' crashed with exit code {scanner_exit_code}."}
    if report_path is None or not report_path.is_file():
        return {"status": "NOT_RUN", "reason": f"Scanner report missing for '{tool}'."}
    try:
        findings, observed_count = load_scanner_report(report_path, tool)
    except Exception as exc:
        return {"status": "FAIL", "reason": f"Unreadable or malformed scanner report: {exc}"}
    scanned_count = scanned_targets_override if scanned_targets_override is not None else observed_count
    if scanned_count < min_targets:
        return {"status": "INCOMPLETE_COVERAGE", "scanned_targets": scanned_count, "reason": f"Scanned {scanned_count} target(s); expected at least {min_targets} (empty findings array without coverage evidence is not PASS)."}

    mode = str(policy.get("enforcement_mode", "enforce")).strip()
    ignore_unfixed = bool((policy.get("trivy") or {}).get("ignore_unfixed", False))
    buckets = _classify_findings(
        findings, policy.get("severity_actions") or {}, ignore_unfixed,
        exc_doc.get("exceptions") or [], target, today or dt.date.today(),
    )
    blocking_count = len(buckets["blocking"])
    return {
        "status": "FAIL" if (mode == "enforce" and blocking_count > 0) else "PASS",
        "mode": mode, "tool": tool, "target": target, "scanned_targets": scanned_count,
        "total_findings": len(findings), "blocking_count": blocking_count,
        "would_fail_count": blocking_count, "unfixed_risk_count": len(buckets["unfixed_risk"]),
        "excepted_count": len(buckets["excepted"]), "warning_count": len(buckets["warnings"]),
        "exception_notes": buckets["exception_notes"],
        "blocking_findings": buckets["blocking"], "unfixed_risk_findings": buckets["unfixed_risk"],
    }


# Parse CLI flags and exit 0 only when gate status is PASS
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for the deterministic security policy gate."""
    parser = argparse.ArgumentParser(description="Evaluate scanner JSON output against policy.yaml and exceptions.yaml.")
    parser.add_argument("--policy", default="security/policy.yaml", help="Path to security/policy.yaml.")
    parser.add_argument("--exceptions", default="security/exceptions.yaml", help="Path to security/exceptions.yaml.")
    parser.add_argument("--report", help="Path to scanner JSON report.")
    parser.add_argument("--tool", required=True, choices=("trivy", "semgrep", "gitleaks", "pip-audit", "sarif"))
    parser.add_argument("--target", default="repo", help="Target name or image being evaluated.")
    parser.add_argument("--scanner-exit-code", type=int, default=0, help="Raw exit code from the scanner process.")
    parser.add_argument("--min-targets", type=int, default=1, help="Minimum scanned targets required for coverage.")
    parser.add_argument("--scanned-targets", type=int, default=None, help="Independent observed target count (required for empty Gitleaks arrays).")
    parser.add_argument("--not-applicable", action="store_true", help="Mark control explicitly NOT_APPLICABLE.")
    parser.add_argument("--today", help="Override current date (YYYY-MM-DD) for deterministic expiry checks.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    ref_date = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    result = evaluate_gate(
        Path(args.policy), Path(args.exceptions), Path(args.report) if args.report else None,
        tool=args.tool, target=args.target, scanner_exit_code=args.scanner_exit_code,
        min_targets=args.min_targets, today=ref_date,
        scanned_targets_override=args.scanned_targets, not_applicable=args.not_applicable,
    )
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['status']}: {args.tool} ({args.target}) — blocking={result.get('blocking_count', 0)}, unfixed_risk={result.get('unfixed_risk_count', 0)}, excepted={result.get('excepted_count', 0)}")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
