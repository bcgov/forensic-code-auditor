#!/usr/bin/env python3
"""Validate presentation/report consistency and optional rendered assessment totals.

Key Input Dependencies:
    - Canonical report JSON (positional report argument)
    - Optional presentation JSON (--presentation) and rendered HTML (--html)
    - scripts/exclusion_review.py (shared exclusion and evidence checks)
    - scripts/render_assessment.py (methodology_gaps)

Usage:
    python3 scripts/validate_assessment.py WORKSPACE/report.json --presentation WORKSPACE/assessment.json --html WORKSPACE/assessment.html

Index:
    finding_map, _duplicates, _validate_linked_findings, _validate_risk_entry,
    _validate_question_entry, _validate_vuln_entry, _validate_vector_entry,
    _validate_advisory_methodology, validate_presentation, validate_rendered,
    validate_assessment, combine_reports, main
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys
from typing import Any

from exclusion_review import deployment_errors

ACTIVE = ("CONFIRMED", "SUSPECTED", "NON LIQUET")
STATUSES = (*ACTIVE, "REFUTED")
VECTOR_STATUSES = (
    "CONFIRMED MECHANISM",
    "PARTIALLY DEMONSTRATED",
    "SUSPECTED",
    "NON LIQUET",
    "HYPOTHESIS - NOT TESTED",
    "REFUTED",
)
VECTOR_CONFIDENCE = ("HIGH", "MEDIUM", "LOW", "NOT ASSESSED")
VECTOR_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NOT RATED")
VULN_APPLICABILITY = ("CONFIRMED PRESENT", "POTENTIAL - VERSION UNVERIFIED", "NOT APPLICABLE")
VULN_PRODUCTION_SOURCES = ("PRODUCTION", "OWNER STATEMENT")
VECTOR_FIELDS = (
    "vector_id", "status", "evidence_confidence", "current_severity",
    "potential_severity", "established", "unresolved", "potential_consequence",
    "prerequisites", "security_boundary", "evidence_required",
    "validation_approach", "confirms", "refutes",
)


# Build an ID-keyed finding lookup from report.json, rejecting duplicates.
def finding_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index report findings by ID and reject duplicate finding IDs.

    Args:
        report (dict[str, Any]): Canonical report dictionary.

    Returns:
        dict[str, dict[str, Any]]: Finding ID to finding dictionary mapping.

    Raises:
        ValueError: If duplicate finding IDs exist.
    """
    findings = report.get("findings", [])
    if len({finding["id"] for finding in findings}) != len(findings):
        raise ValueError("duplicate finding IDs in report")
    return {finding["id"]: finding for finding in findings}


# Return sorted duplicate items from an identifier list.
def _duplicates(items: list[str]) -> list[str]:
    """Return sorted unique values that appear more than once in items.

    Args:
        items (list[str]): Identifier list.

    Returns:
        list[str]: Sorted duplicate identifiers.
    """
    counts = Counter(items)
    return sorted(ident for ident, count in counts.items() if count > 1)


# Validate finding IDs, severities, and evidence statuses linked from an entry.
def _validate_linked_findings(
    entry: dict[str, Any],
    ids: list[str],
    by_id: dict[str, dict[str, Any]],
    errors: list[str],
) -> None:
    """Verify linked finding IDs exist and match entry severity/evidence_status.

    Args:
        entry (dict[str, Any]): Presentation section entry.
        ids (list[str]): Linked finding IDs.
        by_id (dict[str, dict[str, Any]]): Report finding map.
        errors (list[str]): Error accumulator list.
    """
    for ident in ids:
        if ident not in by_id:
            errors.append(f"unknown linked finding {ident}")
            continue
        finding = by_id[ident]
        severity = entry.get("severity")
        status = entry.get("evidence_status")
        if severity is not None and severity != finding["severity"]:
            errors.append(f"{ident}: summary severity {severity} differs from finding {finding['severity']}")
        if status is not None and status != finding["evidence_status"]:
            errors.append(f"{ident}: summary evidence {status} differs from finding {finding['evidence_status']}")


# Validate heading severity/status tokens on a risk_summaries entry.
def _validate_risk_entry(
    entry: dict[str, Any],
    ids: list[str],
    by_id: dict[str, dict[str, Any]],
    risk_ids: list[str],
    errors: list[str],
) -> None:
    """Validate risk summary heading parity with linked finding fields.

    Args:
        entry (dict[str, Any]): Risk summary entry.
        ids (list[str]): Linked finding IDs (must have length 1).
        by_id (dict[str, dict[str, Any]]): Report finding map.
        risk_ids (list[str]): Accumulator of covered finding IDs.
        errors (list[str]): Error accumulator list.
    """
    risk_ids.extend(ids)
    heading = entry.get("heading", "")
    for ident in ids:
        finding = by_id[ident]
        heading_severity = re.search(r"\b(CRITICAL|HIGH|MEDIUM|LOW)\b", heading)
        heading_status = re.search(r"\b(CONFIRMED|SUSPECTED|NON LIQUET|REFUTED)\b", heading)
        if heading_severity and heading_severity.group(1) != finding["severity"]:
            errors.append(
                f"{ident}: summary heading severity {heading_severity.group(1)} "
                f"differs from finding {finding['severity']}"
            )
        if heading_status and heading_status.group(1) != finding["evidence_status"]:
            errors.append(
                f"{ident}: summary heading evidence {heading_status.group(1)} "
                f"differs from finding {finding['evidence_status']}"
            )


# Validate open/answered question placement and status consistency.
def _validate_question_entry(
    entry: dict[str, Any],
    open_section: bool,
    answered_section: bool,
    question_ids: list[str],
    errors: list[str],
) -> None:
    """Validate OQ-* question status against open/answered section placement.

    Args:
        entry (dict[str, Any]): Question entry dictionary.
        open_section (bool): Whether containing section is open/unanswered.
        answered_section (bool): Whether containing section is closed/answered.
        question_ids (list[str]): Accumulator of OQ-* IDs.
        errors (list[str]): Error accumulator list.
    """
    question_id = re.match(r"(OQ-\d+)", entry.get("heading", ""))
    if not question_id:
        return
    qid = question_id.group(1)
    question_ids.append(qid)
    question_status = entry.get("question_status")
    if question_status == "open" or open_section:
        if question_status == "answered" or answered_section:
            errors.append(f"{qid}: Open question counted in answered section")
        if "confirmed" in entry.get("heading", "").lower() or entry.get("evidence_status") == "CONFIRMED":
            errors.append(f"{qid}: open question carries CONFIRMED")


# Validate known_vulnerabilities entry applicability and production evidence.
def _validate_vuln_entry(
    entry: dict[str, Any],
    ids: list[str],
    by_id: dict[str, dict[str, Any]],
    advisory_ids: list[str],
    errors: list[str],
    evidence_root: Path | None,
) -> None:
    """Validate a known-vulnerability card's applicability and finding linkage.

    Args:
        entry (dict[str, Any]): Known-vulnerability entry.
        ids (list[str]): Linked finding IDs.
        by_id (dict[str, dict[str, Any]]): Report finding map.
        evidence_root: Optional workspace for resolving deployment evidence.
        advisory_ids (list[str]): Accumulator of advisory IDs.
        errors (list[str]): Error accumulator list.
    """
    advisory = entry.get("advisory_id", "<unidentified advisory>")
    advisory_ids.append(advisory)
    errors.extend(deployment_errors(entry, evidence_root))
    verdict = str(entry.get("version_assessment") or "")
    if entry.get("applicability") == "NOT APPLICABLE" and verdict.startswith(("LISTED_", "PRESUMED_")):
        errors.append(f"{advisory}: NOT APPLICABLE contradicts version assessment {verdict}; a vendor version list cannot clear it")
    if verdict.startswith("PRESUMED_") and entry.get("applicability") == "CONFIRMED PRESENT" and entry.get("source_copy") not in VULN_PRODUCTION_SOURCES:
        errors.append(f"{advisory}: a presumed-affected release needs production or owner-statement version evidence to be CONFIRMED PRESENT")
    if entry.get("applicability") == "CONFIRMED PRESENT":
        if entry.get("source_copy") not in VULN_PRODUCTION_SOURCES:
            errors.append(f"{advisory}: CONFIRMED PRESENT requires production or owner-statement version evidence")
        if not any(by_id.get(ident, {}).get("evidence_status") == "CONFIRMED" for ident in ids):
            errors.append(f"{advisory}: CONFIRMED PRESENT requires a linked CONFIRMED finding")


# Validate threat_vectors entry completeness, enums, and status/severity guards.
def _validate_vector_entry(
    entry: dict[str, Any],
    ids: list[str],
    by_id: dict[str, dict[str, Any]],
    vector_ids: list[str],
    errors: list[str],
) -> None:
    """Validate required fields, enums, and status rules on a threat vector card.

    Args:
        entry (dict[str, Any]): Threat-vector entry.
        ids (list[str]): Linked finding IDs.
        by_id (dict[str, dict[str, Any]]): Report finding map.
        vector_ids (list[str]): Accumulator of vector IDs.
        errors (list[str]): Error accumulator list.
    """
    missing = [field for field in VECTOR_FIELDS if not entry.get(field)]
    if missing:
        errors.append(f"{entry.get('vector_id', '<unidentified vector>')}: missing threat-vector fields: {', '.join(missing)}")
    vector_id = entry.get("vector_id")
    if vector_id:
        vector_ids.append(vector_id)
    if entry.get("status") not in VECTOR_STATUSES:
        errors.append(f"{vector_id}: unknown vector status {entry.get('status')}")
    if entry.get("evidence_confidence") not in VECTOR_CONFIDENCE:
        errors.append(f"{vector_id}: unknown evidence confidence {entry.get('evidence_confidence')}")
    for field in ("current_severity", "potential_severity"):
        if entry.get(field) not in VECTOR_SEVERITIES:
            errors.append(f"{vector_id}: unknown {field} {entry.get(field)}")
    if entry.get("status") == "HYPOTHESIS - NOT TESTED" and entry.get("current_severity") != "NOT RATED":
        errors.append(f"{vector_id}: untested hypothesis must keep current severity NOT RATED")
    if entry.get("status") == "CONFIRMED MECHANISM" and not any(by_id.get(ident, {}).get("evidence_status") == "CONFIRMED" for ident in ids):
        errors.append(f"{vector_id}: confirmed mechanism requires at least one linked CONFIRMED finding")


# Check that methodology text documents multi-source advisory enumeration.
def _validate_advisory_methodology(presentation: dict[str, Any], errors: list[str]) -> None:
    """Verify methodology states both advisory reconciliation and CVE DB enumeration.

    Args:
        presentation (dict[str, Any]): Presentation JSON dictionary.
        errors (list[str]): Error accumulator list.
    """
    method_text = " ".join(
        f"{entry.get('heading', '')} {entry.get('text', '')}".lower()
        for section in presentation.get("sections", [])
        if section.get("purpose") == "methodology"
        for entry in section.get("entries", [])
    )
    if "advisor" not in method_text:
        errors.append("methodology must state how vendor advisories were reconciled when known vulnerabilities are reported")
    if not ("enumerat" in method_text and any(k in method_text for k in ("nvd", "opencve", "cve database", "cve feed", "cpe"))):
        errors.append(
            "methodology must state that every vendor advisory for each platform component was enumerated "
            "and a CVE database (NVD or OpenCVE) was queried by product and version, not only the advisories supplied by the requester"
        )


# Validate presentation JSON sections against canonical report findings.
def validate_presentation(
    presentation: dict[str, Any],
    report: dict[str, Any],
    *,
    check_risk_coverage: bool = True,
    evidence_root: Path | None = None,
) -> list[str]:
    """Validate presentation JSON parity with report.json findings and rules.

    Args:
        presentation (dict[str, Any]): Presentation JSON dictionary.
        report (dict[str, Any]): Canonical report JSON dictionary.
        evidence_root: Workspace for resolving deployment evidence, when available.
        check_risk_coverage (bool): Require unique 1:1 risk_summaries coverage.

    Returns:
        list[str]: List of validation error messages.
    """
    from render_assessment import methodology_gaps

    errors: list[str] = []
    gaps = methodology_gaps(presentation)
    if gaps:
        errors.append(f"methodology section missing topics: {', '.join(gaps)}")
    by_id = finding_map(report)
    risk_ids: list[str] = []
    question_ids: list[str] = []
    vector_ids: list[str] = []
    advisory_ids: list[str] = []
    has_risk_section = False

    for section in presentation.get("sections", []):
        purpose = section.get("purpose")
        has_risk_section = has_risk_section or purpose == "risk_summaries"
        heading = section.get("heading", "").lower()
        open_section = purpose == "questions" and ("open" in heading or "unanswered" in heading)
        answered_section = purpose == "questions" and ("closed" in heading or "answered" in heading)
        if open_section:
            declared = re.search(r"(\d+)\s+open\s+questions?", heading)
            if declared and int(declared.group(1)) != len(section.get("entries", [])):
                errors.append(f"open question count {declared.group(1)} differs from entries {len(section.get('entries', []))}")
        for entry in section.get("entries", []):
            ids = entry.get("findings", [])
            if purpose == "methodology" and ids:
                errors.append("methodology entries describe the method and must not link findings")
                continue
            if purpose == "risk_summaries" and len(ids) != 1:
                errors.append("risk summary must reference exactly one finding")
                continue
            _validate_linked_findings(entry, ids, by_id, errors)
            if purpose == "risk_summaries":
                _validate_risk_entry(entry, ids, by_id, risk_ids, errors)
            elif purpose == "questions":
                _validate_question_entry(entry, open_section, answered_section, question_ids, errors)
            elif purpose == "known_vulnerabilities":
                _validate_vuln_entry(entry, ids, by_id, advisory_ids, errors, evidence_root)
            elif purpose == "threat_vectors":
                _validate_vector_entry(entry, ids, by_id, vector_ids, errors)

    if _duplicates(question_ids):
        errors.append("question ID appears in multiple sections: " + ", ".join(_duplicates(question_ids)))
    if advisory_ids:
        _validate_advisory_methodology(presentation, errors)
    if _duplicates(advisory_ids):
        errors.append("advisory ID appears more than once: " + ", ".join(_duplicates(advisory_ids)))
    if _duplicates(vector_ids):
        errors.append("threat vector ID appears more than once: " + ", ".join(_duplicates(vector_ids)))
    if check_risk_coverage and has_risk_section:
        if _duplicates(risk_ids):
            errors.append("duplicate risk summaries: " + ", ".join(_duplicates(risk_ids)))
        missing_risks = sorted(set(by_id) - set(risk_ids))
        if missing_risks:
            errors.append("missing risk summaries: " + ", ".join(missing_risks))
    return errors


# Validate rendered HTML counts, heat-map IDs, and card parity against JSON.
def validate_rendered(
    report: dict[str, Any],
    html_path: str | Path | None,
    presentation: dict[str, Any] | None = None,
) -> list[str]:
    """Verify rendered HTML counts, heat-map pills, and card attributes match JSON.

    Args:
        report (dict[str, Any]): Canonical report dictionary.
        html_path (str | Path | None): Path to rendered assessment HTML or None.
        presentation (dict[str, Any] | None): Optional presentation JSON dictionary.

    Returns:
        list[str]: List of rendered parity errors.
    """
    if html_path is None:
        return []
    errors: list[str] = []
    text = Path(html_path).read_text(encoding="utf-8", errors="replace")
    counts = Counter(finding["evidence_status"] for finding in report["findings"])
    expected = {"total": len(report["findings"]), **{status: counts[status] for status in STATUSES}}
    match = re.search(r'<script type="application/json" id="assessment-counts">({.*?})</script>', text, re.S)
    if not match:
        return ["rendered HTML missing assessment-counts data"]
    try:
        actual = json.loads(match.group(1))
    except json.JSONDecodeError:
        return ["rendered assessment-counts is invalid JSON"]
    for key, value in expected.items():
        if actual.get(key) != value:
            errors.append(f"rendered total finding count differs for {key}: {actual.get(key)} != {value}")
    heatmap_ids = set(re.findall(r'class="hm-pill" href="#([^"]+)"', text))
    active_ids = {f["id"] for f in report["findings"] if f["evidence_status"] in ACTIVE}
    if heatmap_ids != active_ids:
        errors.append("rendered heat-map IDs differ from active findings")
    if presentation:
        expected_vectors = {
            (e["vector_id"], e["status"])
            for s in presentation.get("sections", []) if s.get("purpose") == "threat_vectors"
            for e in s.get("entries", [])
        }
        actual_vectors = set(re.findall(r'<article class="threat-vector-card" data-vector-id="([^"]+)" data-status="([^"]+)"', text))
        expected_advisories = {
            (e["advisory_id"], e["applicability"])
            for s in presentation.get("sections", []) if s.get("purpose") == "known_vulnerabilities"
            for e in s.get("entries", [])
        }
        actual_advisories = set(re.findall(r'<article class="known-vuln-card" data-advisory-id="([^"]+)" data-applicability="([^"]+)"', text))
        if actual_advisories != expected_advisories:
            errors.append("rendered known-vulnerability IDs/applicability differ from presentation data")
        if actual_vectors != expected_vectors:
            errors.append("rendered threat-vector IDs/statuses differ from presentation data")
        if "remediation_assessment" in presentation:
            rm_match = re.search(
                r'<script type="application/json" id="remediation-assessment-data">(.*?)</script>',
                text,
                re.DOTALL,
            )
            if not rm_match:
                errors.append("rendered HTML missing canonical remediation-assessment-data JSON block")
            else:
                rendered_rm = json.loads(rm_match.group(1))
                if rendered_rm != presentation["remediation_assessment"]:
                    errors.append("rendered remediation_assessment differs from canonical presentation decisions")
                for comp in rendered_rm.get("components", []):
                    if not comp.get("installation_evidenced") and (
                        comp.get("deployment_critical_count") is not None
                        or comp.get("deployment_high_count") is not None
                    ):
                        errors.append(
                            f"component {comp.get('name')} has unverified installation/version but reports non-null deployment CVE counts"
                        )
    if re.search(r'<(?:script|link)\b[^>]*(?:src|href)=["\']https?://', text, re.IGNORECASE):
        errors.append("rendered HTML contains external CDN/network script or stylesheet reference")
    return errors


# Run presentation and rendered HTML consistency validation.
def validate_assessment(
    report: dict[str, Any],
    presentation: dict[str, Any] | None = None,
    html_path: str | Path | None = None,
    *,
    raise_on_presentation: bool = False,
    evidence_root: Path | None = None,
) -> list[str]:
    """Validate report, optional presentation, and optional rendered HTML together.

    Args:
        report (dict[str, Any]): Canonical report dictionary.
        presentation (dict[str, Any] | None): Optional presentation dictionary.
        html_path (str | Path | None): Optional rendered HTML path.
        evidence_root: Workspace for resolving deployment evidence, when available.
        raise_on_presentation (bool): Raise ValueError if presentation errors exist.

    Returns:
        list[str]: Combined validation error messages.

    Raises:
        ValueError: When open questions are counted as answered or raise_on_presentation is True.
    """
    errors: list[str] = []
    if presentation is not None:
        presentation_errors = validate_presentation(presentation, report, evidence_root=evidence_root)
        if any("Open question counted in answered section" in error for error in presentation_errors):
            raise ValueError("Open question section cannot contain answered questions")
        if raise_on_presentation and presentation_errors:
            raise ValueError("; ".join(presentation_errors))
        errors.extend(presentation_errors)
    errors.extend(validate_rendered(report, html_path, presentation))
    return errors


# Merge findings across multiple reports sharing schema, assurance, and conclusion.
def combine_reports(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine findings from multiple compatible schema-v2 reports.

    Args:
        reports (list[dict[str, Any]]): Non-empty list of report dictionaries.

    Returns:
        dict[str, Any]: Primary report with concatenated findings.

    Raises:
        ValueError: If reports is empty or metadata keys disagree.
    """
    if not reports:
        raise ValueError("at least one report is required")
    primary, *additional = reports
    for report in additional:
        if any(report[key] != primary[key] for key in ("schema_version", "assurance", "conclusion")):
            raise ValueError("Additional reports must share schema, assurance and conclusion")
    return dict(primary, findings=[finding for report in reports for finding in report["findings"]])


# CLI entrypoint for assessment presentation and HTML parity validation.
def main() -> None:
    """Parse arguments, validate report/presentation/HTML parity, and exit."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--additional-report", action="append", default=[], type=Path)
    parser.add_argument("--presentation", type=Path)
    parser.add_argument("--html", type=Path)
    args = parser.parse_args()
    try:
        reports = [json.loads(path.read_text(encoding="utf-8")) for path in [args.report, *args.additional_report]]
        report = combine_reports(reports)
        presentation = json.loads(args.presentation.read_text(encoding="utf-8")) if args.presentation else None
        errors = validate_assessment(report, presentation, args.html, evidence_root=args.presentation.parent if args.presentation else None)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    for error in errors:
        print(error)
    if presentation is not None and "remediation_assessment" not in presentation:
        print(
            "WARNING: presentation omits remediation_assessment; render_assessment.py will fall back "
            "to the non-D3 layout instead of the Executive remediation summary.",
            file=sys.stderr,
        )
    print("INVALID" if errors else "VALID: report, presentation and rendered counts are consistent")
    raise SystemExit(bool(errors))


if __name__ == "__main__":
    main()
