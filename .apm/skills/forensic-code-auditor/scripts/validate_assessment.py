"""Validate presentation/report consistency and optional rendered assessment totals."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path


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
    "vector_id",
    "status",
    "evidence_confidence",
    "current_severity",
    "potential_severity",
    "established",
    "unresolved",
    "potential_consequence",
    "prerequisites",
    "security_boundary",
    "evidence_required",
    "validation_approach",
    "confirms",
    "refutes",
)


def finding_map(report):
    findings = report.get("findings", [])
    if len({finding["id"] for finding in findings}) != len(findings):
        raise ValueError("duplicate finding IDs in report")
    return {finding["id"]: finding for finding in findings}


def validate_presentation(presentation, report, *, check_risk_coverage=True):
    errors = []
    from render_assessment import methodology_gaps
    gaps = methodology_gaps(presentation)
    if gaps:
        errors.append(f"methodology section missing topics: {', '.join(gaps)}")
    by_id = finding_map(report)
    risk_ids = []
    question_ids = []
    answered_ids = []
    vector_ids = []
    advisory_ids = []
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
                errors.append(
                    f"open question count {declared.group(1)} differs from entries "
                    f"{len(section.get('entries', []))}"
                )
        for entry in section.get("entries", []):
            ids = entry.get("findings", [])
            question_status = entry.get("question_status")
            if purpose == "methodology" and ids:
                errors.append("methodology entries describe the method and must not link findings")
                continue
            if purpose == "risk_summaries" and len(ids) != 1:
                errors.append("risk summary must reference exactly one finding")
                continue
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
            if purpose == "risk_summaries":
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
            if purpose == "questions":
                question_id = re.match(r"(OQ-\d+)", entry.get("heading", ""))
                if question_id:
                    question_ids.append(question_id.group(1))
                    if question_status == "answered" or answered_section:
                        answered_ids.append(question_id.group(1))
                    if question_status == "open" or open_section:
                        if (question_status == "answered" or answered_section):
                            errors.append(f"{question_id.group(1)}: Open question counted in answered section")
                        if (
                            "confirmed" in entry.get("heading", "").lower()
                            or entry.get("evidence_status") == "CONFIRMED"
                        ):
                            errors.append(f"{question_id.group(1)}: open question carries CONFIRMED")
            if purpose == "known_vulnerabilities":
                advisory = entry.get("advisory_id", "<unidentified advisory>")
                advisory_ids.append(advisory)
                if entry.get("applicability") == "CONFIRMED PRESENT":
                    if entry.get("source_copy") not in VULN_PRODUCTION_SOURCES:
                        errors.append(f"{advisory}: CONFIRMED PRESENT requires production or owner-statement version evidence")
                    if not any(by_id.get(ident, {}).get("evidence_status") == "CONFIRMED" for ident in ids):
                        errors.append(f"{advisory}: CONFIRMED PRESENT requires a linked CONFIRMED finding")
            if purpose == "threat_vectors":
                missing = [field for field in VECTOR_FIELDS if not entry.get(field)]
                if missing:
                    errors.append(
                        f"{entry.get('vector_id', '<unidentified vector>')}: "
                        f"missing threat-vector fields: {', '.join(missing)}"
                    )
                vector_id = entry.get("vector_id")
                if vector_id:
                    vector_ids.append(vector_id)
                if entry.get("status") not in VECTOR_STATUSES:
                    errors.append(f"{vector_id}: unknown vector status {entry.get('status')}")
                if entry.get("evidence_confidence") not in VECTOR_CONFIDENCE:
                    errors.append(
                        f"{vector_id}: unknown evidence confidence {entry.get('evidence_confidence')}"
                    )
                for field in ("current_severity", "potential_severity"):
                    if entry.get(field) not in VECTOR_SEVERITIES:
                        errors.append(f"{vector_id}: unknown {field} {entry.get(field)}")
                if (
                    entry.get("status") == "HYPOTHESIS - NOT TESTED"
                    and entry.get("current_severity") != "NOT RATED"
                ):
                    errors.append(
                        f"{vector_id}: untested hypothesis must keep current severity NOT RATED"
                    )
                if (
                    entry.get("status") == "CONFIRMED MECHANISM"
                    and not any(by_id.get(ident, {}).get("evidence_status") == "CONFIRMED" for ident in ids)
                ):
                    errors.append(
                        f"{vector_id}: confirmed mechanism requires at least one linked CONFIRMED finding"
                    )
    duplicate_questions = sorted({ident for ident in question_ids if question_ids.count(ident) > 1})
    if duplicate_questions:
        errors.append("question ID appears in multiple sections: " + ", ".join(duplicate_questions))
    if advisory_ids:
        method_text = " ".join(
            f"{entry.get('heading', '')} {entry.get('text', '')}".lower()
            for section in presentation.get("sections", [])
            if section.get("purpose") == "methodology"
            for entry in section.get("entries", [])
        )
        if "advisor" not in method_text:
            errors.append("methodology must state how vendor advisories were reconciled when known vulnerabilities are reported")
        if not ("enumerat" in method_text and any(k in method_text for k in ("nvd", "opencve", "cve database", "cve feed", "cpe"))):
            errors.append("methodology must state that every vendor advisory for each platform component was enumerated and a CVE database (NVD or OpenCVE) was queried by product and version, not only the advisories supplied by the requester")
    duplicate_advisories = sorted({ident for ident in advisory_ids if advisory_ids.count(ident) > 1})
    if duplicate_advisories:
        errors.append("advisory ID appears more than once: " + ", ".join(duplicate_advisories))
    duplicate_vectors = sorted({ident for ident in vector_ids if vector_ids.count(ident) > 1})
    if duplicate_vectors:
        errors.append("threat vector ID appears more than once: " + ", ".join(duplicate_vectors))
    if check_risk_coverage and has_risk_section:
        duplicate_risks = sorted({ident for ident in risk_ids if risk_ids.count(ident) > 1})
        missing_risks = sorted(set(by_id) - set(risk_ids))
        if duplicate_risks:
            errors.append("duplicate risk summaries: " + ", ".join(duplicate_risks))
        if missing_risks:
            errors.append("missing risk summaries: " + ", ".join(missing_risks))
    return errors


def validate_rendered(report, html_path, presentation=None):
    errors = []
    if html_path is None:
        return errors
    text = Path(html_path).read_text(encoding="utf-8", errors="replace")
    counts = Counter(finding["evidence_status"] for finding in report["findings"])
    expected = {
        "total": len(report["findings"]),
        **{status: counts[status] for status in STATUSES},
    }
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
    active_ids = {
        finding["id"]
        for finding in report["findings"]
        if finding["evidence_status"] in ACTIVE
    }
    if heatmap_ids != active_ids:
        errors.append("rendered heat-map IDs differ from active findings")
    if presentation:
        expected_vectors = {
            (entry["vector_id"], entry["status"])
            for section in presentation.get("sections", [])
            if section.get("purpose") == "threat_vectors"
            for entry in section.get("entries", [])
        }
        actual_vectors = {
            (vector_id, status)
            for vector_id, status in re.findall(
                r'<article class="threat-vector-card" data-vector-id="([^"]+)" '
                r'data-status="([^"]+)"',
                text,
            )
        }
        expected_advisories = {
            (entry["advisory_id"], entry["applicability"])
            for section in presentation.get("sections", [])
            if section.get("purpose") == "known_vulnerabilities"
            for entry in section.get("entries", [])
        }
        actual_advisories = set(re.findall(
            r'<article class="known-vuln-card" data-advisory-id="([^"]+)" data-applicability="([^"]+)"', text))
        if actual_advisories != expected_advisories:
            errors.append("rendered known-vulnerability IDs/applicability differ from presentation data")
        if actual_vectors != expected_vectors:
            errors.append(
                "rendered threat-vector IDs/statuses differ from presentation data"
            )
    return errors


def validate_assessment(report, presentation=None, html_path=None, *, raise_on_presentation=False):
    errors = []
    if presentation is not None:
        presentation_errors = validate_presentation(presentation, report)
        if any("Open question counted in answered section" in error for error in presentation_errors):
            raise ValueError("Open question section cannot contain answered questions")
        if raise_on_presentation and presentation_errors:
            raise ValueError("; ".join(presentation_errors))
        errors.extend(presentation_errors)
    errors.extend(validate_rendered(report, html_path, presentation))
    return errors


def combine_reports(reports):
    if not reports:
        raise ValueError("at least one report is required")
    primary, *additional = reports
    for report in additional:
        if any(report[key] != primary[key] for key in ("schema_version", "assurance", "conclusion")):
            raise ValueError("Additional reports must share schema, assurance and conclusion")
    return dict(primary, findings=[finding for report in reports for finding in report["findings"]])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--additional-report", action="append", default=[], type=Path)
    parser.add_argument("--presentation", type=Path)
    parser.add_argument("--html", type=Path)
    args = parser.parse_args()
    try:
        reports = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in [args.report, *args.additional_report]
        ]
        report = combine_reports(reports)
        presentation = (
            json.loads(args.presentation.read_text(encoding="utf-8"))
            if args.presentation
            else None
        )
        errors = validate_assessment(report, presentation, args.html)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    for error in errors:
        print(error)
    print("INVALID" if errors else "VALID: report, presentation and rendered counts are consistent")
    raise SystemExit(bool(errors))


if __name__ == "__main__":
    main()
