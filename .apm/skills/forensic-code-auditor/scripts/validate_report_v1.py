#!/usr/bin/env python3
"""Validate legacy v1 forensic report structure and evidence/assurance consistency.

Key Input Dependencies:
    - Report JSON file (positional report argument)
    - assets/templates/report-v1.schema.json
    - jsonschema package

Usage:
    python3 scripts/validate_report_v1.py WORKSPACE/report-v1.json

Index:
    _check_operations_and_scope, _check_findings, validate, main
"""

import argparse
import json
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[1]


# Validate v1 operation completion items and scope coverage rules.
def _check_operations_and_scope(report: dict[str, Any], errors: list[str]) -> bool:
    """Validate operation completion and scope rules, returning whether scope is incomplete.

    Args:
        report (dict[str, Any]): Parsed v1 report dictionary.
        errors (list[str]): Error accumulator list.

    Returns:
        bool: True if any operation is missing or unresolved.
    """
    incomplete = not report["operations"]
    for op in report["operations"]:
        for key, item in op["completion"].items():
            if item["status"] == "complete" and (not item["evidence"] or item["needed"]):
                errors.append(f'{op["id"]}.{key}: complete requires evidence and no missing evidence')
            if item["status"] == "unresolved":
                incomplete = True
                if not item["needed"].strip():
                    errors.append(f'{op["id"]}.{key}: unresolved requires needed evidence')
    for scope in report["scope"]:
        if scope["status"] == "verified" and (not scope["evidence"] or scope["limitations"]):
            errors.append(f'{scope["id"]}: verified scope requires evidence and resolved limitations')
        if scope["status"] != "verified" and not scope["limitations"]:
            errors.append(f'{scope["id"]}: unverified scope requires limitations')
    return incomplete


# Validate v1 findings against operation IDs, policy baseline, and proof requirements.
def _check_findings(report: dict[str, Any], operation_ids: set[str], errors: list[str]) -> None:
    """Validate v1 finding classifications, policy basis, and dynamic test proofs.

    Args:
        report (dict[str, Any]): Parsed v1 report dictionary.
        operation_ids (set[str]): Known operation IDs in the report.
        errors (list[str]): Error accumulator list.
    """
    for finding in report["findings"]:
        fid = finding["id"]
        if finding["operation_id"] not in operation_ids:
            errors.append(f"{fid}: unknown operation")
        status, verification = finding["evidence_status"], finding["verification"]
        if status in ("CONFIRMED", "REFUTED"):
            if verification not in ("STATIC_PROVEN", "DYNAMIC_REPRODUCED") or not finding["proof"]:
                errors.append(f"{fid}: confirmed/refuted requires executed or complete static proof")
        if status in ("CONFIRMED", "SUSPECTED") and not finding["invariant_source"]:
            errors.append(f"{fid}: violation requires sourced invariant")
        if status in ("SUSPECTED", "NON LIQUET") and not finding["unresolved"]:
            errors.append(f"{fid}: uncertain evidence requires unresolved prerequisites")
        if finding["policy_violation"] and status in ("CONFIRMED", "SUSPECTED") and not finding["policy_independent"]:
            errors.append(f"{fid}: no independent policy baseline; use NON LIQUET")
        test = finding["test"]
        if verification == "DYNAMIC_REPRODUCED":
            if not test["executed"] or any(not test[k].strip() for k in ("command", "environment", "result", "durable_effects")):
                errors.append(f"{fid}: dynamic proof requires actual execution and durable effects")
            if test["environment"] != "isolated-local-synthetic":
                errors.append(f"{fid}: dynamic proof environment must be isolated-local-synthetic")
        if verification in ("TEST_GENERATED", "NOT_VERIFIED") and test["executed"]:
            errors.append(f"{fid}: executed claim contradicts verification state")


# Validate a legacy v1 report against schema and semantic consistency rules.
def validate(report: dict[str, Any]) -> list[str]:
    """Return all structural and semantic errors without mutating the report.

    Args:
        report (dict[str, Any]): Parsed v1 report dictionary.

    Returns:
        list[str]: List of validation error messages (empty when valid).
    """
    schema = json.loads((ROOT / "assets/templates/report-v1.schema.json").read_text())
    errors = [f"{list(e.path)}: {e.message}" for e in jsonschema.Draft202012Validator(schema).iter_errors(report)]
    if errors:
        return errors
    for collection in ("scope", "operations", "findings"):
        ids = [item["id"] for item in report[collection]]
        if len(set(ids)) != len(ids):
            errors.append(f"duplicate {collection} id")

    operation_ids = {op["id"] for op in report["operations"]}
    incomplete = _check_operations_and_scope(report, errors)
    unverified = any(s["status"] != "verified" for s in report["scope"]) or incomplete
    critical_unverified = any(s["critical"] and s["status"] != "verified" for s in report["scope"])
    if report["assurance"] == "VERIFIED_SCOPE" and unverified:
        errors.append("VERIFIED_SCOPE requires complete operations and verified scope")
    if report["conclusion"] == "NO_FINDINGS_IN_VERIFIED_SCOPE":
        if critical_unverified or incomplete or not any(s["status"] == "verified" for s in report["scope"]):
            errors.append("zero findings cannot qualify unverified critical scope")
    actionable = [f for f in report["findings"] if f["evidence_status"] in ("CONFIRMED", "SUSPECTED")]
    if actionable and report["conclusion"] != "FINDINGS_REPORTED":
        errors.append("actionable findings require FINDINGS_REPORTED")
    if not actionable and report["conclusion"] == "FINDINGS_REPORTED":
        errors.append("FINDINGS_REPORTED requires confirmed/suspected finding")
    assessed = any(s["status"] in ("reviewed", "verified", "partially_examined") for s in report["scope"])
    if report["assurance"] == "NOT_ASSESSED" and (assessed or report["findings"]):
        errors.append("NOT_ASSESSED contradicts examined evidence")
    if (report["conclusion"] == "NOT_ASSESSED") != (report["assurance"] == "NOT_ASSESSED"):
        errors.append("NOT_ASSESSED conclusion and assurance must agree")
    _check_findings(report, operation_ids, errors)
    return errors


# CLI entrypoint for legacy v1 report validation.
def main() -> bool:
    """Validate a v1 report file and return True if errors were found."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        errors = validate(json.loads(args.report.read_text()))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    for error in errors:
        print(error)
    print("INVALID" if errors else "VALID (structure/consistency only)")
    return bool(errors)


if __name__ == "__main__":
    raise SystemExit(main())
