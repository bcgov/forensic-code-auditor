#!/usr/bin/env python3
"""Translate analyst-approved verification results into reconcile_report.py changes.

Key Input Dependencies:
    - Canonical forensic-code-auditor report JSON (--report WORKSPACE/report.json)
    - Verification manifest JSON (--manifest WORKSPACE/verification-tests/verification-manifest.json)
    - Explicit analyst adjudications JSON (--adjudications) or --init-adjudications to scaffold one

Usage:
    python3 scripts/apply_verification_results.py \
        --manifest WORKSPACE/verification-tests/verification-manifest.json \
        --init-adjudications WORKSPACE/verification-tests/adjudications.json

    python3 scripts/apply_verification_results.py \
        --report WORKSPACE/report.json \
        --manifest WORKSPACE/verification-tests/verification-manifest.json \
        --adjudications WORKSPACE/verification-tests/adjudications.json \
        --output WORKSPACE/verification-tests/reconcile-changes.json \
        --refresh-readme

Index:
    _sha256_file, init_adjudications_template, _validate_decision,
    build_reconcile_changes, main
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import plan_verification_tests as pvt

VALID_EVIDENCE_STATUS = {"CONFIRMED", "SUSPECTED", "NON LIQUET", "REFUTED"}
VALID_VERIFICATION = {
    "DYNAMIC_REPRODUCED",
    "STATIC_PROVEN",
    "TEST_GENERATED",
    "NOT_VERIFIED",
}


# Compute hex SHA-256 digest of a verification artifact file.
def _sha256_file(path: Path) -> str:
    """Return the lowercase SHA-256 hex digest for a file.

    Args:
        path (Path): Existing file path to hash.

    Returns:
        str: 64-character hexadecimal SHA-256 digest.
    """
    return hashlib.sha256(path.read_bytes()).hexdigest()


# Scaffold a draft adjudications JSON file requiring explicit analyst approval.
def init_adjudications_template(manifest_path: Path, output_path: Path) -> dict[str, Any]:
    """Generate a PENDING_ANALYST_REVIEW adjudications file from manifest and results.

    Args:
        manifest_path (Path): Path to verification-manifest.json.
        output_path (Path): Destination JSON path for analyst review.

    Returns:
        dict[str, Any]: Adjudications template dictionary written to disk.
    """
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    base_dir = manifest_path.resolve().parent
    relative_dir = base_dir.relative_to(Path(manifest["workspace_dir"]).resolve())
    results_dir = base_dir / "results"
    decisions: list[dict[str, Any]] = []
    for entry in manifest.get("entries", []):
        result_path = results_dir / entry["result_file"]
        script_path = base_dir / entry["script_file"]
        decisions.append(
            {
                "finding_id": entry["finding_id"],
                "analyst_approved": False,
                "reviewer": "",
                "result_file": (relative_dir / "results" / entry["result_file"]).as_posix(),
                "result_exists": result_path.is_file() and result_path.stat().st_size > 0,
                "result_sha256": _sha256_file(result_path) if result_path.is_file() else None,
                "script_file": (relative_dir / entry["script_file"]).as_posix(),
                "script_exists": script_path.is_file(),
                "evidence_status": entry.get("evidence_status", "SUSPECTED"),
                "verification": entry.get("verification", "NOT_VERIFIED"),
                "summary": "PENDING_ANALYST_REVIEW: inspect result and script before setting analyst_approved=true.",
            }
        )
    payload = {"schema_version": 1, "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(), "decisions": decisions}
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return payload


# Validate one analyst-approved decision against forensic-code-auditor enums.
def _validate_decision(decision: dict[str, Any]) -> None:
    """Validate required fields and enum values on an approved adjudication entry.

    Args:
        decision (dict[str, Any]): Single decision object from adjudications JSON.

    Raises:
        ValueError: If reviewer, evidence_status, or verification is invalid.
    """
    fid = decision.get("finding_id", "<missing>")
    summary = decision.get("summary")
    if not isinstance(summary, str) or not summary.strip() or summary.strip().startswith("PENDING_ANALYST_REVIEW"):
        raise ValueError(f"{fid}: analyst summary required")
    if not isinstance(decision.get("reviewer"), str) or not decision["reviewer"].strip():
        raise ValueError(f"{fid}: analyst_approved=true requires a non-empty 'reviewer'")
    if decision.get("evidence_status") not in VALID_EVIDENCE_STATUS:
        raise ValueError(f"{fid}: invalid evidence_status {decision.get('evidence_status')!r}")
    if decision.get("verification") not in VALID_VERIFICATION:
        raise ValueError(f"{fid}: invalid verification {decision.get('verification')!r}")


# Build a reconcile_report.py schema-v1 change file from approved adjudications.
def build_reconcile_changes(
    report_path: Path,
    manifest_path: Path,
    adjudications_path: Path,
) -> tuple[dict[str, Any], list[str]]:
    """Build reconcile_report.py changes strictly from analyst-approved decisions.

    Args:
        report_path (Path): Path to canonical report.json.
        manifest_path (Path): Path to verification-manifest.json.
        adjudications_path (Path): Path to analyst adjudications JSON.

    Returns:
        tuple[dict[str, Any], list[str]]: (changes payload, skipped finding IDs).
    """
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    adjudications = json.loads(adjudications_path.read_text(encoding="utf-8"))
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    workspace_dir = report_path.resolve().parent
    if manifest.get("schema_version") != 1 or adjudications.get("schema_version") != 1:
        raise ValueError("Unsupported manifest or adjudication version")
    if manifest.get("report_sha256") != hashlib.sha256(report_bytes).hexdigest():
        raise ValueError("Report changed or missing digest, regenerate the plan")
    if adjudications.get("manifest_sha256") != hashlib.sha256(manifest_bytes).hexdigest():
        raise ValueError("Manifest changed, renew analyst review")
    entries = {entry["finding_id"]: entry for entry in manifest["entries"]}
    if len(entries) != len(manifest["entries"]) or len({e["result_file"].casefold() for e in entries.values()}) != len(entries):
        raise ValueError("Ambiguous manifest IDs or result files")
    seen = set()
    findings_by_id = {
        str(item["id"]): item
        for item in report.get("findings", [])
        if isinstance(item, dict) and "id" in item
    }
    upserts: list[dict[str, Any]] = []
    skipped: list[str] = []

    for decision in adjudications.get("decisions", []):
        fid = str(decision.get("finding_id", "")).strip()
        if type(decision.get("analyst_approved")) is not bool:
            raise ValueError(f"{fid}: approval must be a JSON boolean")
        if fid in seen or fid not in entries:
            raise ValueError(f"{fid}: duplicate or unplanned decision")
        seen.add(fid)
        if not decision["analyst_approved"]:
            skipped.append(fid)
            continue
        _validate_decision(decision)
        if fid not in findings_by_id:
            raise ValueError(f"finding_id {fid!r} not found in {report_path}")
        updated = copy.deepcopy(findings_by_id[fid])
        updated["evidence_status"] = decision["evidence_status"]
        updated["verification"] = decision["verification"]
        filename = entries[fid]["result_file"]
        folder = manifest_path.resolve().parent.relative_to(workspace_dir)
        result_rel = (folder / "results" / filename).as_posix()
        result_abs = workspace_dir / result_rel
        if (filename != Path(filename).name or result_rel != decision.get("result_file")
                or result_abs.resolve() != result_abs or not result_abs.is_file()
                or not result_abs.stat().st_size):
            raise ValueError(f"{fid}: missing or invalid result file")
        digest = _sha256_file(result_abs)
        if digest != decision.get("result_sha256"):
            raise ValueError(f"{fid}: result changed since review. Preserve the previous decision and obtain fresh analyst approval.")
        proof = {"path": result_rel, "sha256": digest}
        if proof not in updated.setdefault("proof", []):
            updated["proof"].append(proof)
        upserts.append(updated)

    changes = {
        "schema_version": 1,
        "base_report_sha256": manifest["report_sha256"],
        "upsert_findings": upserts,
        "remove_finding_ids": [],
        "upsert_operations": [],
        "remove_operation_ids": [],
    }
    return changes, skipped


# CLI entrypoint for scaffolding adjudications or generating reconcile_report.py changes.
def main(argv: list[str] | None = None) -> int:
    """Parse arguments and emit adjudications template or reconciliation change file.

    Args:
        argv (list[str] | None): Optional CLI argument vector.

    Returns:
        int: Process exit code (0 on success).
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Path to forensic-code-auditor report.json")
    parser.add_argument("--manifest", type=Path, required=True, help="Path to verification-manifest.json")
    parser.add_argument("--init-adjudications", type=Path, help="Write draft adjudications template here and exit")
    parser.add_argument("--adjudications", type=Path, help="Path to analyst-reviewed adjudications JSON")
    parser.add_argument("--output", type=Path, help="Destination reconcile_report.py change JSON")
    parser.add_argument("--refresh-readme", action="store_true", help="Also refresh verification-tests/README.md")
    args = parser.parse_args(argv)

    if args.init_adjudications:
        payload = init_adjudications_template(args.manifest, args.init_adjudications)
        print(f"Wrote {len(payload['decisions'])} pending adjudication record(s) to {args.init_adjudications}")
        return 0

    if not args.report or not args.adjudications or not args.output:
        parser.error("--report, --adjudications, and --output are required unless --init-adjudications is set")
    for source in (args.report, args.manifest, args.adjudications):
        if args.output.resolve() == source.resolve() or (args.output.exists() and args.output.samefile(source)):
            parser.error("Choose a separate output file for the proposed changes")
    try:
        changes, skipped = build_reconcile_changes(args.report, args.manifest, args.adjudications)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    if not changes["upsert_findings"]:
        parser.error("No approved decisions. Stop and request analyst review before reconciliation.")
    args.output.write_text(json.dumps(changes, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.refresh_readme:
        pvt.refresh_readme_status(args.manifest.resolve().parent)
    print(
        f"Wrote {len(changes['upsert_findings'])} approved finding update(s) to {args.output} "
        f"({len(skipped)} unapproved skipped)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
