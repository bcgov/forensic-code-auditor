"""Purpose: Derive the read-only verification status view from workspace artifacts.

Key Input Dependencies:
    Manifest, original report, optional decisions, patch, results and operator fields.
Usage:
    python3 scripts/plan_verification_tests.py --output-dir WORKSPACE/verification-tests --refresh-status
Index:
    read_optional, matches, review_state, task_row, refresh_tracker
"""
import hashlib
import json
from pathlib import Path
from typing import Any

from apply_verification_results import _validate_decision
from verification_result import TEMPLATES, canonical_result, check_schema, render


# Missing optional files contribute no state.
def read_optional(path: Path) -> dict[str, Any]:
    """Load a workspace object if present.

    Args:
        path: JSON file location.

    Returns:
        The parsed object or an empty mapping.
    """
    return json.loads(path.read_bytes()) if path.exists() else {}


# Require the same evidence and disposition before crediting a revision.
def matches(finding: dict[str, Any], decision: dict[str, Any], proof: dict[str, str]) -> bool:
    """Compare an actual or proposed finding with the decision.

    Args:
        finding: Report or patch entry.
        decision: Analyst disposition.
        proof: Current canonical evidence reference.

    Returns:
        Whether the evidence and disposition agree.
    """
    return (proof in finding.get("proof", []) and
            all(finding.get(k) == decision.get(k) for k in ("verification", "evidence_status")))


# Stale inputs override all decision labels.
def review_state(decision: dict[str, Any], proof: dict[str, str], current: bool) -> str:
    """Project the reviewed snapshot onto the current evidence.

    Args:
        decision: Decision for this task, if present.
        proof: Canonical path and digest.
        current: Whether plan and report bindings are current.

    Returns:
        A tracker review label.
    """
    if not current:
        return "STALE"
    if not decision:
        return "AWAITING_REVIEW"
    if decision.get("result_sha256") or decision.get("analyst_approved"):
        if (decision.get("result_file"), decision.get("result_sha256")) != (proof.get("path"), proof.get("sha256")):
            return "STALE"
    if decision.get("analyst_approved") is False:
        return "REJECTED" if decision.get("analyst_rejected") is True else "AWAITING_REVIEW"
    if decision.get("analyst_approved") is not True or not proof:
        return "STALE"
    _validate_decision(decision)
    return "APPROVED"


# Build a new row, never copying computed states from the old tracker.
def task_row(entry: dict[str, Any], previous: dict[str, Any], finding: dict[str, Any],
             decision: dict[str, Any], proposed: dict[str, Any], folder: Path, root: Path,
             plan_current: bool, report_current: bool) -> dict[str, Any]:
    """Derive one task and refresh the Markdown view if needed.

    Args:
        entry: Planned task.
        previous: Operator metadata source.
        finding: Current report finding.
        decision: Matching adjudication.
        proposed: Matching patch entry.
        folder: Verification directory.
        root: Report workspace.
        plan_current: Manifest digest matches the decision file.
        report_current: Report bytes match the original plan.

    Returns:
        Derived tracker row, including diagnostics for invalid evidence.
    """
    row = {k: previous[k] for k in ("owner", "notes") if isinstance(previous.get(k), str)}
    row.update(finding_id=entry["finding_id"], evidence_status=finding.get("evidence_status", "SUSPECTED"),
               reporting_state="NOT_APPLIED", status="PENDING", review_state="AWAITING_REVIEW")
    try:
        if not finding:
            raise ValueError("Finding missing from current report")
        path, digest, data = canonical_result(folder, root, entry)
        proof = {}
        if data:
            render(path, data)
        if digest:
            proof = {"path": path.relative_to(root).as_posix(), "sha256": digest}
            row.update(status="COMPLETED", result_file=proof["path"], result_sha256=digest)
        elif previous.get("status") == "IN_PROGRESS":
            row["status"] = "IN_PROGRESS"
        applied = matches(finding, decision, proof)
        row["review_state"] = review_state(decision, proof, plan_current and (report_current or applied))
        if row["review_state"] == "APPROVED":
            if applied:
                row["reporting_state"] = "RECONCILED"
            elif matches(proposed, decision, proof):
                row["reporting_state"] = "PROPOSED"
    except (OSError, ValueError) as exc:
        row.update(status="BLOCKED", review_state="STALE", error=str(exc))
    return row


# Use the manifest for ordering and current files for every derived column.
def refresh_tracker(folder: Path) -> list[dict[str, Any]]:
    """Regenerate the tracker without writing the manifest or decisions.

    Args:
        folder: Directory containing verification-manifest.json.

    Returns:
        Ordered task rows for the README.
    """
    folder = folder.resolve()
    raw = (folder / "verification-manifest.json").read_bytes()
    manifest = json.loads(raw)
    report_path = Path(manifest["report_path"]).resolve()
    report = report_path.read_bytes()
    report_hash = hashlib.sha256(report).hexdigest()
    findings = {f["id"]: f for f in json.loads(report)["findings"]}
    path = folder / "task-tracker.json"
    previous = {t["finding_id"]: t for t in read_optional(path).get("tasks", [])}
    adj = read_optional(folder / "adjudications.json")
    decisions = {d["finding_id"]: d for d in adj.get("decisions", [])}
    bound = not adj or adj.get("manifest_sha256") == hashlib.sha256(raw).hexdigest()
    if len(decisions) != len(adj.get("decisions", [])):
        bound = False
    patch = read_optional(folder / "reconcile-changes.json")
    proposed = {}
    if patch.get("base_report_sha256") == report_hash:
        proposed = {f["id"]: f for f in patch.get("upsert_findings", [])}
    rows = []
    for entry in manifest["entries"]:
        fid = entry["finding_id"]
        rows.append(task_row(entry, previous.get(fid, {}), findings.get(fid, {}),
                             decisions.get(fid, {}), proposed.get(fid, {}), folder, report_path.parent,
                             bound, report_hash == manifest.get("report_sha256", report_hash)))
    tracker = {"schema_version": 1, "tasks": rows}
    check_schema(tracker, json.loads((TEMPLATES / "task-tracker.schema.json").read_bytes()))
    if path.is_symlink() or (path.exists() and path.stat().st_nlink > 1):
        raise ValueError("Unsafe tracker output")
    path.write_bytes((json.dumps(tracker, indent=2, sort_keys=True) + "\n").encode())
    return rows
