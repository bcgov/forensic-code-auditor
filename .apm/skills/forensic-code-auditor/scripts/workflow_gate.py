#!/usr/bin/env python3
"""
workflow_gate.py — Deterministic W0-W5 workflow contract gate for forensic-code-auditor.
========================================================================================

Purpose:
    Extends forensic-code-auditor's existing audit_checklist.py and
    audit-workflow-dag.mmd with a machine-readable W0-W5 workflow contract,
    frozen SHA-256 contract/intake/plan pin, topological DAG readiness checks,
    per-step SHA-256 evidence receipts, trace.json replay, diagram-vs-contract
    drift detection, and a 6-conclusion completion gate.

Key Input Dependencies:
    - assets/templates/workflow-contract.json (canonical W0-W5 DAG)
    - references/audit-workflow-dag.mmd (checked for step-ID drift)
    - scripts/audit_checklist.py (reused for workspace audit-checklist.json)

Usage:
    python3 scripts/workflow_gate.py init --run-dir WS --target REPO --intake WS/intake.json
    python3 scripts/workflow_gate.py ready --run-dir WS
    python3 scripts/workflow_gate.py record --run-dir WS --step W0_INTAKE --status PASS --artifact intake.json
    python3 scripts/workflow_gate.py verify --run-dir WS [--checkpoint]
    python3 scripts/workflow_gate.py check-drift

Key Functions:
    - sha256_file(path): streaming SHA-256 hex digest.
    - load_contract(path): load and topologically validate workflow-contract.json.
    - validate_audit_intake(data): enforce required forensic intake fields.
    - check_dag_drift(contract_path, mmd_path): verify contract steps exist in audit-workflow-dag.mmd.
    - render_mermaid(contract): render Mermaid flowchart from canonical contract.
    - render_checklist(contract, order, completed): render Markdown checklist from contract.
    - init_run(run_dir, target, intake_path, contract_path): freeze plan pin and init audit-checklist.json.
    - get_ready_steps(run_dir): compute completed, ready, and blocked DAG steps.
    - record_step(...): enforce prerequisites, hash evidence artifacts, write receipt and trace.
    - verify_run(run_dir, checkpoint, check_audit_checklist): replay trace, verify receipts, emit 6 conclusions.
    - main(argv): CLI entry point for init, ready, record, verify, and check-drift.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from graphlib import CycleError, TopologicalSorter
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPTS_DIR = Path(__file__).resolve().parent
SKILL_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_checklist as ac  # noqa: E402

DEFAULT_CONTRACT = SKILL_ROOT / "assets" / "templates" / "workflow-contract.json"
DEFAULT_MMD = SKILL_ROOT / "references" / "audit-workflow-dag.mmd"
REQUIRED_INTAKE_FIELDS = ("target", "mode", "classification", "results_location")


# Return current UTC ISO-8601 timestamp
def _utc_now() -> str:
    """Return current UTC timestamp formatted with trailing Z."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Compute streaming SHA-256 hex digest for a file
def sha256_file(path: Path) -> str:
    """Return lowercase 64-char SHA-256 hex digest of path."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Read JSON object strictly rejecting duplicate keys
def _read_json_unique(path: Path) -> Dict[str, Any]:
    """Load JSON object from path while rejecting duplicate keys."""
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        """Reject duplicate JSON object keys."""
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k}")
            out[k] = v
        return out

    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_dups)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path.name}")
    return data


# Load and topologically validate workflow-contract.json
def load_contract(path: Path = DEFAULT_CONTRACT) -> Tuple[Dict[str, Any], List[str]]:
    """Return (contract_dict, topological_step_order) after cycle and dependency checks."""
    contract = _read_json_unique(path)
    steps = contract.get("steps")
    if not isinstance(steps, dict) or not steps:
        raise ValueError("Contract must define a non-empty 'steps' mapping.")
    sorter: TopologicalSorter[str] = TopologicalSorter()
    for step_id, spec in steps.items():
        reqs = spec.get("requires", [])
        for dep in reqs:
            if dep not in steps:
                raise ValueError(f"Step '{step_id}' references unknown dependency '{dep}'.")
        sorter.add(step_id, *reqs)
    try:
        return contract, list(sorter.static_order())
    except CycleError as exc:
        raise ValueError(f"Workflow contract contains a cycle: {exc}") from exc


# Validate required forensic audit intake fields
def validate_audit_intake(data: Dict[str, Any]) -> List[str]:
    """Return list of validation errors for forensic intake.json."""
    errors = [f"Missing required intake field: '{k}'." for k in REQUIRED_INTAKE_FIELDS if not data.get(k)]
    if isinstance(data.get("target"), dict) and not data["target"].get("repository") and not data["target"].get("local_path"):
        errors.append("intake.target must specify 'repository' or 'local_path'.")
    return errors


# Verify every canonical step ID in workflow-contract.json appears in audit-workflow-dag.mmd
def check_dag_drift(contract_path: Path = DEFAULT_CONTRACT, mmd_path: Path = DEFAULT_MMD) -> List[str]:
    """Return list of step IDs present in workflow-contract.json but missing from audit-workflow-dag.mmd."""
    contract, _ = load_contract(contract_path)
    mmd_text = mmd_path.read_text(encoding="utf-8")
    return [step_id for step_id in contract["steps"] if step_id not in mmd_text]


# Render Mermaid flowchart directly from the canonical contract
def render_mermaid(contract: Dict[str, Any]) -> str:
    """Render a Mermaid flowchart TD diagram from workflow-contract.json."""
    lines = ["flowchart TD"]
    for step_id, spec in contract["steps"].items():
        title = str(spec["title"]).replace('"', "'")
        lines.append(f'    {step_id}["{step_id}: {title}"]')
    for step_id, spec in contract["steps"].items():
        for dep in spec.get("requires", []):
            lines.append(f"    {dep} --> {step_id}")
    return "\n".join(lines) + "\n"


# Render Markdown checklist from the canonical contract
def render_checklist(contract: Dict[str, Any], order: List[str], completed: Set[str]) -> str:
    """Render an executable Markdown checklist reflecting verified step receipts."""
    lines = [f"# Audit Execution Checklist — `{contract['skill']}`", ""]
    for step_id in order:
        spec = contract["steps"][step_id]
        mark = "x" if step_id in completed else " "
        tag = "mandatory" if spec.get("mandatory", True) else "optional"
        lines.append(f"- [{mark}] `{step_id}` ({tag}) — {spec['title']}")
    return "\n".join(lines) + "\n"


# Compute frozen SHA-256 contract pin across contract, intake, and execution plan
def _compute_pin(contract_path: Path, intake_path: Path, plan_path: Path) -> str:
    """Compute SHA-256 pin binding contract, intake.json, and execution-plan.json."""
    combined = (sha256_file(contract_path) + sha256_file(intake_path) + sha256_file(plan_path)).encode("ascii")
    return hashlib.sha256(combined).hexdigest()


# Initialize an isolated audit run directory and wire existing audit_checklist.py
def init_run(
    run_dir: Path,
    target: str,
    intake_path: Path,
    contract_path: Path = DEFAULT_CONTRACT,
) -> Dict[str, Any]:
    """Validate intake, freeze plan pin, generate workflow.mmd/checklist.md, and init audit-checklist.json."""
    contract, order = load_contract(contract_path)
    intake = _read_json_unique(intake_path)
    intake_errors = validate_audit_intake(intake)
    if intake_errors:
        raise ValueError("Invalid intake.json: " + "; ".join(intake_errors))

    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "evidence").mkdir(exist_ok=True)
    dest_intake = run_dir / "intake.json"
    if intake_path.resolve() != dest_intake.resolve():
        dest_intake.write_text(json.dumps(intake, indent=2) + "\n", encoding="utf-8")
    dest_contract = run_dir / "workflow-contract.json"
    dest_contract.write_text(json.dumps(contract, indent=2) + "\n", encoding="utf-8")

    plan = {
        "target": target, "mode": intake["mode"],
        "classification": intake["classification"],
        "authorized_actions": intake.get("authorized_actions", []),
        "explicit_exclusions": intake.get("explicit_exclusions", []),
        "steps": order, "created_at": _utc_now(),
    }
    plan_path = run_dir / "execution-plan.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    (run_dir / "workflow.mmd").write_text(render_mermaid(contract), encoding="utf-8")
    (run_dir / "checklist.md").write_text(render_checklist(contract, order, set()), encoding="utf-8")
    (run_dir / "trace.json").write_text(json.dumps({"skill": contract["skill"], "events": []}, indent=2) + "\n", encoding="utf-8")
    ac.init_checklist(run_dir / "audit-checklist.json", target)

    run_meta = {
        "run_id": run_dir.name, "skill": contract["skill"], "created_at": _utc_now(),
        "pin": _compute_pin(dest_contract, dest_intake, plan_path),
    }
    (run_dir / "run.json").write_text(json.dumps(run_meta, indent=2) + "\n", encoding="utf-8")
    return run_meta


# Validate step-specific required evidence paths and exit-code semantics
def _validate_forensic_receipt(step_id: str, spec: Dict[str, Any], rec: Dict[str, Any]) -> List[str]:
    """Enforce exit_code == 0 and step-specific evidence_required filenames for PASS receipts."""
    errors: List[str] = []
    if rec.get("exit_code") != 0:
        errors.append(f"Step '{step_id}' has non-zero exit_code {rec.get('exit_code')!r} for PASS.")
    artifacts = rec.get("artifacts") or {}
    for req_rel in spec.get("evidence_required") or []:
        if req_rel not in artifacts:
            errors.append(f"Step '{step_id}' missing required evidence artifact '{req_rel}'.")
    return errors


# Compute completed, ready, and blocked steps strictly from validated receipts on disk
def get_ready_steps(run_dir: Path) -> Dict[str, List[str]]:
    """Return {'completed': [...], 'ready': [...], 'blocked': [...]} derived from verified receipts."""
    contract, order = load_contract(run_dir / "workflow-contract.json")
    run_meta = _read_json_unique(run_dir / "run.json")
    expected_pin = run_meta.get("pin", "")
    current_pin = _compute_pin(run_dir / "workflow-contract.json", run_dir / "intake.json", run_dir / "execution-plan.json")
    completed: Set[str] = set()
    if current_pin == expected_pin:
        for step_id in order:
            spec = contract["steps"][step_id]
            if all(r in completed for r in spec.get("requires", [])) and not _verify_receipt(run_dir, step_id, spec, expected_pin):
                completed.add(step_id)
    ready, blocked = [], []
    for step_id in order:
        if step_id in completed:
            continue
        reqs = contract["steps"][step_id].get("requires", [])
        (ready if all(r in completed for r in reqs) else blocked).append(step_id)
    return {"completed": [s for s in order if s in completed], "ready": ready, "blocked": blocked}


# Record an evidenced step execution after enforcing DAG prerequisites and frozen pin
def record_step(
    run_dir: Path,
    step_id: str,
    status: str,
    artifacts: List[str],
    command: str = "",
    exit_code: int = 0,
    notes: str = "",
) -> Dict[str, Any]:
    """Enforce DAG prerequisites, hash evidence artifacts, write receipt and trace.json."""
    contract, order = load_contract(run_dir / "workflow-contract.json")
    if step_id not in contract["steps"]:
        raise ValueError(f"Unknown workflow step: {step_id}")
    state = get_ready_steps(run_dir)
    if step_id in state["completed"] and status == "PASS":
        raise ValueError(f"Step '{step_id}' already completed; refusing duplicate PASS.")
    if step_id not in state["ready"] and step_id not in state["completed"]:
        raise ValueError(f"Prerequisites not satisfied for '{step_id}'; ready: {state['ready']}.")

    run_meta = _read_json_unique(run_dir / "run.json")
    current_pin = _compute_pin(run_dir / "workflow-contract.json", run_dir / "intake.json", run_dir / "execution-plan.json")
    if current_pin != run_meta.get("pin"):
        raise ValueError("Frozen pin mismatch: intake or execution-plan changed; reconfirm before proceeding.")

    hashed: Dict[str, str] = {}
    for rel in artifacts:
        fpath = (run_dir / rel).resolve()
        if not fpath.is_relative_to(run_dir.resolve()) or not fpath.is_file():
            raise ValueError(f"Evidence artifact missing or outside run_dir: {rel}")
        hashed[rel] = sha256_file(fpath)
    if status == "PASS" and not hashed:
        raise ValueError(f"Step '{step_id}' requires at least one existing evidence artifact for PASS.")

    receipt = {
        "step": step_id, "status": status, "pin": current_pin,
        "recorded_at": _utc_now(), "command": command, "exit_code": exit_code,
        "artifacts": hashed, "notes": notes,
    }
    if status == "PASS":
        sem_errors = _validate_forensic_receipt(step_id, contract["steps"][step_id], receipt)
        if sem_errors:
            raise ValueError("; ".join(sem_errors))
    (run_dir / "evidence" / f"{step_id}.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    trace_path = run_dir / "trace.json"
    trace = _read_json_unique(trace_path)
    trace["events"].append({"step": step_id, "status": status, "recorded_at": receipt["recorded_at"], "exit_code": exit_code})
    trace_path.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")
    completed = set(get_ready_steps(run_dir)["completed"])
    (run_dir / "checklist.md").write_text(render_checklist(contract, order, completed), encoding="utf-8")
    return receipt


# Verify one step's receipt pin, SHA-256 artifact digests, exit code, and required evidence
def _verify_receipt(run_dir: Path, step_id: str, spec: Dict[str, Any], expected_pin: str) -> List[str]:
    """Return integrity and semantic errors for evidence/<step_id>.json."""
    rpath = run_dir / "evidence" / f"{step_id}.json"
    if not rpath.is_file():
        return [f"Missing evidence receipt for '{step_id}'."]
    rec = _read_json_unique(rpath)
    errors: List[str] = []
    if rec.get("pin") != expected_pin:
        errors.append(f"Receipt '{step_id}' pin mismatch (stale evidence).")
    if rec.get("status") != "PASS":
        errors.append(f"Receipt '{step_id}' status is '{rec.get('status')}', expected PASS.")
    for rel, expected_hash in (rec.get("artifacts") or {}).items():
        fpath = (run_dir / rel).resolve()
        if not fpath.is_relative_to(run_dir.resolve()) or not fpath.is_file():
            errors.append(f"Receipt '{step_id}' missing artifact: {rel}")
        elif sha256_file(fpath) != expected_hash:
            errors.append(f"Receipt '{step_id}' artifact hash mismatch: {rel}")
    errors.extend(_validate_forensic_receipt(step_id, spec, rec))
    return errors


# Replay trace.json and verify DAG order, receipts, and optional audit_checklist.py parity
def verify_run(run_dir: Path, checkpoint: bool = False, check_audit_checklist: bool = False) -> Dict[str, Any]:
    """Verify frozen pin, trace order, receipts, checklist parity, and emit 6-conclusion report."""
    contract, order = load_contract(run_dir / "workflow-contract.json")
    run_meta = _read_json_unique(run_dir / "run.json")
    expected_pin = run_meta.get("pin", "")
    current_pin = _compute_pin(run_dir / "workflow-contract.json", run_dir / "intake.json", run_dir / "execution-plan.json")

    errors: List[str] = []
    if current_pin != expected_pin:
        errors.append("Frozen contract/intake/plan pin mismatch.")
    trace = _read_json_unique(run_dir / "trace.json")
    completed: Set[str] = set()
    for event in trace.get("events", []):
        sid = event.get("step", "")
        if sid not in contract["steps"]:
            errors.append(f"Unknown trace step: '{sid}'.")
            continue
        missing_deps = [d for d in contract["steps"][sid].get("requires", []) if d not in completed]
        if missing_deps:
            errors.append(f"Out-of-order step '{sid}'; missing prerequisites: {missing_deps}.")
        if event.get("status") == "PASS":
            rec_errors = _verify_receipt(run_dir, sid, contract["steps"][sid], expected_pin)
            errors.extend(rec_errors)
            if not rec_errors and not missing_deps:
                completed.add(sid)

    mandatory = [s for s in order if contract["steps"][s].get("mandatory", True) and s not in ("W5_CHK_VER", "W5_RETRO")]
    missing_mandatory = [s for s in mandatory if s not in completed]
    if not checkpoint and missing_mandatory:
        errors.append(f"Incomplete mandatory steps: {missing_mandatory}.")
    if check_audit_checklist and not checkpoint:
        chk_errors = ac.verify_checklist(run_dir / "audit-checklist.json", run_dir)
        errors.extend(f"audit_checklist: {e}" for e in chk_errors)

    passed = len(errors) == 0
    report = {
        "run_id": run_meta.get("run_id"), "checkpoint_mode": checkpoint,
        "status": "PASS" if passed else "FAIL",
        "completed_steps": [s for s in order if s in completed],
        "ready_steps": get_ready_steps(run_dir)["ready"],
        "errors": errors,
        "conclusions": {
            "1_workflow_compliance": "PASS" if passed else "FAIL",
            "2_actual_tool_execution": "VERIFIED" if ("W1_PLAT" in completed and "W1_ADV" in completed and passed) else "UNVERIFIED",
            "3_artifact_integrity": "VERIFIED" if (current_pin == expected_pin and passed) else "FAILED",
            "4_semantic_correctness": "REPORT_AND_ASSESSMENT_VALIDATED" if ("W5_VAL_REP" in completed and "W5_VAL_ASSESS" in completed and passed) else "UNVERIFIED",
            "5_security_assurance": "SEE_REPORT_ASSURANCE_FIELD (bounded to verified scope)",
            "6_production_readiness": "OWNER_SIGN_OFF_REQUIRED",
        },
    }
    (run_dir / "validation-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if passed and not checkpoint:
        (run_dir / "completed.md").write_text(
            f"# Verified Forensic Audit Run — `{report['run_id']}`\n\n- **Pin**: `{expected_pin}`\n- **Completed**: {', '.join(report['completed_steps'])}\n",
            encoding="utf-8",
        )
    return report


# Parse CLI subcommands for init, ready, record, verify, and check-drift
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for forensic-code-auditor workflow_gate."""
    parser = argparse.ArgumentParser(description="Deterministic W0-W5 workflow gate for forensic-code-auditor.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init")
    p_init.add_argument("--run-dir", required=True)
    p_init.add_argument("--target", required=True)
    p_init.add_argument("--intake", required=True)
    p_ready = sub.add_parser("ready")
    p_ready.add_argument("--run-dir", required=True)
    p_rec = sub.add_parser("record")
    p_rec.add_argument("--run-dir", required=True)
    p_rec.add_argument("--step", required=True)
    p_rec.add_argument("--status", required=True, choices=("PASS", "FAIL"))
    p_rec.add_argument("--artifact", action="append", default=[])
    p_rec.add_argument("--command", default="")
    p_rec.add_argument("--exit-code", type=int, default=0)
    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--run-dir", required=True)
    p_ver.add_argument("--checkpoint", action="store_true")
    p_ver.add_argument("--check-audit-checklist", action="store_true")
    sub.add_parser("check-drift")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "init":
            print(json.dumps(init_run(Path(args.run_dir), args.target, Path(args.intake)), indent=2))
            return 0
        if args.cmd == "ready":
            print(json.dumps(get_ready_steps(Path(args.run_dir)), indent=2))
            return 0
        if args.cmd == "record":
            print(json.dumps(record_step(Path(args.run_dir), args.step, args.status, args.artifact, command=args.command, exit_code=args.exit_code), indent=2))
            return 0
        if args.cmd == "check-drift":
            missing = check_dag_drift()
            print(json.dumps({"status": "PASS" if not missing else "FAIL", "missing_from_mmd": missing}, indent=2))
            return 0 if not missing else 1
        rep = verify_run(Path(args.run_dir), checkpoint=args.checkpoint, check_audit_checklist=args.check_audit_checklist)
        print(json.dumps(rep, indent=2))
        return 0 if rep["status"] == "PASS" else 1
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
