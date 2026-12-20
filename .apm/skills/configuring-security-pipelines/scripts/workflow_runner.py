#!/usr/bin/env python3
"""
workflow_runner.py — Deterministic DAG runner, receipt verifier, and completion gate.
=====================================================================================

Purpose:
    Enforces the canonical configuring-security-pipelines workflow contract
    (assets/templates/workflow-contract.json): validates intake.json, pins
    contract/intake/plan digests in run.json, enforces step-specific
    evidence_required filenames and tool exit-code semantics, derives ready and
    completed steps from validated receipts on disk (not trace labels), binds
    target/mode/branch authorization for generate_security_pipeline.py, and
    emits a 6-conclusion validation-report.json.

Key Input Dependencies:
    - assets/templates/workflow-contract.json (canonical DAG and step rules)
    - Run directory artifacts: intake.json, execution-plan.json, run.json,
      trace.json, checklist.md, evidence/<STEP>.json

Usage:
    python3 scripts/workflow_runner.py init --run-dir RUN --target REPO --intake intake.json
    python3 scripts/workflow_runner.py ready --run-dir RUN
    python3 scripts/workflow_runner.py record --run-dir RUN --step S1_INVENTORY --status PASS --artifact evidence/inventory.json --command "inventory" --exit-code 0
    python3 scripts/workflow_runner.py verify --run-dir RUN [--checkpoint]

Key Functions:
    - sha256_file(path): compute streaming SHA-256 hex digest of a file.
    - load_contract(path): load and topologically validate workflow-contract.json.
    - validate_intake(data): enforce required intake.json fields and permissions.
    - render_mermaid(contract): generate Mermaid flowchart from canonical contract.
    - render_checklist(contract, order, completed): generate Markdown checklist.
    - compute_pin(contract_path, intake_path, plan_path): compute frozen run pin.
    - init_run(run_dir, target, intake_path, contract_path): initialize run artifacts.
    - _validate_receipt_semantics(run_dir, step_id, spec, receipt): verify required evidence, exit code, and payload.
    - _verify_step_receipt(run_dir, step_id, spec, expected_pin): verify receipt pin, hashes, and semantics.
    - get_ready_steps(run_dir): derive completed/ready/blocked strictly from validated receipts.
    - check_plan_precondition(run_dir, target_repo, mode, default_branch): bind writes to exact approved plan.
    - record_step(...): enforce prerequisites, required artifacts, exit-code rules, hash, and trace.
    - verify_run(run_dir, checkpoint): replay trace, verify receipts, emit 6 conclusions.
    - main(argv): CLI entry point for init, render, ready, record, and verify.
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

SKILL_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONTRACT = SKILL_ROOT / "assets" / "templates" / "workflow-contract.json"
REQUIRED_INTAKE_KEYS = (
    "target_repo", "default_branch", "desired_controls",
    "enforcement_mode", "permissions",
)
SCANNER_STEPS = {"S5_EXECUTE_SCANNERS"}


# Return current UTC ISO-8601 timestamp
def _utc_now() -> str:
    """Return current UTC timestamp formatted with trailing Z."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Compute SHA-256 hex digest for a file without loading large binaries into memory
def sha256_file(path: Path) -> str:
    """Return lowercase 64-char SHA-256 hex digest of path."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Read JSON strictly rejecting duplicate keys
def _read_json_unique(path: Path) -> Dict[str, Any]:
    """Load a JSON object from path, rejecting duplicate keys."""
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        """Reject duplicate JSON object keys."""
        out: Dict[str, Any] = {}
        for key, val in pairs:
            if key in out:
                raise ValueError(f"Duplicate JSON key: {key}")
            out[key] = val
        return out

    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_dups)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path.name}")
    return data


# Load and validate DAG acyclicity of workflow-contract.json
def load_contract(path: Path = DEFAULT_CONTRACT) -> Tuple[Dict[str, Any], List[str]]:
    """Load workflow contract and return (contract_dict, topological_step_order)."""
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


# Validate required fields and permissions in intake.json
def validate_intake(data: Dict[str, Any]) -> List[str]:
    """Return list of validation errors for intake.json (empty means valid)."""
    errors: List[str] = []
    for key in REQUIRED_INTAKE_KEYS:
        if key not in data or data[key] in (None, "", []):
            errors.append(f"Missing or empty intake field: '{key}'.")
    mode = str(data.get("enforcement_mode", "")).strip()
    if mode not in ("report-only", "enforce"):
        errors.append(f"Invalid enforcement_mode: '{mode}'.")
    perms = data.get("permissions")
    if not isinstance(perms, dict) or "modify_local_files" not in perms:
        errors.append("permissions.modify_local_files must be explicitly boolean.")
    return errors


# Generate Mermaid flowchart directly from the canonical workflow contract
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


# Generate Markdown checklist directly from the canonical workflow contract
def render_checklist(contract: Dict[str, Any], order: List[str], completed: Set[str]) -> str:
    """Render an executable Markdown checklist reflecting verified step receipts."""
    lines = [f"# Execution Checklist — `{contract['skill']}`", ""]
    for step_id in order:
        spec = contract["steps"][step_id]
        mark = "x" if step_id in completed else " "
        req_tag = "mandatory" if spec.get("mandatory", True) else "optional"
        lines.append(f"- [{mark}] `{step_id}` ({req_tag}) — {spec['title']} *(actor: `{spec['actor']}`)*")
    return "\n".join(lines) + "\n"


# Compute frozen SHA-256 contract pin binding contract, intake, and execution plan
def compute_pin(contract_path: Path, intake_path: Path, plan_path: Path) -> str:
    """Compute SHA-256 pin across contract, intake.json, and execution-plan.json."""
    combined = (sha256_file(contract_path) + sha256_file(intake_path) + sha256_file(plan_path)).encode("ascii")
    return hashlib.sha256(combined).hexdigest()


# Initialize a new isolated run directory with pinned contract, diagram, and checklist
def init_run(
    run_dir: Path,
    target: str,
    intake_path: Path,
    contract_path: Path = DEFAULT_CONTRACT,
) -> Dict[str, Any]:
    """Validate intake, freeze canonical target & execution plan, and initialize run_dir."""
    contract, order = load_contract(contract_path)
    intake = _read_json_unique(intake_path)
    intake_errors = validate_intake(intake)
    if intake_errors:
        raise ValueError("Invalid intake.json: " + "; ".join(intake_errors))

    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "evidence").mkdir(exist_ok=True)
    dest_intake = run_dir / "intake.json"
    if intake_path.resolve() != dest_intake.resolve():
        dest_intake.write_text(json.dumps(intake, indent=2) + "\n", encoding="utf-8")
    dest_contract = run_dir / "workflow-contract.json"
    dest_contract.write_text(json.dumps(contract, indent=2) + "\n", encoding="utf-8")

    canonical_target = str(Path(target).resolve()) if Path(target).exists() else str(target)
    plan = {
        "target_repo": canonical_target,
        "default_branch": intake["default_branch"],
        "enforcement_mode": intake["enforcement_mode"],
        "desired_controls": intake["desired_controls"],
        "permissions": intake["permissions"],
        "steps": order,
        "created_at": _utc_now(),
    }
    plan_path = run_dir / "execution-plan.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    (run_dir / "workflow.mmd").write_text(render_mermaid(contract), encoding="utf-8")
    (run_dir / "checklist.md").write_text(render_checklist(contract, order, set()), encoding="utf-8")
    (run_dir / "trace.json").write_text(json.dumps({"skill": contract["skill"], "events": []}, indent=2) + "\n", encoding="utf-8")

    run_meta = {
        "run_id": run_dir.name, "skill": contract["skill"], "created_at": _utc_now(),
        "contract_digest": sha256_file(dest_contract),
        "intake_digest": sha256_file(dest_intake),
        "plan_digest": sha256_file(plan_path),
        "pin": compute_pin(dest_contract, dest_intake, plan_path),
    }
    (run_dir / "run.json").write_text(json.dumps(run_meta, indent=2) + "\n", encoding="utf-8")
    return run_meta


# Validate step-specific required evidence paths, exit-code semantics, and gate payload status
def _validate_receipt_semantics(
    run_dir: Path,
    step_id: str,
    spec: Dict[str, Any],
    receipt: Dict[str, Any],
) -> List[str]:
    """Verify exit code, step-specific evidence_required files, and validator/gate status."""
    errors: List[str] = []
    exit_code = receipt.get("exit_code")
    allowed_exits = (0, 1) if step_id in SCANNER_STEPS else (0,)
    if not isinstance(exit_code, int) or exit_code not in allowed_exits:
        errors.append(f"Step '{step_id}' has invalid exit_code {exit_code!r} for PASS (allowed: {allowed_exits}).")

    artifacts = receipt.get("artifacts") or {}
    required = spec.get("evidence_required") or []
    for req_rel in required:
        if req_rel not in artifacts:
            errors.append(f"Step '{step_id}' missing required evidence artifact '{req_rel}'.")

    if step_id in ("S1B_GOVERNANCE_REVIEW", "S4_VALIDATE_CONFIG", "S4B_INSTALL_HOOKS", "S6_EVALUATE_GATES") and required:
        primary = run_dir / required[0]
        if primary.is_file():
            try:
                payload = json.loads(primary.read_text(encoding="utf-8"))
                if not isinstance(payload, dict):
                    errors.append(f"Step '{step_id}' evidence must be a JSON object.")
                elif step_id == "S1B_GOVERNANCE_REVIEW":
                    if payload.get("status") not in ("AUDITED", "OFFLINE_UNVERIFIED") or not isinstance(payload.get("recommendations"), list):
                        errors.append("S1B_GOVERNANCE_REVIEW requires status ('AUDITED'|'OFFLINE_UNVERIFIED') and a recommendations list.")
                elif step_id == "S4B_INSTALL_HOOKS":
                    if payload.get("status") != "PASS" or payload.get("hook_installed") is not True:
                        errors.append("S4B_INSTALL_HOOKS requires status='PASS' and hook_installed=true.")
                elif payload.get("status") not in ("PASS", None):
                    errors.append(f"Step '{step_id}' evidence reports status '{payload.get('status')}', not PASS.")
            except Exception as exc:
                errors.append(f"Step '{step_id}' evidence is not valid JSON: {exc}")
    return errors


# Verify one step's receipt pin, status, SHA-256 artifact digests, and semantics
def _verify_step_receipt(run_dir: Path, step_id: str, spec: Dict[str, Any], expected_pin: str) -> List[str]:
    """Return list of integrity and semantic errors for evidence/<step_id>.json."""
    rpath = run_dir / "evidence" / f"{step_id}.json"
    if not rpath.is_file():
        return [f"Missing evidence receipt for step '{step_id}'."]
    receipt = _read_json_unique(rpath)
    errors: List[str] = []
    if receipt.get("pin") != expected_pin:
        errors.append(f"Receipt '{step_id}' pin mismatch (stale evidence).")
    if receipt.get("status") != "PASS":
        errors.append(f"Receipt '{step_id}' status is '{receipt.get('status')}', expected PASS.")
    artifacts = receipt.get("artifacts") or {}
    if not artifacts:
        errors.append(f"Receipt '{step_id}' has no artifact digests.")
    for rel, expected_hash in artifacts.items():
        fpath = (run_dir / rel).resolve()
        if not fpath.is_relative_to(run_dir.resolve()) or not fpath.is_file():
            errors.append(f"Receipt '{step_id}' artifact missing: {rel}")
        elif sha256_file(fpath) != expected_hash:
            errors.append(f"Receipt '{step_id}' artifact hash mismatch (tampered): {rel}")
    errors.extend(_validate_receipt_semantics(run_dir, step_id, spec, receipt))
    return errors


# Derive completed, ready, and blocked steps strictly from validated receipts on disk
def get_ready_steps(run_dir: Path) -> Dict[str, List[str]]:
    """Return {'completed': [...], 'ready': [...], 'blocked': [...]} derived from verified receipts."""
    contract, order = load_contract(run_dir / "workflow-contract.json")
    run_meta = _read_json_unique(run_dir / "run.json")
    expected_pin = run_meta.get("pin", "")
    current_pin = compute_pin(run_dir / "workflow-contract.json", run_dir / "intake.json", run_dir / "execution-plan.json")

    completed: Set[str] = set()
    if current_pin == expected_pin:
        for step_id in order:
            spec = contract["steps"][step_id]
            reqs = spec.get("requires", [])
            if all(r in completed for r in reqs) and not _verify_step_receipt(run_dir, step_id, spec, expected_pin):
                completed.add(step_id)

    ready, blocked = [], []
    for step_id in order:
        if step_id in completed:
            continue
        reqs = contract["steps"][step_id].get("requires", [])
        (ready if all(r in completed for r in reqs) else blocked).append(step_id)
    return {"completed": [s for s in order if s in completed], "ready": ready, "blocked": blocked}


# Enforce native target, mode, branch, and approval binding before modifying a target repo
def check_plan_precondition(
    run_dir: Path,
    target_repo: Optional[Path] = None,
    mode: Optional[str] = None,
    default_branch: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify frozen pin, S2_PLAN_APPROVAL receipt, local-write permission, and exact target/mode/branch binding."""
    try:
        run_meta = _read_json_unique(run_dir / "run.json")
        intake = _read_json_unique(run_dir / "intake.json")
        plan = _read_json_unique(run_dir / "execution-plan.json")
    except Exception as exc:
        return False, f"Cannot load run state: {exc}"
    current_pin = compute_pin(run_dir / "workflow-contract.json", run_dir / "intake.json", run_dir / "execution-plan.json")
    if current_pin != run_meta.get("pin"):
        return False, "Plan or intake changed after freeze; reconfirmation required before modifying target."
    if not (intake.get("permissions") or {}).get("modify_local_files", False):
        return False, "Owner refused local file modification (permissions.modify_local_files is false)."
    if target_repo is not None and str(target_repo.resolve()) != str(Path(plan["target_repo"]).resolve()):
        return False, f"Target repo mismatch: approved '{plan['target_repo']}', requested '{target_repo.resolve()}'."
    if mode is not None and mode != plan.get("enforcement_mode"):
        return False, f"Enforcement mode mismatch: approved '{plan.get('enforcement_mode')}', requested '{mode}'."
    if default_branch is not None and default_branch != plan.get("default_branch"):
        return False, f"Default branch mismatch: approved '{plan.get('default_branch')}', requested '{default_branch}'."
    contract, _ = load_contract(run_dir / "workflow-contract.json")
    errs = _verify_step_receipt(run_dir, "S2_PLAN_APPROVAL", contract["steps"]["S2_PLAN_APPROVAL"], current_pin)
    if errs:
        return False, "S2_PLAN_APPROVAL not verified: " + "; ".join(errs)
    return True, "OK"


# Enforce DAG prerequisites, required evidence, exit-code rules, hash artifacts, and append trace
def record_step(
    run_dir: Path,
    step_id: str,
    status: str,
    artifacts: List[str],
    command: str = "",
    exit_code: int = 0,
    tool_version: str = "",
    notes: str = "",
) -> Dict[str, Any]:
    """Record an evidenced step execution after enforcing DAG prerequisites and step contracts."""
    contract, order = load_contract(run_dir / "workflow-contract.json")
    if step_id not in contract["steps"]:
        raise ValueError(f"Unknown workflow step: {step_id}")
    spec = contract["steps"][step_id]
    state = get_ready_steps(run_dir)
    if step_id in state["completed"] and status == "PASS":
        raise ValueError(f"Step '{step_id}' already completed; refusing duplicate PASS.")
    if step_id not in state["ready"] and step_id not in state["completed"]:
        raise ValueError(f"Prerequisites not satisfied for '{step_id}'; ready steps: {state['ready']}.")

    run_meta = _read_json_unique(run_dir / "run.json")
    current_pin = compute_pin(run_dir / "workflow-contract.json", run_dir / "intake.json", run_dir / "execution-plan.json")
    if current_pin != run_meta.get("pin"):
        raise ValueError("Frozen pin mismatch: intake or execution-plan changed; re-initialize and reconfirm.")

    hashed_artifacts: Dict[str, str] = {}
    for rel in artifacts:
        art_path = (run_dir / rel).resolve()
        if not art_path.is_relative_to(run_dir.resolve()) or not art_path.is_file():
            raise ValueError(f"Evidence artifact missing or outside run_dir: {rel}")
        hashed_artifacts[rel] = sha256_file(art_path)

    receipt = {
        "step": step_id, "status": status, "pin": current_pin,
        "recorded_at": _utc_now(), "command": command, "exit_code": exit_code,
        "tool_version": tool_version, "artifacts": hashed_artifacts, "notes": notes,
    }
    if status == "PASS":
        sem_errors = _validate_receipt_semantics(run_dir, step_id, spec, receipt)
        if sem_errors:
            raise ValueError("; ".join(sem_errors))

    (run_dir / "evidence" / f"{step_id}.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    trace_path = run_dir / "trace.json"
    trace = _read_json_unique(trace_path)
    trace["events"].append({"step": step_id, "status": status, "recorded_at": receipt["recorded_at"], "exit_code": exit_code})
    trace_path.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")

    verified_done = set(get_ready_steps(run_dir)["completed"])
    (run_dir / "checklist.md").write_text(render_checklist(contract, order, verified_done), encoding="utf-8")
    return receipt


# Replay trace.json in order and verify prerequisites and receipts
def _replay_and_verify_trace(run_dir: Path, contract: Dict[str, Any], expected_pin: str) -> Tuple[Set[str], List[str]]:
    """Replay trace events against DAG prerequisites and verify each PASS receipt strictly."""
    trace = _read_json_unique(run_dir / "trace.json")
    completed: Set[str] = set()
    errors: List[str] = []
    for event in trace.get("events", []):
        step_id = event.get("step", "")
        if step_id not in contract["steps"]:
            errors.append(f"Unknown step in trace: '{step_id}'.")
            continue
        spec = contract["steps"][step_id]
        missing_deps = [d for d in spec.get("requires", []) if d not in completed]
        if missing_deps:
            errors.append(f"Out-of-order step '{step_id}' in trace; missing prerequisites: {missing_deps}.")
        if event.get("status") == "PASS":
            rec_errors = _verify_step_receipt(run_dir, step_id, spec, expected_pin)
            errors.extend(rec_errors)
            if not rec_errors and not missing_deps:
                completed.add(step_id)
    return completed, errors


# Verify run completeness or checkpoint integrity and emit 6-conclusion validation-report.json
def verify_run(run_dir: Path, checkpoint: bool = False) -> Dict[str, Any]:
    """Verify frozen pin, trace order, strict receipts, checklist parity, and 6 conclusions."""
    contract, order = load_contract(run_dir / "workflow-contract.json")
    run_meta = _read_json_unique(run_dir / "run.json")
    intake = _read_json_unique(run_dir / "intake.json")
    expected_pin = run_meta.get("pin", "")
    current_pin = compute_pin(run_dir / "workflow-contract.json", run_dir / "intake.json", run_dir / "execution-plan.json")

    errors: List[str] = []
    if current_pin != expected_pin:
        errors.append("Frozen contract/intake/plan pin mismatch.")
    completed, trace_errors = _replay_and_verify_trace(run_dir, contract, expected_pin)
    errors.extend(trace_errors)

    expected_mmd = render_mermaid(contract)
    if not (run_dir / "workflow.mmd").is_file() or (run_dir / "workflow.mmd").read_text(encoding="utf-8") != expected_mmd:
        errors.append("workflow.mmd is missing or inconsistent with workflow-contract.json.")

    mandatory_steps = [s for s in order if contract["steps"][s].get("mandatory", True) and s != "S7_CLOSEOUT"]
    missing_mandatory = [s for s in mandatory_steps if s not in completed]
    if not checkpoint and missing_mandatory:
        errors.append(f"Incomplete mandatory steps: {missing_mandatory}.")

    expected_chk = render_checklist(contract, order, completed)
    if not (run_dir / "checklist.md").is_file() or (run_dir / "checklist.md").read_text(encoding="utf-8") != expected_chk:
        errors.append("checklist.md is missing or does not match verified step receipts.")

    remote_verified = bool((intake.get("permissions") or {}).get("remote_settings_verified", False))
    passed = len(errors) == 0
    report = {
        "run_id": run_meta.get("run_id"), "checkpoint_mode": checkpoint,
        "status": "PASS" if passed else "FAIL",
        "completed_steps": [s for s in order if s in completed],
        "ready_steps": get_ready_steps(run_dir)["ready"],
        "errors": errors,
        "conclusions": {
            "1_workflow_compliance": "PASS" if passed else "FAIL",
            "2_actual_tool_execution": "VERIFIED" if ("S5_EXECUTE_SCANNERS" in completed and passed) else "UNVERIFIED",
            "3_artifact_integrity": "VERIFIED" if (not trace_errors and current_pin == expected_pin) else "FAILED",
            "4_semantic_correctness": "GATE_EVALUATED" if ("S6_EVALUATE_GATES" in completed and passed) else "UNVERIFIED",
            "5_security_assurance": "PREVENTIVE_CONTROLS_ONLY (not proof of absence of logic flaws)",
            "6_production_readiness": "REMOTE_VERIFIED" if remote_verified else "REMOTE_SETTINGS_UNVERIFIED",
        },
    }
    (run_dir / "validation-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if passed and not checkpoint:
        (run_dir / "completed.md").write_text(
            f"# Verified Run Complete — `{report['run_id']}`\n\n"
            f"- **Pin**: `{expected_pin}`\n"
            f"- **Completed steps**: {', '.join(report['completed_steps'])}\n"
            f"- **Production readiness**: `{report['conclusions']['6_production_readiness']}`\n",
            encoding="utf-8",
        )
    return report


# Parse CLI subcommands for init, render, ready, record, and verify
def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for the configuring-security-pipelines workflow runner."""
    parser = argparse.ArgumentParser(description="Deterministic workflow runner and evidence verifier.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init")
    p_init.add_argument("--run-dir", required=True)
    p_init.add_argument("--target", required=True)
    p_init.add_argument("--intake", required=True)
    p_render = sub.add_parser("render")
    p_render.add_argument("--contract", default=str(DEFAULT_CONTRACT))
    p_ready = sub.add_parser("ready")
    p_ready.add_argument("--run-dir", required=True)
    p_rec = sub.add_parser("record")
    p_rec.add_argument("--run-dir", required=True)
    p_rec.add_argument("--step", required=True)
    p_rec.add_argument("--status", required=True, choices=("PASS", "FAIL"))
    p_rec.add_argument("--artifact", action="append", default=[])
    p_rec.add_argument("--command", default="")
    p_rec.add_argument("--exit-code", type=int, default=0)
    p_rec.add_argument("--tool-version", default="")
    p_rec.add_argument("--notes", default="")
    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--run-dir", required=True)
    p_ver.add_argument("--checkpoint", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "init":
            print(json.dumps(init_run(Path(args.run_dir), args.target, Path(args.intake)), indent=2))
            return 0
        if args.cmd == "render":
            contract, _ = load_contract(Path(args.contract))
            sys.stdout.write(render_mermaid(contract))
            return 0
        if args.cmd == "ready":
            print(json.dumps(get_ready_steps(Path(args.run_dir)), indent=2))
            return 0
        if args.cmd == "record":
            rec = record_step(
                Path(args.run_dir), args.step, args.status, args.artifact,
                command=args.command, exit_code=args.exit_code,
                tool_version=args.tool_version, notes=args.notes,
            )
            print(json.dumps(rec, indent=2))
            return 0
        rep = verify_run(Path(args.run_dir), checkpoint=args.checkpoint)
        print(json.dumps(rep, indent=2))
        return 0 if rep["status"] == "PASS" else 1
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
