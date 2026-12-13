#!/usr/bin/env python3
"""Discover discrepancies from a supplied export and run a synthetic local model.

Key Input Dependencies:
    - assets/examples/configuration.json (or --config) and assets/examples/policy.json (or --policy)
    - scripts/authz_effective.py, scripts/evidence.py, scripts/run_repro.py, scripts/validate_report.py
    - Output directory (--output) for generated demo artifacts

Usage:
    python3 scripts/demo_authorization.py --output WORKSPACE/demo

Index:
    _build_repro_finding, _build_missing_policy_finding, _build_report, demo, main
"""

import argparse
import json
from pathlib import Path
import shutil
import sys
from typing import Any

from authz_effective import analyze, write_outputs
from evidence import reference
from run_repro import run
from validate_report import CATEGORIES, validate

ROOT = Path(__file__).resolve().parents[1]
ITEMS = [
    "invariant", "entry_points", "policy_provenance", "execution_trace",
    "competing_defenses", "failure_hypothesis", "discriminating_proof",
    "classification", "coverage",
]
REPRO_SCRIPT = '''import json,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path("runtime").resolve()))
from authz_effective import analyze
config=json.loads(Path("configuration.json").read_text());policy=json.loads(Path("policy.json").read_text())
result=analyze(config,policy);case=result["diff"][0]
temporary=tempfile.TemporaryDirectory();db_path=str(Path(temporary.name)/"model.sqlite");db=sqlite3.connect(db_path)
db.executescript("CREATE TABLE claim(status); INSERT INTO claim VALUES('PENDING'); CREATE TABLE effects(action);")
row=next(r for r in result["matrix"] if all(r[k]==case[k] for k in ("role","resource","operation","scope","entry_point","state","effective_at")))
if row["modeled_path_decision"] is True:
    db.execute("UPDATE claim SET status='APPROVED'");db.execute("INSERT INTO effects VALUES('approve')");db.commit()
db.commit();db.close();db=sqlite3.connect(db_path)
status=db.execute("SELECT status FROM claim").fetchone()[0];effects=db.execute("SELECT count(*) FROM effects").fetchone()[0]
print(json.dumps({"claim":"violation","case":case,"assertions":[{"kind":"durable_state","name":"committed status","actual":status,"expected":"APPROVED","passed":status=="APPROVED"},{"kind":"side_effect","name":"effect ledger","actual":effects,"expected":1,"passed":effects==1}]}))
'''


# Stage runtime helpers, run local SQLite reproduction, and build confirmed finding.
def _build_repro_finding(output: Path, result: dict[str, Any], policy: dict[str, Any], config_ref: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run the synthetic local reproduction script and build a finding record.

    Args:
        output (Path): Demo workspace directory.
        result (dict[str, Any]): Output of authz_effective.analyze.
        policy (dict[str, Any]): Loaded independent policy dictionary.
        config_ref (dict[str, Any]): Evidence reference for configuration.json.

    Returns:
        tuple[dict[str, Any], dict[str, Any]]: Finding dict and run_record reference.
    """
    runtime = output / "runtime"
    runtime.mkdir(exist_ok=True)
    for name in ("authz_effective.py", "evidence.py"):
        shutil.copy2(ROOT / "scripts" / name, runtime / name)
    (output / "reproduce.py").write_text(REPRO_SCRIPT)
    run_ref = run([sys.executable, "reproduce.py"], root=output, environment="isolated-local-synthetic")
    case = result["diff"][0]
    proof = reference(output / "reproduce.py", output)
    finding = {
        "id": "F-MODEL-1",
        "operation_id": case["operation"],
        "category": "AUTHZ-BYPASS",
        "tags": ["AUTHZ-DATA-INTEGRITY"],
        "severity": "HIGH",
        "evidence_status": "CONFIRMED",
        "verification": "DYNAMIC_REPRODUCED",
        "policy_basis": {"class": policy["basis_class"], "ref": reference(output / "policy.json", output)},
        "location": dict(config_ref, row_key=case["contributing_rows"][0]) if case["contributing_rows"] else config_ref,
        "proof": [proof, reference(runtime / "authz_effective.py", output)],
        "entry_points": [case["entry_point"]],
        "contributing_rows": [dict(config_ref, row_key=key) for key in case["contributing_rows"]],
        "paths": [{
            "entry_point": case["entry_point"],
            "edges": [{"from": case["entry_point"], "to": case["operation"], "kind": "synthetic-model-call", "status": "established", "evidence_ref": proof}],
        }],
        "run_record": run_ref,
        "unresolved": ["Verdict applies to local synthetic model only; deployed Oracle NOT VERIFIED"],
    }
    return finding, run_ref


# Build a NON LIQUET finding when no independent policy was supplied.
def _build_missing_policy_finding(case: dict[str, Any], config_ref: dict[str, Any]) -> dict[str, Any]:
    """Build a NON LIQUET finding for an anomaly lacking independent policy.

    Args:
        case (dict[str, Any]): Owner-question anomaly record.
        config_ref (dict[str, Any]): Evidence reference for configuration.json.

    Returns:
        dict[str, Any]: NON LIQUET finding dictionary.
    """
    return {
        "id": "N-MODEL-1",
        "operation_id": case["operation"],
        "category": "AUTHZ-BYPASS",
        "tags": ["AUTHZ-DATA-INTEGRITY"],
        "severity": "HIGH",
        "evidence_status": "NON LIQUET",
        "verification": "NOT_VERIFIED",
        "policy_basis": {"class": "none", "ref": None},
        "location": config_ref,
        "proof": [],
        "entry_points": [case["entry_point"]],
        "contributing_rows": [dict(config_ref, row_key=key) for key in case["contributing_rows"]],
        "paths": [],
        "unresolved": ["Independent intended policy required"],
        "obstruction_mechanism": "MISSING-POLICY",
        "telemetry_spec": "Obtain owner-approved permission matrix for this exact role/resource/scope.",
    }


# Assemble the schema-v2 report dictionary for the synthetic demo run.
def _build_report(
    output: Path,
    result: dict[str, Any],
    policy: dict[str, Any] | None,
    config_ref: dict[str, Any],
    graph: dict[str, Any],
    graph_ref: dict[str, Any],
    operations: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble and return the schema-v2 report dictionary.

    Args:
        output (Path): Demo workspace directory.
        result (dict[str, Any]): Output from authz_effective.analyze.
        policy (dict[str, Any] | None): Policy dictionary or None.
        config_ref (dict[str, Any]): Evidence reference for configuration.json.
        graph (dict[str, Any]): Operation graph dictionary.
        graph_ref (dict[str, Any]): Evidence reference for operations.json.
        operations (list[dict[str, Any]]): Operation summary records.
        findings (list[dict[str, Any]]): Constructed findings list.

    Returns:
        dict[str, Any]: Schema-v2 report dictionary.
    """
    report: dict[str, Any] = {
        "schema_version": 2,
        "assurance": "PARTIAL" if policy else "INSUFFICIENT_EVIDENCE",
        "conclusion": "FINDINGS_REPORTED" if result["diff"] else "INCONCLUSIVE",
        "scope": {
            "categories": [{
                "category": c,
                "status": "reviewed" if c in graph["categories"] else "absent",
                "critical": c in ("policy_store", "stored_procedure"),
                "operation_ids": [o["id"] for o in operations] if c == "stored_procedure" else [],
                "evidence": [config_ref],
                "limitations": ["Only the declared synthetic export is assessed"] if c in graph["categories"] else [],
            } for c in sorted(CATEGORIES)],
        },
        "operations": [{
            "id": o["id"],
            "class": o["class"],
            "status": "complete",
            "reason": "",
            "completion": {k: {"status": "complete", "evidence": [config_ref], "needed": ""} for k in ITEMS},
        } for o in operations],
        "findings": findings,
        "references_loaded": ["authorization-data-integrity.md", "cross-entrypoint-authorization.md"],
        "artifacts": [
            {"kind": n, "ref": reference(output / n, output)}
            for n in ("operations.json", "coverage.json", "matrix.csv", "diff.json", "owner_questions.json")
        ],
        "discovery": graph_ref,
        "tools_executed": [],
    }
    # Known runtime/path gaps are explicitly unresolved even though model execution succeeded.
    for op in report["operations"]:
        op["completion"]["entry_points"] = {
            "status": "unresolved",
            "evidence": [graph_ref],
            "needed": "Validate actual deployed callers and database identity",
        }
    return report


# Run the synthetic authorization demo end to end and validate the v2 report.
def demo(
    output: str | Path,
    config_path: str | Path | None = None,
    policy_path: str | Path | None = None,
    without_policy: bool = False,
) -> dict[str, Any]:
    """Execute the synthetic authorization demo and emit a validated schema-v2 report.

    Args:
        output (str | Path): Output workspace directory.
        config_path (str | Path | None): Optional configuration JSON override.
        policy_path (str | Path | None): Optional policy JSON override.
        without_policy (bool): If True, omit independent policy to demonstrate NON LIQUET.

    Returns:
        dict[str, Any]: Validated schema-v2 report dictionary.

    Raises:
        ValueError: If schema-v2 validation reports any errors.
    """
    out_dir = Path(output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    config = json.loads(Path(config_path or ROOT / "assets/examples/configuration.json").read_text())
    policy = None if without_policy else json.loads(Path(policy_path or ROOT / "assets/examples/policy.json").read_text())
    (out_dir / "configuration.json").write_text(json.dumps(config, indent=2) + "\n")
    if policy is not None:
        (out_dir / "policy.json").write_text(json.dumps(policy, indent=2) + "\n")

    result = analyze(config, policy)
    write_outputs(result, out_dir)
    config_ref = reference(out_dir / "configuration.json", out_dir)
    operations = [{"id": n["operation"], "class": n.get("operation_class", "lifecycle")} for n in config["nodes"] if n.get("operation")]
    graph = {
        "schema_version": 1,
        "operations": operations,
        "edges": [],
        "categories": {
            "policy_store": ["configuration"],
            "menu_node": [n["id"] for n in config["nodes"]],
            "stored_procedure": [o["id"] for o in operations],
        },
        "limitations": ["Declared normalized example scope only; external callers and deployed DB semantics NOT VERIFIED"],
    }
    (out_dir / "operations.json").write_text(json.dumps(graph, indent=2) + "\n")
    graph_ref = reference(out_dir / "operations.json", out_dir)

    findings: list[dict[str, Any]] = []
    run_ref = None
    if result["diff"]:
        finding, run_ref = _build_repro_finding(out_dir, result, policy, config_ref)
        findings.append(finding)
    elif result["owner_questions"]:
        findings.append(_build_missing_policy_finding(result["owner_questions"][0], config_ref))

    report = _build_report(out_dir, result, policy, config_ref, graph, graph_ref, operations, findings)
    errors = validate(report, evidence_root=out_dir)
    if errors:
        raise ValueError(errors)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (out_dir / "observation.json").write_text(json.dumps({
        "discrepancies": len(result["diff"]),
        "owner_questions": len(result["owner_questions"]),
        "run_record": run_ref,
        "oracle_runtime": "NOT_VERIFIED",
    }, indent=2) + "\n")
    return report


# CLI entrypoint for the synthetic authorization demo.
def main() -> None:
    """Parse demo CLI arguments and run the synthetic authorization demo."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--without-policy", action="store_true")
    args = parser.parse_args()
    try:
        report = demo(args.output, args.config, args.policy, args.without_policy)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"{exc}\n")
    print(f"v2 report generated and artifact-validated: {report['assurance']}; synthetic model only")


if __name__ == "__main__":
    main()
