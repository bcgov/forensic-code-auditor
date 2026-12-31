#!/usr/bin/env python3
"""Purpose: Validate report v2 structure, available evidence and declared discovery coverage.

Key Input Dependencies:
    - Report JSON file (positional report argument)
    - Evidence root directory (--evidence-root)
    - assets/templates/report.schema.json, scripts/evidence.py, scripts/run_repro.py
    - scripts/exclusion_review.py (shared exclusion and evidence checks)
    - jsonschema package

Usage:
    python3 scripts/validate_report.py WORKSPACE/report.json --evidence-root WORKSPACE

Index:
    _check_required_artifacts,
    _check_conclusion,
    _check_coverage_claims,
    _check_established_paths,
    _check_policy_basis,
    _unique_keys, _validate_discovery, _validate_operations, _validate_categories,
    _validate_policy_coverage, _validate_finding_repro, _validate_result_files, _validate_findings,
    _validate_tools, _discovery_incomplete, validate, main
"""

import argparse
import csv
import json
from pathlib import Path
import sys
from typing import Any

import jsonschema

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exclusion_review import refutation_errors
from evidence import all_references, resolve

ROOT = Path(__file__).resolve().parents[1]
CATEGORIES = {
    "ui_entry", "menu_node", "policy_store", "stored_procedure", "db_grant",
    "api_route", "gateway", "queue_consumer", "batch_job", "scheduler",
    "mcp_tool", "db_link", "direct_db_access",
}
POLICY_CLASSES = {"owner_signed", "regulation", "requirement_doc", "contract", "platform_spec"}


# Check uniqueness of a key across a list of dictionaries.
def _unique_keys(items: list[dict[str, Any]], key: str, errors: list[str]) -> None:
    """Append an error if any duplicate value exists for key in items.

    Args:
        items (list[dict[str, Any]]): List of dictionaries.
        key (str): Field name to check for uniqueness.
        errors (list[str]): Error accumulator list.
    """
    ids = [i[key] for i in items]
    if len(set(ids)) != len(ids):
        errors.append(f"duplicate {key}")


# Resolve and validate the discovery manifest referenced by report.discovery.
def _validate_discovery(report: dict[str, Any], evidence_root: Path, errors: list[str]) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]]]:
    """Load and validate the discovery manifest and its operation records.

    Args:
        report (dict[str, Any]): Parsed schema-v2 report.
        evidence_root (Path): Evidence root directory.
        errors (list[str]): Error accumulator list.

    Returns:
        tuple[dict[str, Any] | None, dict[str, dict[str, Any]]]: Parsed discovery dict and required operations map.
    """
    try:
        discovery = json.loads(resolve(report["discovery"], evidence_root).read_text())
        for ref in all_references(discovery):
            resolve(ref, evidence_root)
        required = {o["id"]: o for o in discovery["operations"]}
        if len(required) != len(discovery["operations"]):
            errors.append("duplicate discovered operation")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors.append(f"invalid discovery manifest: {exc}")
        return None, {}
    edges = discovery.get("edges", [])
    if not isinstance(edges, list) or any(not isinstance(edge, dict) for edge in edges):
        errors.append("invalid discovery edges")
        return None, required
    return discovery, required


# Validate operation provenance, classes, deferred reasons, and completion items.
def _validate_operations(
    operations: list[dict[str, Any]],
    required: dict[str, dict[str, Any]],
    errors: list[str],
) -> tuple[dict[str, dict[str, Any]], bool]:
    """Validate operations against discovery and return (ops_map, incomplete).

    Args:
        operations (list[dict[str, Any]]): Report operations list.
        required (dict[str, dict[str, Any]]): Discovered operations map.
        errors (list[str]): Error accumulator list.

    Returns:
        tuple[dict[str, dict[str, Any]], bool]: Operation ID map and incompleteness flag.
    """
    ops = {o["id"]: o for o in operations}
    if set(required) - set(ops):
        errors.append("omitted discovered operations: " + ",".join(sorted(set(required) - set(ops))))
    if set(ops) - set(required):
        errors.append("operations lack discovery provenance")
    incomplete = not operations
    for op in operations:
        if op["class"] != required.get(op["id"], {}).get("class"):
            errors.append("operation class differs from discovery")
        if op["status"] == "deferred":
            incomplete = True
            if not op["reason"].strip():
                errors.append("deferred operation requires reason")
        for item in op["completion"].values():
            if item["status"] == "unresolved":
                incomplete = True
                if not item["needed"].strip():
                    errors.append("unresolved completion requires needed evidence")
            elif not item["evidence"] or item["needed"]:
                errors.append("complete item requires evidence and no missing prerequisite")
    return ops, incomplete


# Validate scope categories against discovery categories and criticality rules.
def _validate_categories(
    categories: list[dict[str, Any]],
    discovery: dict[str, Any],
    required: dict[str, dict[str, Any]],
    errors: list[str],
) -> bool:
    """Validate all 13 discovery categories and return whether any category is incomplete.

    Args:
        categories (list[dict[str, Any]]): Report scope.categories list.
        discovery (dict[str, Any]): Discovery manifest dictionary.
        required (dict[str, dict[str, Any]]): Discovered operations map.
        errors (list[str]): Error accumulator list.

    Returns:
        bool: True if any category is unverified/incomplete.
    """
    incomplete = False
    for cat in categories:
        if not cat["evidence"]:
            errors.append("category evidence required, including absence")
        derived_ids = set(cat["operation_ids"]) | (set(discovery.get("categories", {}).get(cat["category"], [])) & set(required))
        linked = [required.get(i) for i in derived_ids]
        if any(o is None for o in linked):
            errors.append("unknown category operation")
        critical = cat["status"] != "absent" and (
            cat["category"] == "policy_store" or any(o and o["class"] in ("value", "lifecycle", "policy") for o in linked)
        )
        if critical and not cat["critical"]:
            errors.append("criticality cannot be downgraded")
        if cat["status"] == "absent" and discovery.get("categories", {}).get(cat["category"]):
            errors.append("false category absence")
        if cat["status"] not in ("absent", "verified"):
            incomplete = True
            if not cat["limitations"]:
                errors.append("unverified category requires limitation")
        elif cat["limitations"]:
            errors.append("verified/absent category has unresolved limitations")
    return incomplete


# Validate policy-store coverage denominators and semantics sources when VERIFIED_SCOPE.
def _validate_policy_coverage(artifacts: dict[str, Any], evidence_root: Path, errors: list[str]) -> None:
    """Verify policy_store coverage ratios, semantics sources, and matrix denominators.

    Args:
        artifacts (dict[str, Any]): Artifact kind-to-reference mapping.
        evidence_root (Path): Evidence root directory.
        errors (list[str]): Error accumulator list.
    """
    try:
        coverage = json.loads(resolve(artifacts["coverage.json"], evidence_root).read_text())
        if any(coverage.get(k) != 1.0 for k in ("row_ratio", "node_ratio", "decision_ratio")) or coverage.get("semantics_assumed") != [] or coverage.get("limitations"):
            errors.append("policy coverage incomplete or semantics assumed")
        semantics = coverage.get("semantics_sources", {})
        if set(semantics) != {"inheritance", "conflict", "null_scope", "default", "precedence"} or any(
            not isinstance(ref, dict) or not {"path", "sha256"}.issubset(ref) for ref in semantics.values()
        ):
            errors.append("verified policy coverage requires resolvable semantics sources")
        else:
            for ref in semantics.values():
                resolve(ref, evidence_root)
        if "configuration.json" not in artifacts:
            errors.append("verified policy coverage requires original normalized export")
        else:
            configuration = json.loads(resolve(artifacts["configuration.json"], evidence_root).read_text())
            with resolve(artifacts["matrix.csv"], evidence_root).open(newline="") as stream:
                decisions = sum(1 for _ in csv.DictReader(stream))
            if (
                coverage.get("rows_inspected") != len(configuration["rows"])
                or coverage.get("nodes_inspected") != len(configuration["nodes"])
                or coverage.get("decisions") != decisions
            ):
                errors.append("coverage denominator differs from exported data or actual matrix")
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        errors.append(f"invalid coverage: {exc}")


# Validate dynamic reproduction or observation records attached to a finding.
def _validate_finding_repro(finding: dict[str, Any], evidence_root: Path, errors: list[str]) -> None:
    """Verify run_record or observation_record binding for DYNAMIC_REPRODUCED findings.

    Args:
        finding (dict[str, Any]): Finding dictionary.
        evidence_root (Path): Evidence root directory.
        errors (list[str]): Error accumulator list.
    """
    status = finding["evidence_status"]
    if "run_record" not in finding and "observation_record" not in finding:
        errors.append("dynamic proof requires run_record or observation_record")
        return
    if "run_record" not in finding:
        try:
            resolve(finding["observation_record"], evidence_root)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            errors.append(f"invalid observation record: {exc}")
        return
    try:
        record = json.loads(resolve(finding["run_record"], evidence_root).read_text())
        from run_repro import validate_record

        errors.extend(validate_record(record, evidence_root))
        if status in ("CONFIRMED", "REFUTED") and record.get("observed", {}).get("claim") != (
            "violation" if status == "CONFIRMED" else "defense"
        ):
            errors.append("run claim does not match finding verdict")
        case = record.get("observed", {}).get("case", {})
        if case.get("operation") != finding["operation_id"]:
            errors.append("run record is not bound to finding operation")
        if case.get("contributing_rows") is not None and set(case["contributing_rows"]) != {
            r.get("row_key") for r in finding["contributing_rows"]
        }:
            errors.append("run record is not bound to contributing rows")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors.append(f"invalid run record: {exc}")


# Follow the canonical JSON proof to its workspace-relative raw evidence.
def _validate_result_files(finding: dict[str, Any], root: Path, errors: list[str]) -> None:
    """Check nested evidence again after proposal creation.

    Args:
        finding: Current report finding.
        root: Evidence workspace.
        errors: Validation diagnostics.
    """
    for ref in finding["proof"]:
        path = Path(ref["path"])
        if path.parent.name != "results" or not path.name.endswith("-result.json"):
            continue
        try:
            result = json.loads(resolve(ref, root).read_bytes())
            if result["finding_id"] != finding["id"] or result["schema_version"] != 1:
                raise ValueError("Verification result identity or version mismatch")
            if not isinstance(result["raw_artifacts"], list):
                raise ValueError("Expected a raw_artifacts list")
            for artifact in result["raw_artifacts"]:
                resolve(artifact, root)
        except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
            errors.append(f"{path}: {exc}")


# Require independent policy support for applicable classifications.
def _check_policy_basis(finding: dict[str, Any], errors: list[str]) -> None:
    """Require independent policy support for applicable classifications.

    Args:
        finding: Current report finding.
        errors: Validation diagnostics.
    """
    status = finding["evidence_status"]
    policy_required = finding["category"] in ("AUTHZ-BYPASS", "TENANT-LEAK", "PERIMETER-BYPASS") or any(
        t.startswith("POLICY-") or t == "AUTHZ-DATA-INTEGRITY" for t in finding["tags"]
    )
    if status in ("CONFIRMED", "SUSPECTED") and policy_required and (
        finding["policy_basis"]["class"] not in POLICY_CLASSES or finding["policy_basis"]["ref"] is None
    ):
        errors.append("independent policy basis required by classification")


# Check proof and established entry paths for a resolved finding.
def _check_established_paths(finding: dict[str, Any], errors: list[str]) -> None:
    """Check proof and established entry paths for a resolved finding.

    Args:
        finding: Current report finding.
        errors: Validation diagnostics.
    """
    verification = finding["verification"]
    if verification not in ("STATIC_PROVEN", "DYNAMIC_REPRODUCED") or not finding["proof"]:
        errors.append("established verdict requires proof")
    if not finding["entry_points"] or not finding["paths"]:
        errors.append("established verdict requires entry paths")
    if set(finding["entry_points"]) != {p["entry_point"] for p in finding["paths"]}:
        errors.append("entry point/path mismatch")
    if any(e["status"] != "established" for p in finding["paths"] for e in p["edges"]):
        errors.append("established verdict cannot contain assumed edges")


# Validate all findings for policy basis, proof paths, and verification alignment.
def _validate_findings(
    findings: list[dict[str, Any]],
    ops: dict[str, dict[str, Any]],
    evidence_root: Path,
    errors: list[str],
) -> None:
    """Validate finding operation links, policy basis, proofs, and reproduction records.

    Args:
        findings (list[dict[str, Any]]): Report findings list.
        ops (dict[str, dict[str, Any]]): Validated report operations map.
        evidence_root (Path): Evidence root directory.
        errors (list[str]): Error accumulator list.
    """
    for finding in findings:
        _validate_result_files(finding, evidence_root, errors)
        status, verification = finding["evidence_status"], finding["verification"]
        if finding["operation_id"] not in ops:
            errors.append("finding unknown operation")
        _check_policy_basis(finding, errors)
        if status == "REFUTED":
            errors.extend(refutation_errors(finding, evidence_root))
        if status in ("CONFIRMED", "REFUTED"):
            _check_established_paths(finding, errors)
        if status in ("NON LIQUET", "SUSPECTED") and not finding["unresolved"]:
            errors.append("uncertainty requires missing evidence")
        if verification == "DYNAMIC_REPRODUCED":
            _validate_finding_repro(finding, evidence_root, errors)
        elif ("run_record" in finding or "observation_record" in finding) and verification in ("TEST_GENERATED", "NOT_VERIFIED"):
            errors.append("unexecuted verification cannot claim reproduction or observation record")
        if verification == "NOT_VERIFIED" and finding.get("observation_record"):
            errors.append("owner verification cannot remain NOT_VERIFIED")


# Validate tool execution records against exit codes, file counts, and source_digest.
def _validate_tools(tools: list[dict[str, Any]], discovery: dict[str, Any], errors: list[str]) -> None:
    """Validate scanner/tool execution provenance records.

    Args:
        tools (list[dict[str, Any]]): Report tools_executed list.
        discovery (dict[str, Any]): Discovery manifest dictionary.
        errors (list[str]): Error accumulator list.
    """
    findings_exit_ok = {"gitleaks"}
    for tool in tools:
        tool_name = str(tool.get("tool", "")).lower()
        exit_code = tool["exit_code"]
        if exit_code and tool["outcome"] != "failed":
            if not (exit_code == 1 and tool_name in findings_exit_ok and tool["outcome"] == "hits"):
                errors.append("failed scanner cannot report hits/no hits")
        if tool.get("files_analyzed") == 0 and tool["outcome"] in ("hits", "no_hits"):
            errors.append("scanner with zero analyzed files cannot report hits/no hits")
        if "inputs_digest" in tool and discovery.get("source_digest") and tool["inputs_digest"] != discovery["source_digest"]:
            errors.append("tool inputs_digest does not match discovery source_digest")


# Compare assurance claims against missing coverage and unresolved findings.
def _check_coverage_claims(report: dict[str, Any], incomplete: bool, errors: list[str]) -> None:
    """Compare assurance claims against missing coverage and unresolved findings.

    Args:
        report: Schema-checked report.
        incomplete: Whether any coverage is incomplete.
        errors: Validation diagnostics.
    """
    findings = report["findings"]
    uncertain = any(f["evidence_status"] in ("NON LIQUET", "SUSPECTED") for f in findings)
    if report["assurance"] == "VERIFIED_SCOPE" and (incomplete or uncertain):
        errors.append("VERIFIED_SCOPE contradicts unresolved coverage/evidence")
    if report["conclusion"] == "NO_FINDINGS_IN_VERIFIED_SCOPE" and (incomplete or uncertain or report["assurance"] != "VERIFIED_SCOPE"):
        errors.append("clean conclusion requires verified coverage and no unresolved findings")


# Compare the report conclusion against assessed work.
def _check_conclusion(report: dict[str, Any], errors: list[str]) -> None:
    """Compare the report conclusion against assessed work.

    Args:
        report: Schema-checked report.
        errors: Validation diagnostics.
    """
    findings = report["findings"]
    categories = report["scope"]["categories"]
    actionable = any(f["evidence_status"] in ("CONFIRMED", "SUSPECTED") for f in findings)
    if actionable != (report["conclusion"] == "FINDINGS_REPORTED"):
        errors.append("finding conclusion inconsistent")
    assessed = bool(findings) or any(c["status"] in ("reviewed", "verified") for c in categories)
    if report["assurance"] == "NOT_ASSESSED" and assessed:
        errors.append("NOT_ASSESSED contradicts evidence")
    if (report["assurance"] == "NOT_ASSESSED") != (report["conclusion"] == "NOT_ASSESSED"):
        errors.append("NOT_ASSESSED axes disagree")


# Require artifacts for the declared surfaces.
def _check_required_artifacts(report: dict[str, Any], root_path: Path, errors: list[str]) -> None:
    """Require artifacts for the declared surfaces.

    Args:
        report: Schema-checked report.
        root_path: Evidence workspace.
        errors: Validation diagnostics.
    """
    categories = report["scope"]["categories"]
    artifacts = {a["kind"]: a["ref"] for a in report["artifacts"]}
    present = {c["category"] for c in categories if c["status"] != "absent"}
    needed: set[str] = set()
    if present & {"stored_procedure", "api_route"}:
        needed.add("operations.json")
    if "policy_store" in present:
        needed.update({"matrix.csv", "coverage.json"})
        if not {"diff.json", "owner_questions.json"} & artifacts.keys():
            errors.append("policy store requires diff or owner questions")
    if needed - artifacts.keys():
        errors.append("missing artifacts: " + ",".join(sorted(needed - artifacts.keys())))
    if "operations.json" in artifacts and artifacts["operations.json"] != report["discovery"]:
        errors.append("operations artifact must match discovery ref")
    if "policy_store" in present and report["assurance"] == "VERIFIED_SCOPE" and "coverage.json" in artifacts:
        _validate_policy_coverage(artifacts, root_path, errors)


# Keep discovery gaps separate from the report-level assurance checks.
def _discovery_incomplete(discovery: dict[str, Any]) -> bool:
    """Identify limitations and paths that still need review.

    Args:
        discovery: Validated discovery inventory.

    Returns:
        Whether the inventory contains unresolved work.
    """
    return (
        bool(discovery.get("limitations"))
        or any(edge.get("status") != "established" for edge in discovery.get("edges", []))
        or any(
            st in ("manual_required", "unreadable", "binary_carrier", "unsupported", "binary_forms")
            for st in discovery.get("file_status", {}).values()
        )
    )


# Validate a schema-v2 report against schema, artifact integrity, and coverage rules.
def validate(report: dict[str, Any], *, evidence_root: str | Path | None = None) -> list[str]:
    """Validate schema-v2 report structure, evidence references, and coverage consistency.

    Args:
        report (dict[str, Any]): Parsed schema-v2 report dictionary.
        evidence_root (str | Path | None): Evidence root directory for artifact resolution.

    Returns:
        list[str]: List of validation error strings (empty when valid).
    """
    schema = json.loads((ROOT / "assets/templates/report.schema.json").read_text())
    errors = [f"{list(e.path)}: {e.message}" for e in jsonschema.Draft202012Validator(schema).iter_errors(report)]
    if errors:
        return errors
    if evidence_root is None:
        return ["v2 requires an explicit evidence root; use validate_report_v1.py only for legacy structural checks"]
    root_path = Path(evidence_root)
    for ref in all_references(report):
        try:
            resolve(ref, root_path)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            errors.append(str(exc))
    if errors:
        return errors

    categories = report["scope"]["categories"]
    operations = report["operations"]
    findings = report["findings"]
    for collection, key in [(categories, "category"), (operations, "id"), (findings, "id"), (report["artifacts"], "kind")]:
        _unique_keys(collection, key, errors)
    if {c["category"] for c in categories} != CATEGORIES:
        errors.append("all discovery categories must be accounted for")

    discovery, required = _validate_discovery(report, root_path, errors)
    if discovery is None:
        return errors

    ops, op_incomplete = _validate_operations(operations, required, errors)
    cat_incomplete = _validate_categories(categories, discovery, required, errors)
    disc_incomplete = _discovery_incomplete(discovery)
    incomplete = op_incomplete or cat_incomplete or disc_incomplete

    _check_coverage_claims(report, incomplete, errors)
    _check_conclusion(report, errors)
    _check_required_artifacts(report, root_path, errors)
    _validate_findings(findings, ops, root_path, errors)
    _validate_tools(report["tools_executed"], discovery, errors)
    return errors


# CLI entrypoint for schema-v2 report validation.
def main() -> int:
    """Validate a schema-v2 report against evidence_root and return exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        errors = validate(json.loads(args.report.read_text()), evidence_root=args.evidence_root)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        parser.exit(2, f"{exc}\n")
    for error in errors:
        print(error)
    print("INVALID" if errors else "VALID: structure, artifact integrity and declared coverage only; semantics require review")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
