#!/usr/bin/env python3
"""Bounded offline effective-authority reconciliation with explicit application semantics.

Key Input Dependencies:
    - Exported authorization configuration JSON (--config)
    - Optional independent policy JSON (--policy)
    - Output workspace directory (--output) for matrix.csv, coverage.json, diff.json, owner_questions.json, anomaly_signals.json

Usage:
    python3 scripts/authz_effective.py --config configuration.json --policy policy.json --output WORKSPACE

Index:
    _load_semantics, _ancestry, _index_rows, _resolve_configured, _resolve_intended,
    _record_signals, _run_differential, analyze, write_outputs, main
"""

import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
from typing import Any

DEFAULTS = {
    "inheritance": "leaf_only",
    "conflict": "unknown",
    "null_scope": "none",
    "default": "deny",
    "precedence": "priority",
}
VALUES = {
    "inheritance": {"leaf_only", "nearest", "union"},
    "conflict": {"deny", "allow", "unknown"},
    "null_scope": {"none", "all"},
    "default": {"deny", "allow"},
    "precedence": {"priority", "specificity"},
}
COLUMNS = [
    "principal", "role", "resource", "operation", "scope", "entry_point",
    "state", "effective_at", "policy_source", "policy_version",
    "contributing_rows", "precedence_trace", "intended", "configured",
    "enforced", "exception_source", "verification", "evidence", "unresolved",
]


# Parse and validate declared vs. assumed evaluation semantics.
def _load_semantics(config: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
    """Extract evaluation semantics and list any parameters lacking source_ref.

    Args:
        config (dict[str, Any]): Exported authorization configuration dictionary.

    Returns:
        tuple[dict[str, str], list[str]]: Semantics mapping and list of assumed keys.

    Raises:
        ValueError: If any semantics value is unsupported.
    """
    semantics: dict[str, str] = {}
    assumed: list[str] = []
    for key, default in DEFAULTS.items():
        spec = config.get("semantics", {}).get(key, {"value": default, "source_ref": "ASSUMED"})
        value = spec["value"]
        if value not in VALUES[key]:
            raise ValueError(f"unsupported semantics {key}")
        source = spec.get("source_ref")
        if not isinstance(source, dict) or not source.get("path") or not source.get("sha256"):
            assumed.append(key)
        semantics[key] = value
    return semantics, assumed


# Compute cycle-checked hierarchy ancestry for a node or role.
def _ancestry(key: str, lookup: dict[str, Any], parent_key: str, trail: tuple[str, ...] = ()) -> list[str]:
    """Return deduplicated ancestor lineage starting from key.

    Args:
        key (str): Starting node or role identifier.
        lookup (dict[str, Any]): Node or role dictionary.
        parent_key (str): Field name ('parent' for nodes, 'roles' for roles).
        trail (tuple[str, ...]): Visited keys for cycle detection.

    Returns:
        list[str]: Ordered unique ancestry list.

    Raises:
        ValueError: On cyclic or dangling hierarchy references.
    """
    if key in trail:
        raise ValueError("cyclic hierarchy")
    if key not in lookup:
        raise ValueError(f"dangling hierarchy reference: {key}")
    parents = lookup[key].get(parent_key) if parent_key == "parent" else lookup[key]
    parent_list = [] if parents is None else ([parents] if isinstance(parents, str) else parents)
    result = [key]
    for parent in parent_list:
        result.extend(_ancestry(parent, lookup, parent_key, trail + (key,)))
    return list(dict.fromkeys(result))


# Validate and index grant rows by role.
def _index_rows(rows: list[dict[str, Any]], nodes: dict[str, Any], roles: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Validate exported grant rows and group them by role identifier.

    Args:
        rows (list[dict[str, Any]]): Exported grant rows.
        nodes (dict[str, Any]): Node lookup map.
        roles (dict[str, Any]): Role lookup map.

    Returns:
        dict[str, list[dict[str, Any]]]: Role-keyed grant row lists.

    Raises:
        ValueError: If any grant row has invalid allow/node/role/date fields.
    """
    row_index: dict[str, list[dict[str, Any]]] = {r: [] for r in [*roles, "*"]}
    for row in rows:
        if not isinstance(row.get("allow"), bool) or row.get("node") not in {*nodes, "*"} or row.get("role") not in {*roles, "*"}:
            raise ValueError(f"invalid exported grant {row.get('id')}")
        if row.get("from", 0) >= row.get("until", float("inf")):
            raise ValueError("invalid date interval")
        row_index[row["role"]].append(row)
    return row_index


# Resolve the effective configured decision and winning rows for one context.
def _resolve_configured(
    active: list[dict[str, Any]],
    lineage: list[str],
    semantics: dict[str, str],
) -> tuple[bool | None, list[dict[str, Any]]]:
    """Apply specificity, priority, conflict, and default rules to active grant rows.

    Args:
        active (list[dict[str, Any]]): Grant rows active in the current scope/state/time.
        lineage (list[str]): Node ancestry from leaf to root.
        semantics (dict[str, str]): Validated evaluation semantics.

    Returns:
        tuple[bool | None, list[dict[str, Any]]]: Configured decision and winning rows.
    """
    matches = list(active)
    if matches and (semantics["inheritance"] == "nearest" or semantics["precedence"] == "specificity"):
        def distance(row: dict[str, Any]) -> int:
            return lineage.index(row["node"]) if row["node"] in lineage else len(lineage)

        closest = min(distance(r) for r in matches)
        matches = [r for r in matches if distance(r) == closest]
    if not matches:
        return semantics["default"] == "allow", []
    priority = max(r.get("priority", 0) for r in matches)
    matches = [r for r in matches if r.get("priority", 0) == priority]
    decisions = {r["allow"] for r in matches}
    if len(decisions) == 1:
        return next(iter(decisions)), matches
    return {"deny": False, "allow": True, "unknown": None}[semantics["conflict"]], matches


# Resolve intended decision and provenance from independent policy and exceptions.
def _resolve_intended(
    policy: dict[str, Any] | None,
    independent: bool,
    policy_index: dict[tuple[str, str, str, str], list[dict[str, Any]]],
    principal: str,
    role: str,
    operation: str,
    scope: str,
    state: str,
    at: Any,
) -> tuple[bool | None, Any, Any]:
    """Evaluate independent policy rules and time-bounded exceptions for one cell.

    Args:
        policy (dict[str, Any] | None): Independent policy dictionary or None.
        independent (bool): Whether policy meets independent provenance rules.
        policy_index (dict): Indexed policy rules by (role, operation, scope, state).
        principal (str): Principal identifier.
        role (str): Role identifier.
        operation (str): Operation identifier.
        scope (str): Scope identifier.
        state (str): State identifier.
        at (Any): Effective timestamp.

    Returns:
        tuple[bool | None, Any, Any]: Intended decision, policy source_ref, and exception_source.
    """
    if not independent or policy is None:
        return None, None, None
    exceptions = [
        r for r in policy.get("exceptions", [])
        if r.get("principal", principal) == principal
        and r.get("role", role) == role
        and r["operation"] == operation
        and r["scope"] == scope
        and r["state"] == state
        and r.get("from", 0) <= at < r.get("until", float("inf"))
    ]
    rules = exceptions or policy_index.get((role, operation, scope, state), [])
    values = {r["allow"] for r in rules}
    if len(values) == 1:
        source = rules[0].get("source_ref") or policy["source_ref"]
        return next(iter(values)), source, (source if exceptions else None)
    if not rules and policy.get("closed_world") is True:
        return False, policy["source_ref"], None
    return None, None, None


# Append discrepancy, owner question, and anomaly signal records for one entry point.
def _record_signals(
    record: dict[str, Any],
    leaf: dict[str, Any],
    role: str,
    winning: list[str],
    matches: list[dict[str, Any]],
    config: dict[str, Any],
    diff: list[dict[str, Any]],
    questions: list[dict[str, Any]],
    signals: list[dict[str, Any]],
) -> None:
    """Classify discrepancies, policy-unresolved questions, and anomaly signals.

    Args:
        record (dict[str, Any]): Matrix row dictionary.
        leaf (dict[str, Any]): Target leaf node dictionary.
        role (str): Role identifier.
        winning (list[str]): Winning row IDs.
        matches (list[dict[str, Any]]): Winning row objects.
        config (dict[str, Any]): Full configuration dictionary.
        diff (list[dict[str, Any]]): Discrepancy accumulator list.
        questions (list[dict[str, Any]]): Owner question accumulator list.
        signals (list[dict[str, Any]]): Anomaly signal accumulator list.
    """
    base = {
        k: record[k]
        for k in ("principal", "role", "resource", "operation", "scope", "entry_point", "state", "effective_at", "contributing_rows")
    }
    intended, configured, modeled = record["intended"], record["configured"], record["modeled_path_decision"]
    if intended is False and (configured is True or modeled is True):
        diff.append(dict(base, kind="AUTHZ_DATA_DEFECT" if configured is True else "CROSS_ENTRYPOINT_BYPASS", policy_source=record["policy_source"]))
    if intended is None and (configured is True or modeled is True):
        score = (
            (100 if leaf.get("operation_class") in ("value", "lifecycle", "policy") else 0)
            + (20 if config.get("role_rank", {}).get(role, 0) == 0 else 0)
            + (5 if len(winning) == 1 else 0)
        )
        questions.append(dict(base, kind="POLICY_UNRESOLVED", score=score, question="Is this effective grant intended? Supply independent policy; ranking is an anomaly heuristic."))
    if configured is None:
        signals.append(dict(base, kind="conflicting_grants"))
    if configured and any(r.get("scope") in (None, "*") for r in matches):
        signals.append(dict(base, kind="wildcard_expansion"))
    if configured and any(r["node"] != leaf["id"] for r in matches):
        signals.append(dict(base, kind="inherited_grant"))
    if configured and leaf.get("operation_class") in ("value", "lifecycle", "policy") and config.get("role_rank", {}).get(role, 0) == 0:
        signals.append(dict(base, kind="privileged_peer_outlier"))


# Reconcile exported authorization configuration against optional independent policy.
def analyze(config: dict[str, Any], policy: dict[str, Any] | None = None, *, max_decisions: int = 100000) -> dict[str, Any]:
    """Compute effective authority matrix, discrepancies, owner questions, and signals.

    Args:
        config (dict[str, Any]): Exported authorization configuration dictionary.
        policy (dict[str, Any] | None): Optional independent intended policy dictionary.
        max_decisions (int): Safety cap on decision matrix cardinality.

    Returns:
        dict[str, Any]: Dictionary containing matrix, coverage, diff, owner_questions, and signals.

    Raises:
        ValueError: On duplicate IDs, cyclic hierarchies, invalid grants, or oversized domains.
    """
    nodes = {n["id"]: n for n in config["nodes"]}
    rows, roles = config["rows"], config["roles"]
    if len(nodes) != len(config["nodes"]) or len({r["id"] for r in rows}) != len(rows):
        raise ValueError("duplicate node/row identifiers")
    semantics, assumed = _load_semantics(config)
    lineages = {n: _ancestry(n, nodes, "parent") for n in nodes}
    role_lineages = {r: _ancestry(r, roles, "roles") for r in roles}
    row_index = _index_rows(rows, nodes, roles)

    leaves = [n for n in nodes.values() if "operation" in n]
    dimensions = [
        config.get("scopes", ["default"]),
        config.get("states", ["PENDING"]),
        config.get("time_points", [0]),
        config.get("entry_points", [{"id": "declared-policy", "checks_policy": True}]),
    ]
    total = len(leaves) * len(roles)
    for dimension in dimensions:
        total *= len(dimension)
    if not total or total > max_decisions:
        raise ValueError("empty or oversized decision domain; export bounded scope explicitly")

    independent = bool(policy and policy.get("basis_class") in {"owner_signed", "regulation", "requirement_doc", "contract"} and policy.get("source_ref"))
    policy_index: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    for rule in (policy or {}).get("rules", []):
        policy_index.setdefault((rule["role"], rule["operation"], rule["scope"], rule["state"]), []).append(rule)

    matrix: list[dict[str, Any]] = []
    diff: list[dict[str, Any]] = []
    questions: list[dict[str, Any]] = []
    signals: list[dict[str, Any]] = []
    used: set[str] = set()

    for role, parents in role_lineages.items():
        candidate_rows = [row for parent in [*parents, "*"] for row in row_index[parent]]
        principal = config.get("principals", {}).get(role, role)
        for leaf in leaves:
            lineage = lineages[leaf["id"]]
            allowed_nodes = lineage if semantics["inheritance"] != "leaf_only" else [leaf["id"]]
            node_rows = [r for r in candidate_rows if (r["node"] in allowed_nodes or r["node"] == "*") and r.get("operation", "*") in ("*", leaf["operation"])]
            for scope in dimensions[0]:
                scoped = [r for r in node_rows if r.get("scope") in (scope, "*") or (r.get("scope") is None and semantics["null_scope"] == "all")]
                for state in dimensions[1]:
                    for at in dimensions[2]:
                        active = [r for r in scoped if r.get("from", 0) <= at < r.get("until", float("inf")) and r.get("state", "*") in ("*", state)]
                        used.update(r["id"] for r in active)
                        configured, matches = _resolve_configured(active, lineage, semantics)
                        intended, source, exception = _resolve_intended(
                            policy, independent, policy_index, principal, role, leaf["operation"], scope, state, at
                        )
                        winning = sorted(r["id"] for r in matches)
                        for entry in dimensions[3]:
                            # Entry metadata is a declared adapter, not observed enforcement.
                            modeled = configured if entry.get("checks_policy") is True else (bool(entry.get("delegated_allow", True)) if entry.get("checks_policy") is False else None)
                            record = {
                                "principal": principal, "role": role, "resource": leaf["id"], "operation": leaf["operation"],
                                "scope": scope, "entry_point": entry["id"], "state": state, "effective_at": at,
                                "policy_source": source, "policy_version": (policy or {}).get("version"),
                                "contributing_rows": winning, "precedence_trace": semantics.copy(),
                                "intended": intended, "configured": configured, "enforced": None,
                                "modeled_path_decision": modeled, "matched_rows": sorted(r["id"] for r in active),
                                "exception_source": exception, "verification": "STATIC_MODEL_ONLY", "evidence": [], "unresolved": [],
                            }
                            matrix.append(record)
                            _record_signals(record, leaf, role, winning, matches, config, diff, questions, signals)

    for row in rows:
        if not any(row.get("from", 0) <= at < row.get("until", float("inf")) for at in dimensions[2]):
            signals.append({"kind": "inactive_rule", "contributing_rows": [row["id"]]})
    by_operation: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for record in matrix:
        key = tuple(record[k] for k in ("role", "resource", "operation", "scope", "state", "effective_at"))
        by_operation.setdefault(key, []).append(record)
    for paths in by_operation.values():
        if len({p["modeled_path_decision"] for p in paths}) > 1:
            signals.append({"kind": "cross_entrypoint_divergence", "operation": paths[0]["operation"], "entry_points": [p["entry_point"] for p in paths]})
    # Scope SoD as a separate review signal; never infer owner policy from role rank.
    for constraint in config.get("sod", []):
        for role, parents in role_lineages.items():
            if set(constraint.get("roles", [])).issubset(parents):
                signals.append({"kind": "sod_review", "role": role, "source_ref": constraint.get("source_ref", "ASSUMED")})
    questions.sort(key=lambda q: (-q["score"], str(q["contributing_rows"]), q["entry_point"]))
    return {
        "matrix": matrix,
        "coverage": {
            "row_ratio": 1.0,
            "node_ratio": 1.0,
            "decision_ratio": len(matrix) / total,
            "rows_inspected": len(rows),
            "active_rows_used": len(used),
            "nodes_inspected": len(nodes),
            "decisions": len(matrix),
            "domains": {
                "roles": list(roles),
                "scopes": dimensions[0],
                "states": dimensions[1],
                "time_points": dimensions[2],
                "entry_points": [e["id"] for e in dimensions[3]],
            },
            "semantics_assumed": assumed,
            "semantics_sources": {k: config.get("semantics", {}).get(k, {}).get("source_ref") for k in DEFAULTS},
            "limitations": list(config.get("limitations", [])) + ([] if independent else ["Independent policy unavailable; intended decisions unresolved"]),
        },
        "diff": diff,
        "owner_questions": questions,
        "signals": signals,
    }


# Write matrix CSV and JSON analysis outputs to the workspace directory.
def write_outputs(result: dict[str, Any], output: str | Path) -> None:
    """Persist matrix.csv and JSON artifact outputs to the output directory.

    Args:
        result (dict[str, Any]): Output dictionary from analyze().
        output (str | Path): Destination workspace directory.
    """
    out_dir = Path(output)
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "matrix.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=COLUMNS + ["modeled_path_decision", "matched_rows"])
        writer.writeheader()
        for row in result["matrix"]:
            writer.writerow({k: json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v for k, v in row.items()})
    for key, name in [("coverage", "coverage.json"), ("diff", "diff.json"), ("owner_questions", "owner_questions.json"), ("signals", "anomaly_signals.json")]:
        (out_dir / name).write_text(json.dumps(result[key], indent=2) + "\n")


# Run an optional local Python differential evaluator against configured decisions.
def _run_differential(command: list[str], config: dict[str, Any], result: dict[str, Any], output: Path) -> bool:
    """Execute a reviewed local Python evaluator and compare decisions to matrix.

    Args:
        command (list[str]): Python command argv list.
        config (dict[str, Any]): Configuration dictionary passed via stdin.
        result (dict[str, Any]): Output from analyze().
        output (Path): Output directory for differential.json.

    Returns:
        bool: True if differential decisions match configured decisions.

    Raises:
        ValueError: If the command is not a reviewed local Python script.
    """
    script = Path(command[1]).resolve() if len(command) > 1 else None
    allowed_py = ("python", "python3", "python3.11", "python3.12", "python3.13", "python3.14")
    if not script or not script.is_file() or script.suffix != ".py" or Path(command[0]).name not in allowed_py or any("://" in x for x in command):
        raise ValueError("differential accepts only a reviewed local Python evaluator")
    safe_keys = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "WINDIR")
    child_env = {k: os.environ[k] for k in safe_keys if k in os.environ}
    child_env.update(HOME=str(output.resolve()), PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1")
    run = subprocess.run(command, input=json.dumps(config), capture_output=True, text=True, timeout=30, env=child_env, shell=False, check=True)
    actual = json.loads(run.stdout)
    expected = [r["configured"] for r in result["matrix"]]
    (output / "differential.json").write_text(json.dumps({"matches": actual == expected, "expected": expected, "actual": actual}) + "\n")
    return actual == expected


# CLI entrypoint for effective-authority reconciliation.
def main() -> int:
    """Parse arguments, run authority reconciliation, and write workspace outputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-decisions", type=int, default=100000)
    parser.add_argument("--differential", nargs="+")
    args = parser.parse_args()
    try:
        config = json.loads(args.config.read_text())
        policy = json.loads(args.policy.read_text()) if args.policy else None
        result = analyze(config, policy, max_decisions=args.max_decisions)
        write_outputs(result, args.output)
        if args.differential and not _run_differential(args.differential, config, result, args.output):
            return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"{exc}\n")
    print(f"decisions={len(result['matrix'])} discrepancies={len(result['diff'])} owner_questions={len(result['owner_questions'])}; static modeled authority only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
