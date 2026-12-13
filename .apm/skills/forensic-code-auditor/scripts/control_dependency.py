#!/usr/bin/env python3
"""Model single-control compromise against declared trust edges; no live probing.

Key Input Dependencies:
    - Control graph JSON file (positional graph argument, e.g. assets/templates/control-graph.json)
    - Output JSON path (--output)

Usage:
    python3 scripts/control_dependency.py assets/templates/control-graph.json --output WORKSPACE/control-outcomes.json

Index:
    _validate_graph, _reachable_paths, _assess_target, analyze, main
"""

import argparse
import json
from pathlib import Path

INDEPENDENT_POLICY_BASES = ("owner_signed", "regulation", "requirement_doc", "contract")


# Validate graph nodes, edges, origin, and control uniqueness.
def _validate_graph(graph: dict) -> dict[str, dict]:
    """Validate control graph structure and return node lookup mapping.

    Args:
        graph (dict): Parsed control graph dictionary.

    Returns:
        dict[str, dict]: Mapping from node ID to node dictionary.

    Raises:
        ValueError: If nodes, origin, edges, or control IDs are invalid.
    """
    nodes = {n["id"]: n for n in graph["nodes"]}
    if len(nodes) != len(graph["nodes"]) or graph["origin"] not in nodes:
        raise ValueError("invalid control nodes/origin")
    if any(e["from"] not in nodes or e["to"] not in nodes for e in graph["edges"]):
        raise ValueError("dangling control edge")
    ids = [c["id"] for c in graph["controls"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate control")
    return nodes


# Compute shortest-step reachable paths from origin under a capability set.
def _reachable_paths(origin: str, edges: list[dict], capabilities: set[str]) -> dict[str, list[str]]:
    """Compute reachable node paths given declared edges and active capabilities.

    Args:
        origin (str): Starting node ID.
        edges (list[dict]): Declared directed trust edges.
        capabilities (set[str]): Active capability tokens.

    Returns:
        dict[str, list[str]]: Mapping from reachable node ID to path from origin.
    """
    paths: dict[str, list[str]] = {origin: [origin]}
    changed = True
    while changed:
        changed = False
        for edge in edges:
            if edge["from"] in paths and edge["to"] not in paths and set(edge["requires"]).issubset(capabilities):
                paths[edge["to"]] = paths[edge["from"]] + [edge["to"]]
                changed = True
    return paths


# Classify one reachable operation node against optional independent policy.
def _assess_target(target: str, path: list[str], node: dict, failed: dict | None, graph: dict) -> dict:
    """Build a conditional outcome record for one reachable operation node.

    Args:
        target (str): Target node ID.
        path (list[str]): Node IDs along the modeled path.
        node (dict): Target node metadata.
        failed (dict | None): Compromised control dict or None for baseline.
        graph (dict): Full control graph dictionary.

    Returns:
        dict: Conditional modeled outcome dictionary.
    """
    policy = graph.get("policy")
    independent = bool(policy and policy.get("basis_class") in INDEPENDENT_POLICY_BASES and policy.get("source_ref"))
    if independent:
        assessment = "MODELED_ALLOWED" if target in policy["allowed_nodes"] else "MODEL_POLICY_DISCREPANCY"
    else:
        assessment = "NON LIQUET"
    return {
        "compromised": failed["id"] if failed else None,
        "operation": node["operation"],
        "scope": node.get("scope"),
        "path": path,
        "assessment": assessment,
        "verification": "STATIC_MODEL_ONLY",
        "source_ref": graph.get("source_ref"),
        "limitations": ["Declared edge/capability model; reachability and credential strength not dynamically tested"],
    }


# Evaluate baseline and single-control failure reachability over a control graph.
def analyze(graph: dict) -> list[dict]:
    """Model baseline and single-control compromise reachability on a control graph.

    Args:
        graph (dict): Parsed control graph JSON structure.

    Returns:
        list[dict]: Conditional outcome records for reachable operation nodes.
    """
    nodes = _validate_graph(graph)
    results: list[dict] = []
    baseline = set(graph.get("baseline_capabilities", []))
    for failed in [None, *graph["controls"]]:
        capabilities = baseline | set(failed.get("grants_on_compromise", []) if failed else [])
        paths = _reachable_paths(graph["origin"], graph["edges"], capabilities)
        for target, path in paths.items():
            if nodes[target].get("operation"):
                results.append(_assess_target(target, path, nodes[target], failed, graph))
    return results


# CLI entrypoint for control-dependency graph modeling.
def main() -> None:
    """Load a control graph, run reachability analysis, and write results JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("graph", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = analyze(json.loads(args.graph.read_text()))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"{exc}\n")
    print(f"Modeled conditional outcomes: {len(result)}")


if __name__ == "__main__":
    main()
