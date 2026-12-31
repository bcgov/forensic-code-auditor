#!/usr/bin/env python3
"""Purpose: Apply idempotent schema-aware changes to a canonical assessment report.

Key Input Dependencies:
    - Canonical report JSON file (positional report argument)
    - Schema-v1 reconciliation change file (positional changes argument, e.g. assets/templates/report-reconciliation.example.json)
    - Output path (--output, must differ from inputs)

Usage:
    python3 scripts/reconcile_report.py WORKSPACE/report.json changes.json --output WORKSPACE/report.reconciled.json

Index:
    _index, _replace, apply_changes, reconcile_file, main
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


# Index items by 'id', rejecting duplicate IDs.
def _index(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Build an ID-keyed mapping from report items, rejecting duplicates.

    Args:
        items (list[dict[str, Any]]): List of finding or operation dictionaries.

    Returns:
        dict[str, dict[str, Any]]: Mapping from item ID to item dictionary.

    Raises:
        ValueError: If duplicate IDs exist in items.
    """
    result: dict[str, dict[str, Any]] = {}
    for item in items:
        ident = item["id"]
        if ident in result:
            raise ValueError(f"duplicate source ID: {ident}")
        result[ident] = item
    return result


# Apply upserts and removals deterministically while preserving existing order.
def _replace(
    items: list[dict[str, Any]],
    additions: list[dict[str, Any]],
    removed: list[str],
) -> list[dict[str, Any]]:
    """Upsert and remove items by ID while preserving existing ordering.

    Args:
        items (list[dict[str, Any]]): Original items list.
        additions (list[dict[str, Any]]): Items to insert or replace.
        removed (list[str]): Item IDs to delete.

    Returns:
        list[dict[str, Any]]: Updated items list.

    Raises:
        ValueError: If additions contain duplicate IDs.
    """
    if len({item["id"] for item in additions}) != len(additions):
        raise ValueError("duplicate finding ID in change file")
    indexed = _index(items)
    for ident in removed:
        indexed.pop(ident, None)
    for item in additions:
        indexed[item["id"]] = item
    order = [item["id"] for item in items if item["id"] not in removed]
    for item in additions:
        if item["id"] not in order:
            order.append(item["id"])
    return [indexed[ident] for ident in order if ident in indexed]


# Apply schema-v1 report, finding, operation, and scope updates idempotently.
def apply_changes(report: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """Return a new report dictionary with schema-v1 reconciliation changes applied.

    Args:
        report (dict[str, Any]): Source report dictionary.
        changes (dict[str, Any]): Reconciliation change payload.

    Returns:
        dict[str, Any]: Updated deep-copied report dictionary.

    Raises:
        ValueError: On unsupported schema_version, invalid report patch, or unknown scope categories.
    """
    if changes.get("schema_version") != 1:
        raise ValueError("unsupported reconciliation schema_version")
    updated = copy.deepcopy(report)
    if "report" in changes:
        if not isinstance(changes["report"], dict):
            raise ValueError("report changes must be an object")
        updated.update(copy.deepcopy(changes["report"]))

    updated["findings"] = _replace(
        updated.get("findings", []),
        copy.deepcopy(changes.get("upsert_findings", [])),
        changes.get("remove_finding_ids", []),
    )
    updated["operations"] = _replace(
        updated.get("operations", []),
        copy.deepcopy(changes.get("upsert_operations", [])),
        changes.get("remove_operation_ids", []),
    )

    scope = changes.get("scope_operation_ids", {})
    categories = {
        category["category"]: category for category in updated.get("scope", {}).get("categories", [])
    }
    unknown = sorted(set(scope) - set(categories))
    if unknown:
        raise ValueError(f"unknown scope category: {', '.join(unknown)}")
    for category, ids in scope.items():
        if len(ids) != len(set(ids)):
            raise ValueError(f"duplicate scope operation ID in {category}")
        categories[category]["operation_ids"] = list(ids)
    return updated


# Load report and changes files, apply reconciliation, and write output JSON.
def reconcile_file(report_path: str | Path, changes_path: str | Path, output_path: str | Path) -> dict[str, Any]:
    """Reconcile a report JSON file with a changes JSON file and write output.

    Args:
        report_path (str | Path): Input report JSON path.
        changes_path (str | Path): Input changes JSON path.
        output_path (str | Path): Destination reconciled report JSON path.

    Returns:
        dict[str, Any]: Reconciled report dictionary.
    """
    destination = Path(output_path)
    for source in (Path(report_path), Path(changes_path)):
        if destination.resolve() == source.resolve() or (destination.exists() and destination.samefile(source)):
            raise ValueError("output must be separate from report and change inputs")
    raw = Path(report_path).read_bytes()
    report = json.loads(raw)
    changes = json.loads(Path(changes_path).read_text(encoding="utf-8"))
    if "base_report_sha256" in changes:
        if changes["base_report_sha256"] != hashlib.sha256(raw).hexdigest():
            raise ValueError("Stale report revision")
        if report.get("schema_version") != 2:
            raise ValueError("Verification updates require report v2")
    updated = apply_changes(report, changes)
    if report.get("schema_version") == 2 or updated.get("schema_version") == 2:
        scripts_dir = str(Path(__file__).resolve().parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        from validate_report import validate
        errors = validate(updated, evidence_root=Path(report_path).resolve().parent)
        if errors:
            raise ValueError("Invalid revised report: " + "; ".join(errors))
    Path(output_path).write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return updated


# CLI entrypoint for report reconciliation.
def main() -> None:
    """Parse reconciliation arguments and write updated report JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("changes", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        reconcile_file(args.report, args.changes, args.output)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
