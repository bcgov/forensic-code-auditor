"""Apply idempotent schema-aware changes to a canonical assessment report."""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path


def _index(items):
    result = {}
    for item in items:
        ident = item["id"]
        if ident in result:
            raise ValueError(f"duplicate source ID: {ident}")
        result[ident] = item
    return result


def _replace(items, additions, removed):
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


def apply_changes(report, changes):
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


def reconcile_file(report_path, changes_path, output_path):
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    changes = json.loads(Path(changes_path).read_text(encoding="utf-8"))
    updated = apply_changes(report, changes)
    Path(output_path).write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("changes", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() in {args.report.resolve(), args.changes.resolve()}:
        parser.error("output must be separate from report and change inputs")
    try:
        reconcile_file(args.report, args.changes, args.output)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
