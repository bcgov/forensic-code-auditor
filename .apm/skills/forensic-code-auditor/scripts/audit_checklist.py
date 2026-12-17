#!/usr/bin/env python3
"""Create, update, and verify workspace-local audit completeness checklists.

Key Input Dependencies:
    - WORKSPACE/audit-checklist.json (created at audit start, verified at audit end)
    - scripts/exclusion_review.py (shared exclusion and evidence checks)
    - assets/templates/audit-checklist.example.json (canonical checklist structure)

Usage:
    python3 scripts/audit_checklist.py init --checklist WORKSPACE/audit-checklist.json --target REPO
    python3 scripts/audit_checklist.py update --checklist WORKSPACE/audit-checklist.json --section scanners --item platform_advisories --status COMPLETED --evidence platform-advisories.json
    python3 scripts/audit_checklist.py verify --checklist WORKSPACE/audit-checklist.json --workspace WORKSPACE

Index:
    _utc_now, init_checklist, update_item, _verify_evidence_path,
    _entry_errors, _advisory_inventory_errors, verify_checklist, _build_parser, main
"""

import argparse
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

from exclusion_review import review_workspace

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_PATH = ROOT / "assets" / "templates" / "audit-checklist.example.json"
VALID_STATUSES = ("PENDING", "IN_PROGRESS", "COMPLETED", "NOT_APPLICABLE", "NOT_SELECTED", "BLOCKED")
TERMINAL_STATUSES = {"COMPLETED", "NOT_APPLICABLE", "NOT_SELECTED", "BLOCKED"}
MANDATORY_COMPLETED_SECTIONS = {"intake_and_discovery", "verification_gates"}
SECTIONS = ("intake_and_discovery", "scanners", "surfaces", "personas", "verification_gates")


# Return current UTC timestamp in ISO-8601 Z format.
def _utc_now() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 with Z suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Initialize a new WORKSPACE/audit-checklist.json from the canonical template.
def init_checklist(
    checklist_path: Path,
    target: str,
    *,
    personas: list[str] | None = None,
) -> dict[str, Any]:
    """Create a fresh audit-checklist.json in the external audit workspace.

    Args:
        checklist_path (Path): Destination path inside WORKSPACE.
        target (str): Audited application, repository, or runtime name.
        personas (list[str] | None): Optional additional personas selected for this run.

    Returns:
        dict[str, Any]: Initialized checklist dictionary.
    """
    data = copy.deepcopy(json.loads(TEMPLATE_PATH.read_text(encoding="utf-8")))
    now = _utc_now()
    data["target"] = target
    data["created_at"] = now
    data["updated_at"] = now
    for persona in personas or []:
        if persona in data["personas"]:
            data["personas"][persona]["status"] = "PENDING"
    checklist_path.parent.mkdir(parents=True, exist_ok=True)
    checklist_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


# Update one check item's status, evidence reference, and notes.
def update_item(
    checklist_path: Path,
    section: str,
    item: str,
    status: str,
    *,
    evidence: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    """Update a checklist entry in WORKSPACE/audit-checklist.json.

    Args:
        checklist_path (Path): Path to WORKSPACE/audit-checklist.json.
        section (str): Top-level checklist section name.
        item (str): Item key within the section.
        status (str): New status from VALID_STATUSES.
        evidence (str | None): Optional evidence file path or locator note.
        notes (str | None): Optional explanation or blocker note.

    Returns:
        dict[str, Any]: Updated checklist dictionary.

    Raises:
        ValueError: If section, item, or status is invalid.
    """
    if section not in SECTIONS:
        raise ValueError(f"unknown checklist section: {section}")
    if status not in VALID_STATUSES:
        raise ValueError(f"invalid status: {status}")
    data = json.loads(checklist_path.read_text(encoding="utf-8"))
    if item not in data.get(section, {}):
        raise ValueError(f"unknown item '{item}' in section '{section}'")
    entry = data[section][item]
    entry["status"] = status
    if evidence is not None:
        entry["evidence"] = evidence
    if notes is not None:
        entry["notes"] = notes
    data["updated_at"] = _utc_now()
    checklist_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


# Verify that a completed item's evidence path resolves inside workspace.
def _verify_evidence_path(evidence: str, workspace: Path, label: str, errors: list[str]) -> None:
    """Check that an evidence file path exists inside the given workspace directory.

    Args:
        evidence (str): Relative evidence path string.
        workspace (Path): Resolved WORKSPACE root directory.
        label (str): Checklist item identifier for error reporting.
        errors (list[str]): Error accumulator list.
    """
    ws_resolved = workspace.resolve()
    target = (ws_resolved / evidence).resolve()
    if not target.is_relative_to(ws_resolved) or not target.exists():
        errors.append(f"{label}: evidence path missing or outside workspace: {evidence}")


def _entry_errors(section: str, item: str, entry: Any, workspace: Path | None) -> list[str]:
    """Validate an individual gate's terminal status, rationale, and evidence."""
    label = f"{section}.{item}"
    status = entry.get("status", "PENDING") if isinstance(entry, dict) else "INVALID"
    if status not in TERMINAL_STATUSES:
        return [f"{label}: still {status}"]
    if section in MANDATORY_COMPLETED_SECTIONS and status != "COMPLETED":
        return [f"{label}: mandatory gate must be COMPLETED (got {status})"]
    evidence = str(entry.get("evidence") or "").strip()
    if status == "COMPLETED":
        if not evidence:
            return [f"{label}: COMPLETED requires evidence"]
        if workspace is not None:
            errors: list[str] = []
            _verify_evidence_path(evidence, workspace, label, errors)
            return errors
    if status in ("BLOCKED", "NOT_APPLICABLE") and not str(entry.get("notes") or "").strip():
        return [f"{label}: {status} requires notes explaining the reason"]
    return []


# Fail delivery when a declared system's CVE enumeration or version adjudication is incomplete.
def _advisory_inventory_errors(workspace: Path) -> list[str]:
    """Run platform_advisories.verify_inventory over declared (role-bearing) components, if any."""
    path = workspace / "platform-advisories.json"
    if not path.exists():
        return []
    import platform_advisories

    inventory = platform_advisories.load_inventory(path)
    return [f"platform-advisories: {err}" for err in platform_advisories.verify_inventory(inventory, declared_only=True)]


# Verify that all template sections/items exist, mandatory gates passed, and states are valid.
def verify_checklist(checklist_path: Path, *, workspace: Path | None = None) -> list[str]:
    """Audit WORKSPACE/audit-checklist.json for completeness, mandatory gates, and evidence.

    Args:
        checklist_path (Path): Path to WORKSPACE/audit-checklist.json.
        workspace (Path | None): Optional WORKSPACE root to verify evidence file existence.

    Returns:
        list[str]: List of completeness errors (empty when all checks are resolved).
    """
    template = json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))
    data = json.loads(checklist_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for section in SECTIONS:
        sec_data = data.get(section)
        if not isinstance(sec_data, dict):
            errors.append(f"{section}: missing checklist section")
            continue
        for req_item in template[section]:
            if req_item not in sec_data:
                errors.append(f"{section}.{req_item}: missing required checklist item")
        for item, entry in sec_data.items():
            errors.extend(_entry_errors(section, item, entry, workspace))
    analyst = data.get("personas", {}).get("forensic-systems-analyst", {})
    if not isinstance(analyst, dict) or analyst.get("status") != "COMPLETED":
        errors.append("personas.forensic-systems-analyst: required adjudicator must be COMPLETED")
    errors.extend(review_workspace(data, workspace or checklist_path.parent))
    errors.extend(_advisory_inventory_errors(workspace or checklist_path.parent))
    if workspace is not None:  # delivery check: the ledger, secret scan and review records must exist
        import audit_records

        errors.extend(audit_records.verify_workspace(workspace))
    return errors


# Construct CLI parser for init, update, and verify subcommands.
def _build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for audit_checklist.

    Returns:
        argparse.ArgumentParser: Configured parser.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create WORKSPACE/audit-checklist.json at audit start")
    p_init.add_argument("--checklist", type=Path, required=True)
    p_init.add_argument("--target", required=True)
    p_init.add_argument("--persona", action="append", default=[])

    p_upd = sub.add_parser("update", help="Record completion, N/A, or blocker for a checklist item")
    p_upd.add_argument("--checklist", type=Path, required=True)
    p_upd.add_argument("--section", choices=SECTIONS, required=True)
    p_upd.add_argument("--item", required=True)
    p_upd.add_argument("--status", choices=VALID_STATUSES, required=True)
    p_upd.add_argument("--evidence", default=None)
    p_upd.add_argument("--notes", default=None)

    p_ver = sub.add_parser("verify", help="Verify all checks reached a terminal state at audit end")
    p_ver.add_argument("--checklist", type=Path, required=True)
    p_ver.add_argument("--workspace", type=Path, default=None, help="Verify COMPLETED evidence paths exist inside WORKSPACE")
    return parser


# CLI entrypoint for audit checklist lifecycle management.
def main(argv: list[str] | None = None) -> int:
    """Run the audit_checklist CLI.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: 0 on success/complete, 1 on verify failure.
    """
    args = _build_parser().parse_args(argv)
    if args.command == "init":
        init_checklist(args.checklist, args.target, personas=args.persona)
        print(f"Initialized {args.checklist} for {args.target}.")
        return 0
    if args.command == "update":
        update_item(args.checklist, args.section, args.item, args.status, evidence=args.evidence, notes=args.notes)
        print(f"Updated {args.section}.{args.item} -> {args.status}.")
        return 0
    if args.command == "verify":
        errors = verify_checklist(args.checklist, workspace=args.workspace)
        for err in errors:
            print(err)
        print("CHECKLIST COMPLETE" if not errors else f"CHECKLIST INCOMPLETE ({len(errors)} issue(s))")
        return 0 if not errors else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
