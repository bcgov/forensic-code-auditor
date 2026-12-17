#!/usr/bin/env python3
"""Maintain and verify the three workspace records that guard delivery honesty.

Records (all inside WORKSPACE, never in the skill repo):
    - coverage-ledger.json: every planned unit has a disposition; declined or unreached work is visible.
    - handling.json: secret scan of the source copy; hits are masked and each needs a disposition.
    - intake.json ``independent_review``: performed or not_run; not_run caps assurance.

Key Input Dependencies:
    - WORKSPACE/intake.json, WORKSPACE/report.json (read only), source tree for scan-secrets

Usage:
    python3 scripts/audit_records.py ledger-init --workspace WORKSPACE --unit src/a.sql --unit surface:legacy_forms
    python3 scripts/audit_records.py ledger-set --workspace WORKSPACE --unit src/a.sql --disposition ANALYZED --reason "adjudicated F-1"
    python3 scripts/audit_records.py scan-secrets --workspace WORKSPACE --source-root WORKSPACE/source --classification internal
    python3 scripts/audit_records.py review-set --workspace WORKSPACE --status not_run --reason "single agent"
    python3 scripts/audit_records.py verify --workspace WORKSPACE

Index:
    _utc_now, ledger_init, ledger_set, scan_secrets, set_review, ledger_errors, handling_errors,
    review_errors, verify_workspace, _build_parser, main

Exit: 0 success, 1 verification failed, 2 invalid input.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

LEDGER = "coverage-ledger.json"
HANDLING = "handling.json"
INTAKE = "intake.json"
DISPOSITIONS = ("PENDING", "ANALYZED", "DECLINED_BY_MODEL", "NOT_REACHED", "EXCLUDED", "BLOCKED_TOOL")
CAPPING = ("DECLINED_BY_MODEL", "NOT_REACHED", "BLOCKED_TOOL")
HIT_DISPOSITIONS = ("UNREVIEWED", "FALSE_POSITIVE", "MASKED_AND_REPORTED", "ROTATION_RECOMMENDED")
REVIEW_STATUSES = ("performed", "not_run")
CLASSIFICATIONS = ("public", "synthetic", "sanitized", "internal", "confidential")
MAX_SCAN_BYTES = 2_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
# Patterns name a class of secret; the matched text is hashed, never stored.
SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("jdbc_password", re.compile(r"jdbc:[a-z0-9:]+[:/@][^\s;]*(?:password|pwd)=[^\s;&]+", re.I)),
    ("oracle_connect_string", re.compile(r"\b\w+/[^\s/@\"']{3,}@[\w.\-]+(?::\d+)?[/:]\w+", re.I)),
    ("password_assignment", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\b\s*[:=]\s*[\"']?[^\s\"'<>${}]{6,}")),
)


# Return the current UTC timestamp in ISO-8601 Z form.
def _utc_now() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 with a Z suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Read a JSON object from a workspace file, or None when it is absent.
def _load(path: Path) -> dict | None:
    """Load a JSON object, returning None when the file does not exist."""
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


# Write a workspace JSON file with a stable layout.
def _save(path: Path, data: dict) -> None:
    """Persist a record dictionary as indented UTF-8 JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


# Create or extend the coverage ledger with PENDING units.
def ledger_init(workspace: Path, units: list[str]) -> dict:
    """Add planned units to the coverage ledger without disturbing existing rows.

    Args:
        workspace (Path): Audit workspace root.
        units (list[str]): Unit identifiers (file path, ``surface:<name>``, ``component:<name>``).

    Returns:
        dict: The updated ledger.
    """
    ledger = _load(workspace / LEDGER) or {"schema_version": 1, "created_at": _utc_now(), "units": []}
    known = {row["unit"] for row in ledger["units"]}
    for unit in units:
        if unit not in known:
            ledger["units"].append({"unit": unit, "disposition": "PENDING", "reason": "", "evidence": ""})
            known.add(unit)
    ledger["updated_at"] = _utc_now()
    _save(workspace / LEDGER, ledger)
    return ledger


# Record the outcome for one ledger unit.
def ledger_set(
    workspace: Path,
    unit: str,
    disposition: str,
    reason: str,
    *,
    evidence: str = "",
    refusal_text: str | None = None,
) -> dict:
    """Set a unit's disposition, adding the unit when it was not planned.

    Args:
        workspace (Path): Audit workspace root.
        unit (str): Unit identifier.
        disposition (str): One of DISPOSITIONS.
        reason (str): Why; required for every disposition except ANALYZED.
        evidence (str): Workspace-relative path to the supporting record.
        refusal_text (str | None): Verbatim refusal text; only its SHA-256 is stored.

    Returns:
        dict: The updated ledger.

    Raises:
        ValueError: For an unknown disposition.
    """
    if disposition not in DISPOSITIONS:
        raise ValueError(f"disposition must be one of {DISPOSITIONS}")
    ledger = _load(workspace / LEDGER) or {"schema_version": 1, "created_at": _utc_now(), "units": []}
    row = next((r for r in ledger["units"] if r["unit"] == unit), None)
    if row is None:
        row = {"unit": unit}
        ledger["units"].append(row)
    row.update({"disposition": disposition, "reason": reason, "evidence": evidence, "recorded_at": _utc_now()})
    if refusal_text:
        row["refusal_sha256"] = hashlib.sha256(refusal_text.encode("utf-8")).hexdigest()
    ledger["updated_at"] = _utc_now()
    _save(workspace / LEDGER, ledger)
    return ledger


# Scan a source tree for secret-shaped text and record masked hits.
def scan_secrets(workspace: Path, source_root: Path, classification: str) -> tuple[int, int]:
    """Search ``source_root`` for credential patterns and write ``handling.json`` with masked hits.

    The matched text is never stored: each hit keeps the path, line, class and a short hash.

    Args:
        workspace (Path): Audit workspace root.
        source_root (Path): Source copy to scan.
        classification (str): Intake classification, recorded with the result.

    Returns:
        tuple[int, int]: Files scanned and hit count. The masked hits live in ``handling.json``; existing
        hit dispositions are preserved on a rescan. Counts only are returned so callers cannot log hit data.
    """
    if classification not in CLASSIFICATIONS:
        raise ValueError(f"classification must be one of {CLASSIFICATIONS}")
    previous = {
        (h["path"], h["line"], h["type"], h["hash"]): h.get("disposition", "UNREVIEWED")
        for h in (_load(workspace / HANDLING) or {}).get("hits", [])
    }
    root = source_root.resolve()
    hits: list[dict] = []
    files = skipped = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.stat().st_size > MAX_SCAN_BYTES:
            skipped += 1
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
        except (UnicodeDecodeError, OSError):
            skipped += 1
            continue
        files += 1
        for number, line in enumerate(lines, start=1):
            for kind, pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:12]
                    rel = path.relative_to(root).as_posix()
                    hits.append({
                        "path": rel, "line": number, "type": kind, "hash": digest,
                        "disposition": previous.get((rel, number, kind, digest), "UNREVIEWED"),
                    })
                    break
    record = {
        "schema_version": 1,
        "scanned_at": _utc_now(),
        "scanner": "audit_records.py builtin patterns",
        "scanner_version": "1",
        "classification": classification,
        "files_scanned": files,
        "files_skipped": skipped,
        "exit_code": 1 if hits else 0,
        "hits": hits,
        "note": "Pattern scan only; run a dedicated secret scanner when one is installed and record its version.",
    }
    _save(workspace / HANDLING, record)
    return files, len(hits)


# Record whether an independent review ran.
def set_review(workspace: Path, status: str, reason: str = "", reviewer: str = "") -> dict:
    """Write ``independent_review`` into ``intake.json``.

    Args:
        workspace (Path): Audit workspace root.
        status (str): ``performed`` or ``not_run``.
        reason (str): Required when not_run; the scope reviewed when performed.
        reviewer (str): Reviewer identity or role when performed.

    Returns:
        dict: The updated intake.

    Raises:
        ValueError: For an unknown status or a missing reason.
    """
    if status not in REVIEW_STATUSES:
        raise ValueError(f"status must be one of {REVIEW_STATUSES}")
    if not reason.strip():
        raise ValueError("a reason (not_run) or reviewed scope (performed) is required")
    if status == "performed" and not reviewer.strip():
        raise ValueError("a performed review needs the reviewer identity or role")
    intake = _load(workspace / INTAKE) or {"intake_version": 1}
    intake["independent_review"] = {"status": status, "reason": reason, "reviewer": reviewer, "recorded_at": _utc_now()}
    _save(workspace / INTAKE, intake)
    return intake


# Read a string value from an assurance or conclusion field that may be a string or an object.
def _label(value: object) -> str:
    """Return the verdict label of a report ``assurance``/``conclusion`` field."""
    if isinstance(value, dict):
        value = value.get("level") or value.get("value") or value.get("status") or ""
    return str(value or "")


# List ledger problems, including the assurance cap they imply.
def ledger_errors(workspace: Path) -> list[str]:
    """Check that the ledger exists, has no PENDING rows and caps assurance when work was declined."""
    ledger = _load(workspace / LEDGER)
    if ledger is None:
        return [f"{LEDGER}: missing; record a disposition for every planned unit (protocol section 7)"]
    errors: list[str] = []
    rows = ledger.get("units", [])
    if not rows:
        errors.append(f"{LEDGER}: no units recorded")
    for row in rows:
        unit, disposition = row.get("unit", "<unnamed>"), row.get("disposition")
        if disposition not in DISPOSITIONS or disposition == "PENDING":
            errors.append(f"{LEDGER}: {unit} has no final disposition ({disposition})")
        elif disposition != "ANALYZED" and not str(row.get("reason") or "").strip():
            errors.append(f"{LEDGER}: {unit} {disposition} needs a reason")
        if disposition == "DECLINED_BY_MODEL" and not row.get("refusal_sha256"):
            errors.append(f"{LEDGER}: {unit} DECLINED_BY_MODEL needs the refusal text hash (ledger-set --refusal-text)")
    capped = any(r.get("disposition") in CAPPING for r in rows)
    report = _load(workspace / "report.json")
    if capped and report is not None:
        if _label(report.get("assurance")) == "VERIFIED_SCOPE" or _label(report.get("conclusion")) == "NO_FINDINGS_IN_VERIFIED_SCOPE":
            errors.append("report.json: declined, unreached or blocked units forbid VERIFIED_SCOPE and NO_FINDINGS_IN_VERIFIED_SCOPE")
    return errors


# List handling-record problems.
def handling_errors(workspace: Path) -> list[str]:
    """Check that the secret scan ran and every hit has a recorded disposition."""
    record = _load(workspace / HANDLING)
    if record is None:
        return [f"{HANDLING}: missing; run scan-secrets before staging source or building payloads (protocol section 8)"]
    errors: list[str] = []
    if record.get("classification") not in CLASSIFICATIONS:
        errors.append(f"{HANDLING}: classification missing or invalid")
    for hit in record.get("hits", []):
        if hit.get("disposition") not in HIT_DISPOSITIONS or hit.get("disposition") == "UNREVIEWED":
            errors.append(f"{HANDLING}: {hit.get('path')}:{hit.get('line')} {hit.get('type')} is UNREVIEWED")
    return errors


# List independent-review problems.
def review_errors(workspace: Path) -> list[str]:
    """Check the independent-review record and the assurance cap for not_run."""
    review = (_load(workspace / INTAKE) or {}).get("independent_review")
    if not isinstance(review, dict) or review.get("status") not in REVIEW_STATUSES:
        return [f"{INTAKE}: independent_review missing; record performed or not_run (protocol section 9)"]
    errors: list[str] = []
    if not str(review.get("reason") or "").strip():
        errors.append(f"{INTAKE}: independent_review needs a reason or reviewed scope")
    report = _load(workspace / "report.json")
    if review.get("status") == "not_run" and report is not None and _label(report.get("assurance")) == "VERIFIED_SCOPE":
        errors.append("report.json: VERIFIED_SCOPE requires an independent review (independent_review is not_run)")
    return errors


# Run every record check for a workspace.
def verify_workspace(workspace: Path) -> list[str]:
    """Return all coverage-ledger, handling and independent-review errors for ``workspace``."""
    return ledger_errors(workspace) + handling_errors(workspace) + review_errors(workspace)


# Build the CLI parser.
def _build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for audit_records."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ledger-init", help="Add planned units as PENDING")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--unit", action="append", required=True)

    p = sub.add_parser("ledger-set", help="Record a unit's disposition")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--unit", required=True)
    p.add_argument("--disposition", choices=DISPOSITIONS, required=True)
    p.add_argument("--reason", default="")
    p.add_argument("--evidence", default="")
    p.add_argument("--refusal-text", default=None, help="Verbatim refusal; only its SHA-256 is stored")

    p = sub.add_parser("scan-secrets", help="Pattern-scan the source copy and write handling.json with masked hits")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--source-root", type=Path, required=True)
    p.add_argument("--classification", choices=CLASSIFICATIONS, required=True)

    p = sub.add_parser("hit-set", help="Record the disposition of one handling hit")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--path", required=True)
    p.add_argument("--line", type=int, required=True)
    p.add_argument("--disposition", choices=HIT_DISPOSITIONS, required=True)

    p = sub.add_parser("review-set", help="Record the independent-review outcome in intake.json")
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument("--status", choices=REVIEW_STATUSES, required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--reviewer", default="")

    p = sub.add_parser("verify", help="Fail unless the ledger, handling record and review record are complete")
    p.add_argument("--workspace", type=Path, required=True)
    return parser


# CLI entrypoint.
def main(argv: list[str] | None = None) -> int:
    """Run the audit_records CLI.

    Args:
        argv (list[str] | None): Optional argument list for testing.

    Returns:
        int: 0 on success, 1 when verification fails, 2 for invalid input.
    """
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "ledger-init":
            ledger = ledger_init(args.workspace, args.unit)
            print(f"Ledger has {len(ledger['units'])} units.")
        elif args.command == "ledger-set":
            ledger_set(args.workspace, args.unit, args.disposition, args.reason, evidence=args.evidence, refusal_text=args.refusal_text)
            print(f"{args.unit} -> {args.disposition}.")
        elif args.command == "scan-secrets":
            files_scanned, hit_count = scan_secrets(args.workspace, args.source_root, args.classification)
            print(f"Scanned {files_scanned} files; {hit_count} masked hit(s) recorded in {HANDLING}.")
        elif args.command == "hit-set":
            record = _load(args.workspace / HANDLING)
            if record is None:
                raise ValueError(f"{HANDLING} missing; run scan-secrets first")
            changed = 0
            for hit in record["hits"]:
                if hit["path"] == args.path and hit["line"] == args.line:
                    hit["disposition"] = args.disposition
                    changed += 1
            if not changed:
                raise ValueError("no matching hit")
            _save(args.workspace / HANDLING, record)
            print(f"Updated {changed} hit(s).")
        elif args.command == "review-set":
            set_review(args.workspace, args.status, args.reason, args.reviewer)
            print(f"independent_review -> {args.status}.")
        else:
            errors = verify_workspace(args.workspace)
            for err in errors:
                print(err)
            print("RECORDS COMPLETE" if not errors else f"RECORDS INCOMPLETE ({len(errors)} issue(s))")
            return 0 if not errors else 1
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
