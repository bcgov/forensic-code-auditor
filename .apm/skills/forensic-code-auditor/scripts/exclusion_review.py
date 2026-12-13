"""Check evidence provenance and reconcile exclusion decisions at audit closeout.

Dependencies:
    Canonical workspace artifacts, checklist gates, and evidence.resolve.
Usage:
    Called by audit_checklist, validate_report, and validate_assessment.
Index:
    independent_ref, refutation_errors, deployment_errors, _local_file, _records,
    _review_text, _decision, _prior_errors, _outcome_ids, _shared_ids, _reconcile,
    _inventory_errors, _review_exclusions, review_workspace.
"""

from collections import defaultdict
import json
from pathlib import Path
import re
from typing import Any

from evidence import resolve

INDEPENDENT = {"source_code", "deployed_artifact", "runtime_observation"}
EXCLUDED = {"NOT APPLICABLE", "ADVISORY-NOT-APPLICABLE"}
ARTIFACTS = ("report.json", "platform-advisories.json", "assessment.json")


def independent_ref(ref: Any, workspace: Path | None) -> bool:
    """Check declared first-hand provenance and resolve the locator when on disk."""
    if not isinstance(ref, dict) or ref.get("source_kind") not in INDEPENDENT:
        return False
    if not isinstance(ref.get("path"), str) or not re.fullmatch("[0-9a-f]{64}", str(ref.get("sha256", ""))):
        return False
    if workspace is not None:
        try:
            resolve(ref, workspace)
        except (KeyError, OSError, ValueError, TypeError):
            return False
    return True


def refutation_errors(finding: dict[str, Any], workspace: Path) -> list[str]:
    """Require a resolvable first-hand source among the finding's proof or location."""
    proof = finding.get("proof", [])
    if proof and any(independent_ref(ref, workspace) for ref in [*proof, finding.get("location")]):
        return []
    return [f"{finding.get('id')}: REFUTED requires independent proof or location with source_kind"]


def deployment_errors(entry: dict[str, Any], workspace: Path | None = None) -> list[str]:
    """Require an account of the deployed version backed by first-hand evidence."""
    if entry.get("applicability") not in EXCLUDED:
        return []
    if str(entry.get("deployed_version_evidence") or "").strip() and independent_ref(entry.get("deployment_ref"), workspace):
        return []
    return [f"{entry.get('advisory_id')}: exclusion requires deployed_version_evidence and independent deployment_ref"]


def _local_file(workspace: Path, raw: str) -> Path:
    """Return a regular workspace file, rejecting missing files and escapes."""
    path = (workspace / raw).resolve()
    if not path.is_relative_to(workspace.resolve()) or not path.is_file():
        raise ValueError(f"missing or outside workspace: {raw}")
    return path


def _records(document: dict[str, Any], key: str) -> list[dict[str, Any]]:
    """Read a collection of JSON objects and reject malformed collections."""
    rows = document.get(key, [])
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"{key}: expected a list of records")
    return rows


def _review_text(gate: dict[str, Any], workspace: Path) -> str:
    """Read analyst notes or a dedicated review file, excluding self-citations."""
    notes = str(gate.get("notes", ""))
    raw = gate.get("evidence")
    if raw:
        path = _local_file(workspace, raw)
        if path not in {(workspace / name).resolve() for name in ARTIFACTS}:
            notes += "\n" + path.read_text(encoding="utf-8")
    return notes


def _decision(
    gate: dict[str, Any], ident: str, component: str, text: str, shared_id: bool,
) -> tuple[str, Any]:
    """Find the analyst rationale for this ID, qualifying shared IDs by component."""
    for row in _records(gate, "exclusion_decisions"):
        if row.get("id") != ident:
            continue
        if row.get("component", "" if shared_id else component) == component:
            return str(row.get("disposition") or "").strip(), row.get("deployment_ref")
    pattern = rf"(?<![\w-]){re.escape(ident)}(?![\w-])"
    lines = []
    for line in text.splitlines():
        if shared_id and component.casefold() not in line.casefold():
            continue
        if re.search(pattern, line) and re.sub(pattern, "", line).strip(" :-"):
            lines.append(line)
    return "\n".join(lines), None


def _prior_errors(
    prior: dict[str, Any], leads: list[dict[str, Any]], carried: set[str], workspace: Path,
) -> list[str]:
    """Account for experiment files and check every recorded lead has an outcome."""
    errors = []
    inventoried = set()
    for lead in leads:
        inventoried.add(_local_file(workspace, lead["evidence"]))
        if lead["id"] not in carried:
            errors.append(f"{lead['id']}: prior evidence lead missing from adjudicated records")
    for item in _records(prior, "no_lead"):
        if str(item.get("reason") or "").strip():
            inventoried.add(_local_file(workspace, item["evidence"]))
    for folder in ("experiments", "prior-analysis"):
        for path in (workspace / folder).rglob("*"):
            if path.is_file() and path.name != ".DS_Store" and path.resolve() not in inventoried:
                errors.append(f"{path.relative_to(workspace)}: prior evidence missing from inventory")
    return errors


def _outcome_ids(findings: list[dict[str, Any]], advisories: list[dict[str, Any]]) -> set[str]:
    """Index final finding and advisory IDs with recognized adjudication states."""
    statuses = {"NON LIQUET", "SUSPECTED", "CONFIRMED", "REFUTED"}
    applicability = EXCLUDED | {"POTENTIAL - VERSION UNVERIFIED", "CONFIRMED PRESENT",
                                "ADVISORY-APPLICABLE", "UNKNOWN-VERSION"}
    carried = {row["id"] for row in findings if row.get("evidence_status") in statuses}
    carried.update(row["advisory_id"] for row in advisories if row.get("applicability") in applicability)
    return carried


def _shared_ids(advisories: list[dict[str, Any]]) -> set[str]:
    """Identify advisory IDs that need a separate decision for each component."""
    components: dict[str, set[str]] = defaultdict(set)
    for row in advisories:
        components[row["advisory_id"]].add(row.get("component", ""))
    return {ident for ident, names in components.items() if len(names) > 1}


def _reconcile(checklist: dict[str, Any], documents: list[dict[str, Any]], workspace: Path) -> list[str]:
    """Compare enumerated exclusions and inventoried prior leads to adjudicated records."""
    report, inventory, assessment = documents
    gate = checklist.get("verification_gates", {}).get("exclusion_decisions_reviewed", {})
    prior = checklist.get("intake_and_discovery", {}).get("prior_evidence_inventoried", {})
    leads = _records(prior, "leads")
    findings = _records(report, "findings")
    cards = [card for section in _records(assessment, "sections") if section.get("purpose") == "known_vulnerabilities"
             for card in _records(section, "entries")]
    advisories = _records(inventory, "advisories")
    excluded = [row for row in findings if row.get("evidence_status") == "REFUTED"]
    excluded += [row for row in advisories + cards if row.get("applicability") in EXCLUDED]
    outcomes = cards if (workspace / "assessment.json").exists() else advisories
    carried = _outcome_ids(findings, outcomes)
    errors = _prior_errors(prior, leads, carried, workspace)
    if excluded:
        shared_ids = _shared_ids(advisories + cards)
        errors.extend(_review_exclusions(excluded, gate, leads, cards, workspace, shared_ids))
    return errors


def _inventory_errors(
    row: dict[str, Any], ref: Any, cards: list[dict[str, Any]], workspace: Path,
) -> list[str]:
    """Accept evidence from the same advisory and component across closeout artifacts."""
    ident, component = row["advisory_id"], row.get("component", "")
    matching = [card for card in cards if (card.get("advisory_id"), card.get("component")) == (ident, component)]
    refs = [ref, row.get("deployment_ref"), *(card.get("deployment_ref") for card in matching)]
    if any(independent_ref(candidate, workspace) for candidate in refs):
        return []
    return [f"{ident}: excluded component {component} requires independent deployment evidence"]


def _review_exclusions(
    excluded: list[dict[str, Any]], gate: dict[str, Any], leads: list[dict[str, Any]],
    cards: list[dict[str, Any]], workspace: Path, shared_ids: set[str],
) -> list[str]:
    """Check each excluded record against its review and prior experiment locators."""
    text = _review_text(gate, workspace)
    errors = []
    for row in excluded:
        finding = row.get("evidence_status") == "REFUTED" and "id" in row
        ident = row["id"] if finding else row["advisory_id"]
        component = row.get("component", "")
        rationale, ref = _decision(gate, ident, component, text, ident in shared_ids)
        if not rationale:
            errors.append(f"{ident}: missing exclusion decision")
        for lead in leads:
            if lead["id"] == ident and lead["evidence"] not in rationale:
                errors.append(f"{ident}: exclusion decision must address prior evidence {lead['evidence']}")
        if finding:
            errors.extend(refutation_errors(row, workspace))
        elif row in cards:
            errors.extend(deployment_errors(row, workspace))
        else:
            errors.extend(_inventory_errors(row, ref, cards, workspace))
    return errors


def review_workspace(checklist: dict[str, Any], workspace: Path) -> list[str]:
    """Return closeout errors from present artifacts, including unreadable evidence.

    Args:
        checklist: Checklist containing inventory and exclusion review gates.
        workspace: Root for audit artifacts and bounded evidence locators.

    Returns:
        Errors naming missing dispositions, evidence, or malformed artifacts.
    """
    documents = []
    try:
        for name in ARTIFACTS:
            path = workspace / name
            if not path.exists() and not path.is_symlink():
                documents.append({})
                continue
            document = json.loads(_local_file(workspace, name).read_text(encoding="utf-8"))
            if not isinstance(document, dict):
                raise ValueError(f"{name}: expected a JSON object")
            documents.append(document)
        return _reconcile(checklist, documents, workspace)
    except (ValueError, OSError, TypeError, KeyError, AttributeError) as exc:
        return [f"exclusion review: {exc}"]
