#!/usr/bin/env python3
"""Purpose: Aggregate multiple forensic-code-auditor workspaces into a single rollup report and HTML assessment.

Combines findings, operations, scope limitations, platform-advisory counts, and follow-up
verification notes across multiple dated or component-specific audit workspaces without
inflating assurance or dropping provenance.

Key Input Dependencies:
    - Two or more audit workspaces (--workspace) each containing report.json
    - Optional intake.json, assessment.json, platform-advisories.json, and verification-tests/results/*-result.json or Markdown notes
    - Sibling scripts: remediation_policy.py, render_assessment.py

Usage:
    python3 scripts/aggregate_audits.py \
      --workspace ../security-audits/oracle-forms-12.2.1.3-2026-12-19 \
      --workspace ../security-audits/oracle-forms-workbench-14c-2026-12-13 \
      --workspace ../security-audits/oracle-forms-14c-install-2026-12-30 \
      --output-dir ../security-audits/oracle-forms-program-rollup-2026-12-30 \
      --title "Oracle Forms Program-Wide Security Rollup"

Index:
    _merge_categories,
    _sha256_file, _conservative_assurance, _combined_conclusion, _extract_risk_text,
    _collect_workspace, _build_remediation_records, _build_combined_report,
    _remediation_summary, _build_presentation, _render_markdown_rollup, aggregate_workspaces, main
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import remediation_policy as rp

ASSURANCE_RANK = {
    "NOT_ASSESSED": 0,
    "INSUFFICIENT_EVIDENCE": 1,
    "PARTIAL": 2,
    "VERIFIED_SCOPE": 3,
}
SEVERITY_CVSS = {"CRITICAL": 9.8, "HIGH": 7.8, "MEDIUM": 5.8, "LOW": 3.5}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


# Compute hex SHA-256 digest of a file for provenance manifests.
def _sha256_file(path: Path) -> str:
    """Return the hex SHA-256 digest of path.

    Args:
        path (Path): File to hash.

    Returns:
        str: Lowercase 64-character hex digest.
    """
    return hashlib.sha256(path.read_bytes()).hexdigest()


# Select the lowest (most conservative) assurance level across input workspaces.
def _conservative_assurance(levels: list[str]) -> str:
    """Return the lowest assurance level so aggregation never inflates coverage claims.

    Args:
        levels (list[str]): Assurance strings from each workspace.

    Returns:
        str: Minimum assurance enum value.
    """
    if not levels:
        return "NOT_ASSESSED"
    return min(levels, key=lambda lv: ASSURANCE_RANK.get(lv, 0))


# Derive combined conclusion from all aggregated findings and workspace conclusions.
def _combined_conclusion(findings: list[dict[str, Any]], conclusions: list[str]) -> str:
    """Compute a truthful aggregate conclusion across heterogeneous workspaces.

    Args:
        findings (list[dict[str, Any]]): Combined finding list.
        conclusions (list[str]): Per-workspace conclusion strings.

    Returns:
        str: Canonical schema-v2 conclusion enum.
    """
    if any(f.get("evidence_status") in {"CONFIRMED", "SUSPECTED"} for f in findings):
        return "FINDINGS_REPORTED"
    if any(f.get("evidence_status") == "NON LIQUET" for f in findings) or "INCONCLUSIVE" in conclusions:
        return "INCONCLUSIVE"
    if conclusions and all(c == "NO_FINDINGS_IN_VERIFIED_SCOPE" for c in conclusions):
        return "NO_FINDINGS_IN_VERIFIED_SCOPE"
    return "NOT_ASSESSED"


# Extract plain-language risk summaries keyed by finding ID from an existing assessment.json.
def _extract_risk_text(workspace: Path) -> dict[str, tuple[str, str]]:
    """Load existing (heading, text) risk summaries per finding ID if assessment.json exists.

    Args:
        workspace (Path): Source audit workspace directory.

    Returns:
        dict[str, tuple[str, str]]: Mapping of finding_id -> (heading, text).
    """
    ass_path = workspace / "assessment.json"
    if not ass_path.is_file():
        return {}
    out: dict[str, tuple[str, str]] = {}
    data = json.loads(ass_path.read_text(encoding="utf-8"))
    for section in data.get("sections", []):
        if section.get("purpose") != "risk_summaries":
            continue
        for entry in section.get("entries", []):
            ids = entry.get("findings") or []
            if len(ids) == 1:
                out[ids[0]] = (str(entry.get("heading", ids[0])), str(entry.get("text", "")))
    return out


# Load one workspace's report, metadata, advisory counts, and follow-up verification notes.
def _collect_workspace(ws_path: Path) -> dict[str, Any]:
    """Read report.json and optional companion artifacts from one audit workspace.

    Args:
        ws_path (Path): Path to an audit workspace directory.

    Returns:
        dict[str, Any]: Normalized workspace bundle for aggregation.

    Raises:
        FileNotFoundError: If report.json does not exist in ws_path.
    """
    rep_path = ws_path / "report.json"
    if not rep_path.is_file():
        raise FileNotFoundError(f"Missing report.json in workspace: {ws_path}")
    report = json.loads(rep_path.read_text(encoding="utf-8"))
    intake = json.loads((ws_path / "intake.json").read_text(encoding="utf-8")) if (ws_path / "intake.json").is_file() else {}
    advisories_count = 0
    advisories_critical = 0
    advisories_high = 0
    adv_path = ws_path / "platform-advisories.json"
    if adv_path.is_file():
        adv_data = json.loads(adv_path.read_text(encoding="utf-8"))
        advs = adv_data.get("advisories") or []
        advisories_count = len(advs)
        for item in advs:
            sev = str(item.get("severity") or item.get("cvss_severity") or "").upper()
            if sev == "CRITICAL":
                advisories_critical += 1
            elif sev == "HIGH":
                advisories_high += 1
    results = ws_path / "verification-tests" / "results"
    notes = {p.name for p in results.glob("*.md") if p.is_file()}
    for record in results.glob("*-result.json"):
        if record.is_file():
            notes.discard(record.with_suffix(".md").name)
            notes.add(record.name)
    verif_notes = sorted(notes)
    return {
        "name": ws_path.name,
        "path": str(ws_path.resolve()),
        "report_sha256": _sha256_file(rep_path),
        "report": report,
        "intake": intake,
        "risk_text": _extract_risk_text(ws_path),
        "advisories_count": advisories_count,
        "advisories_critical": advisories_critical,
        "advisories_high": advisories_high,
        "verification_notes": verif_notes,
    }


# Convert aggregated findings into remediation_policy.py vulnerability records.
def _build_remediation_records(
    findings: list[dict[str, Any]],
    source_map: dict[str, str],
    risk_map: dict[str, tuple[str, str]],
) -> list[dict[str, Any]]:
    """Build canonical vulnerability records for remediation_policy.evaluate_assessment.

    Args:
        findings (list[dict[str, Any]]): Aggregated findings list.
        source_map (dict[str, str]): Mapping of finding ID -> source workspace name.
        risk_map (dict[str, tuple[str, str]]): Mapping of finding ID -> (heading, text).

    Returns:
        list[dict[str, Any]]: Records compatible with remediation_policy.evaluate_assessment.
    """
    records = []
    for f in findings:
        fid = f["id"]
        sev = f.get("severity", "MEDIUM")
        ev = f.get("evidence_status", "SUSPECTED")
        heading, _ = risk_map.get(fid, (f"{fid} ({f.get('category', 'FINDING')})", ""))
        ws_name = source_map.get(fid, "unknown")
        is_eol = "12.2.1.3" in ws_name or "12.1." in ws_name
        is_confirmed = ev == "CONFIRMED"
        rec: dict[str, Any] = {
            "id": fid,
            "asset_id": ws_name,
            "product": f"Oracle Forms ({ws_name})",
            "component": f.get("operation_id", "unknown"),
            "summary": heading,
            "cvss_score": SEVERITY_CVSS.get(sev, 5.0),
            "exploit_maturity": "POC" if f.get("verification") == "DYNAMIC_REPRODUCED" else "UNPROVEN",
            "attack_surface": "INTERNAL_NETWORK",
            "business_criticality": "HIGH" if sev == "CRITICAL" else "MEDIUM",
            "vulnerability_evidence": "CONFIRMED" if is_confirmed else "SUSPECTED",
            "lifecycle_status": "UNSUPPORTED_EOL" if is_eol else "SUPPORTED",
            "audit_assurance": "PARTIAL",
        }
        if is_confirmed:
            rec["product_applicability"] = "CONFIRMED_AFFECTED"
            rec["installed_patch_verification"] = "CONFIRMED_UNPATCHED"
        records.append(rec)
    return records


# Merge category coverage using namespaced operation identifiers.
def _merge_categories(rep: dict[str, Any], op_rename: dict[str, str], scope_by_cat: dict[str, dict[str, Any]]) -> None:
    """Merge category coverage using namespaced operation identifiers.

    Args:
        rep: Current source report.
        op_rename: Source-to-rollup operation map.
        scope_by_cat: Accumulated category records.
    """
    for cat_obj in (rep.get("scope") or {}).get("categories", []):
        cat = cat_obj["category"]
        cur = scope_by_cat.get(cat)
        if cur is None:
            scope_by_cat[cat] = {
                **cat_obj,
                "operation_ids": [op_rename.get(o, o) for o in cat_obj.get("operation_ids", [])],
                "limitations": list(cat_obj.get("limitations", [])),
            }
        else:
            cur["critical"] = bool(cur["critical"] or cat_obj.get("critical"))
            for o in cat_obj.get("operation_ids", []):
                mapped = op_rename.get(o, o)
                if mapped not in cur["operation_ids"]:
                    cur["operation_ids"].append(mapped)
            for lim in cat_obj.get("limitations", []):
                if lim not in cur["limitations"]:
                    cur["limitations"].append(lim)


# Merge multiple reports into a single combined report dict with unique finding and operation IDs.
def _build_combined_report(bundles: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str], dict[str, tuple[str, str]]]:
    """Combine findings, operations, and scope categories across all workspace bundles.

    Args:
        bundles (list[dict[str, Any]]): Collected workspace bundles.

    Returns:
        tuple[dict[str, Any], dict[str, str], dict[str, tuple[str, str]]]:
            Combined report dict, finding_id -> workspace_name map, and finding_id -> (heading, text) map.
    """
    seen_fids: set[str] = set()
    seen_oids: set[str] = set()
    combined_findings: list[dict[str, Any]] = []
    combined_ops: list[dict[str, Any]] = []
    source_map: dict[str, str] = {}
    risk_map: dict[str, tuple[str, str]] = {}
    scope_by_cat: dict[str, dict[str, Any]] = {}

    for b in bundles:
        ws_name = b["name"]
        rep = b["report"]
        op_rename: dict[str, str] = {}
        for op in rep.get("operations", []):
            oid = op["id"]
            new_oid = oid if oid not in seen_oids else f"{ws_name}:{oid}"
            seen_oids.add(new_oid)
            op_rename[oid] = new_oid
            combined_ops.append({**op, "id": new_oid})

        for f in rep.get("findings", []):
            orig_id = f["id"]
            fid = orig_id if orig_id not in seen_fids else f"{ws_name}:{orig_id}"
            seen_fids.add(fid)
            source_map[fid] = ws_name
            if orig_id in b["risk_text"]:
                risk_map[fid] = b["risk_text"][orig_id]
            else:
                loc = f.get("location") or {}
                loc_str = f"{loc.get('path', '')}:{loc.get('line', '')}" if isinstance(loc, dict) else ""
                risk_map[fid] = (
                    f"{fid} · {f.get('category', 'FINDING')} ({ws_name})",
                    f"From {ws_name} ({f.get('evidence_status')}/{f.get('verification')}, severity {f.get('severity')}). "
                    f"Operation: {f.get('operation_id')}. Location: {loc_str}.",
                )
            combined_findings.append({
                **f,
                "id": fid,
                "operation_id": op_rename.get(f["operation_id"], f["operation_id"]),
            })

        _merge_categories(rep, op_rename, scope_by_cat)

    combined_findings.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "LOW"), 9), x["id"]))
    base = bundles[0]["report"]
    assurance = _conservative_assurance([b["report"].get("assurance", "NOT_ASSESSED") for b in bundles])
    conclusion = _combined_conclusion(combined_findings, [b["report"].get("conclusion", "NOT_ASSESSED") for b in bundles])

    combined_report = {
        **base,
        "schema_version": 2,
        "assurance": assurance,
        "conclusion": conclusion,
        "scope": {"categories": list(scope_by_cat.values())},
        "operations": combined_ops,
        "findings": combined_findings,
    }
    if isinstance(base.get("source_snapshot"), dict):
        combined_report["source_snapshot"] = {
            **base["source_snapshot"],
            "id": f"aggregated-{len(bundles)}-workspaces",
        }
    return combined_report, source_map, risk_map


# Prepare the presentation policy inputs separately from the display sections.
def _remediation_summary(bundles: list[dict[str, Any]], records: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate remediation with component and historical context.

    Args:
        bundles: Source workspace records.
        records: Remediation policy inputs.

    Returns:
        Evaluated remediation assessment.
    """
    components = []
    for b in bundles:
        ws_findings = b["report"].get("findings", [])
        ws_crit = sum(1 for f in ws_findings if f.get("severity") == "CRITICAL")
        ws_high = sum(1 for f in ws_findings if f.get("severity") == "HIGH")
        is_eol = "12.2.1.3" in b["name"] or "12.1." in b["name"]
        ver = ", ".join(
            f"{s.get('product')} {s.get('version')}" for s in (b["intake"].get("systems") or [])
        ) or "see workspace report"
        components.append(
            {
                "name": b["name"],
                "version": ver,
                "inventory_status": "OWNER_STATED" if is_eol else "VERIFIED_INSTALLED",
                "installation_evidenced": not is_eol,
                "support_status": "UNSUPPORTED_EOL" if is_eol else "SUPPORTED",
                "patch_eligibility": "End of Error Correction Support (upgrade required)" if is_eol else "Quarterly CPU / SPB eligible",
                "deployment_critical_count": None if is_eol else ws_crit,
                "deployment_high_count": None if is_eol else ws_high,
                "verification_status": b["report"].get("assurance", "PARTIAL"),
                "recommended_path": "Migrate off EOL release" if is_eol else "Apply latest CPU and harden config",
            }
        )
    historical_research = [
        {
            "component": b["name"],
            "source": "platform-advisories.json",
            "scope": "Raw NVD/KEV product discovery across workspace",
            "raw_total": b["advisories_count"],
            "raw_critical": b.get("advisories_critical", 0),
            "raw_high": b.get("advisories_high", 0),
            "deduplication_note": "Historical discovery context only; not confirmed deployment exposure.",
        }
        for b in bundles
        if b.get("advisories_count", 0) > 0
    ]
    return rp.evaluate_assessment(records, components=components, historical_research=historical_research)


# Build schema-valid assessment.json with remediation_assessment and 1:1 risk summaries.
def _build_presentation(
    bundles: list[dict[str, Any]],
    combined_report: dict[str, Any],
    source_map: dict[str, str],
    risk_map: dict[str, tuple[str, str]],
    title: str,
) -> dict[str, Any]:
    """Assemble assessment-presentation.json for render_assessment.py.

    Args:
        bundles (list[dict[str, Any]]): Input workspace bundles.
        combined_report (dict[str, Any]): Combined schema-v2 report.
        source_map (dict[str, str]): Finding ID -> source workspace name.
        risk_map (dict[str, tuple[str, str]]): Finding ID -> (heading, text).
        title (str): Rollup title.

    Returns:
        dict[str, Any]: Valid assessment presentation dictionary.
    """
    findings = combined_report["findings"]
    sev_counts = Counter(f.get("severity", "UNKNOWN") for f in findings)
    ev_counts = Counter(f.get("evidence_status", "UNKNOWN") for f in findings)
    ws_names = ", ".join(b["name"] for b in bundles)

    records = _build_remediation_records(findings, source_map, risk_map)
    rem = _remediation_summary(bundles, records)

    risk_entries = [
        {
            "heading": risk_map[f["id"]][0],
            "text": f"[{source_map[f['id']]}] {risk_map[f['id']][1]}",
            "findings": [f["id"]],
            "severity": f["severity"],
            "evidence_status": f["evidence_status"],
        }
        for f in findings
    ]

    return {
        "schema_version": 1,
        "remediation_assessment": rem,
        "sections": [
            {
                "heading": "Program-Wide Executive Overview",
                "purpose": "overview",
                "entries": [
                    {
                        "heading": title,
                        "text": (
                            f"Aggregated {len(bundles)} forensic audit workspaces ({ws_names}) covering "
                            f"{len(findings)} total findings: {sev_counts.get('CRITICAL', 0)} CRITICAL, "
                            f"{sev_counts.get('HIGH', 0)} HIGH, {sev_counts.get('MEDIUM', 0)} MEDIUM, "
                            f"{sev_counts.get('LOW', 0)} LOW ({ev_counts.get('CONFIRMED', 0)} CONFIRMED, "
                            f"{ev_counts.get('NON LIQUET', 0)} NON LIQUET, {ev_counts.get('SUSPECTED', 0)} SUSPECTED). "
                            f"Combined assurance is conservatively capped at {combined_report['assurance']}."
                        ),
                    }
                ],
            },
            {
                "heading": "Individual Risks Across All Workspaces",
                "purpose": "risk_summaries",
                "entries": risk_entries,
            },
            {
                "heading": "How this rollup was produced",
                "purpose": "methodology",
                "entries": [
                    {
                        "heading": "Scope",
                        "topic": "scope",
                        "text": f"Combined {len(bundles)} independent audit workspaces ({ws_names}) totaling {len(combined_report['operations'])} operations and {len(findings)} findings.",
                    },
                    {
                        "heading": "Techniques",
                        "topic": "techniques",
                        "text": "Deterministic aggregation via scripts/aggregate_audits.py preserving per-workspace SHA-256 provenance, conservative assurance capping, and remediation_policy.py prioritization.",
                    },
                    {
                        "heading": "Verification",
                        "topic": "verification",
                        "text": "Each finding retains its original evidence_status and verification level from its source workspace; follow-up verification notes under verification-tests/results/ are indexed in aggregate-manifest.json.",
                    },
                    {
                        "heading": "Risk Areas",
                        "topic": "risk_areas",
                        "text": "Cross-workspace rollup spanning EOL 12.2.1.3 platform CVEs, 14.1.2.0.0 GA patch gaps, co-deployed OPSS-REST authentication bypass (F-14C-006), WebLogic/Forms server hardening, and FEL/CSC PL/SQL & VPD controls.",
                    },
                ],
            },
        ],
    }


# Render a readable Markdown executive rollup summarizing all input workspaces.
def _render_markdown_rollup(
    bundles: list[dict[str, Any]],
    combined_report: dict[str, Any],
    source_map: dict[str, str],
    risk_map: dict[str, tuple[str, str]],
    title: str,
) -> str:
    """Build a concise Markdown executive summary across all aggregated workspaces.

    Args:
        bundles (list[dict[str, Any]]): Input workspace bundles.
        combined_report (dict[str, Any]): Combined report dictionary.
        source_map (dict[str, str]): Finding ID -> source workspace name.
        risk_map (dict[str, tuple[str, str]]): Finding ID -> (heading, text).
        title (str): Rollup title.

    Returns:
        str: Markdown summary document.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings = combined_report["findings"]
    sev = Counter(f.get("severity") for f in findings)
    ev = Counter(f.get("evidence_status") for f in findings)

    ws_rows = "\n".join(
        f"| `{b['name']}` | `{b['report'].get('assurance')}` | `{b['report'].get('conclusion')}` | "
        f"{len(b['report'].get('findings', []))} | {b['advisories_count']} | "
        f"{', '.join(b['verification_notes']) if b['verification_notes'] else '—'} |"
        for b in bundles
    )
    finding_rows = "\n".join(
        f"| `{f['id']}` | `{source_map[f['id']]}` | **{f['severity']}** | `{f['evidence_status']}` / `{f['verification']}` | "
        f"{risk_map[f['id']][0]} |"
        for f in findings
    )
    return f"""# {title}

**Generated (UTC):** `{ts}`  
**Combined Conclusion:** `{combined_report['conclusion']}` | **Combined Assurance:** `{combined_report['assurance']}`  
**Total Findings:** **{len(findings)}** (`{sev.get('CRITICAL', 0)}` CRITICAL, `{sev.get('HIGH', 0)}` HIGH, `{sev.get('MEDIUM', 0)}` MEDIUM, `{sev.get('LOW', 0)}` LOW)  
**By Evidence Status:** `{ev.get('CONFIRMED', 0)}` CONFIRMED · `{ev.get('NON LIQUET', 0)}` NON LIQUET · `{ev.get('SUSPECTED', 0)}` SUSPECTED · `{ev.get('REFUTED', 0)}` REFUTED

## Input Workspaces

| Workspace | Assurance | Conclusion | Findings | Advisories | Verification Notes |
|---|---|---|---|---|---|
{ws_rows}

## Consolidated Findings

| ID | Source Workspace | Severity | Status / Verification | Summary |
|---|---|---|---|---|
{finding_rows}
"""


# Orchestrate multi-workspace aggregation and write manifest, report, presentation, and Markdown.
def aggregate_workspaces(workspace_paths: list[Path], output_dir: Path, *, title: str) -> dict[str, Path]:
    """Aggregate multiple workspaces into output_dir and return generated artifact paths.

    Args:
        workspace_paths (list[Path]): Paths to source audit workspaces.
        output_dir (Path): Destination directory for aggregated deliverables.
        title (str): Rollup report title.

    Returns:
        dict[str, Path]: Mapping of artifact names to written file paths.
    """
    bundles = [_collect_workspace(p) for p in workspace_paths]
    combined_report, source_map, risk_map = _build_combined_report(bundles)
    presentation = _build_presentation(bundles, combined_report, source_map, risk_map, title)
    markdown = _render_markdown_rollup(bundles, combined_report, source_map, risk_map, title)

    output_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": title,
        "combined_assurance": combined_report["assurance"],
        "combined_conclusion": combined_report["conclusion"],
        "total_findings": len(combined_report["findings"]),
        "workspaces": [
            {
                "name": b["name"],
                "path": b["path"],
                "report_sha256": b["report_sha256"],
                "finding_count": len(b["report"].get("findings", [])),
                "advisories_count": b["advisories_count"],
                "verification_notes": b["verification_notes"],
            }
            for b in bundles
        ],
    }

    paths = {
        "manifest": output_dir / "aggregate-manifest.json",
        "report": output_dir / "report.json",
        "presentation": output_dir / "assessment.json",
        "markdown": output_dir / "EXECUTIVE-ROLLUP.md",
    }
    paths["manifest"].write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    paths["report"].write_text(json.dumps(combined_report, indent=2), encoding="utf-8")
    paths["presentation"].write_text(json.dumps(presentation, indent=2), encoding="utf-8")
    paths["markdown"].write_text(markdown, encoding="utf-8")
    return paths


# CLI entrypoint for multi-workspace audit aggregation.
def main(argv: list[str] | None = None) -> int:
    """Run the aggregate_audits CLI.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: 0 on success.
    """
    parser = argparse.ArgumentParser(description="Aggregate multiple forensic audit workspaces into one rollup.")
    parser.add_argument("--workspace", type=Path, action="append", required=True, help="Audit workspace directory (repeat for each).")
    parser.add_argument("--output-dir", type=Path, required=True, help="Output directory for aggregated artifacts.")
    parser.add_argument("--title", default="Multi-Workspace Security Assessment Rollup")
    args = parser.parse_args(argv)

    paths = aggregate_workspaces(args.workspace, args.output_dir, title=args.title)
    print(f"Aggregated {len(args.workspace)} workspaces -> {args.output_dir}")
    for key, path in paths.items():
        print(f"  {key}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
