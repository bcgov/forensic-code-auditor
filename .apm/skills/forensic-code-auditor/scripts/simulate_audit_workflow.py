#!/usr/bin/env python3
"""Simulate the W0-W5 audit DAG end to end in a disposable temporary workspace.

Key Input Dependencies:
    - scripts/audit_checklist.py, inventory_platform.py, platform_advisories.py
    - scripts/build_operation_graph.py, demo_authorization.py, validate_report.py
    - scripts/render_assessment.py, validate_assessment.py, evidence.py
    - references/audit-workflow-dag.mmd

Usage:
    python3 scripts/simulate_audit_workflow.py

Index:
    _MockFeedHandler, _start_mock_server, _run_w0_intake, _run_w1_discovery,
    _run_w2_w3_triage, _run_w4_w5_closeout, simulate, main
"""

import http.server
import json
from pathlib import Path
import sys
import tempfile
import threading
from typing import Any

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

import audit_checklist as ac
import build_operation_graph as bog
from evidence import reference
import inventory_platform as ip
import platform_advisories as pa
import render_assessment as ra
import validate_assessment as va
import validate_report as vr


class _MockFeedHandler(http.server.BaseHTTPRequestHandler):
    """Serve deterministic loopback NVD and CISA KEV JSON fixtures."""

    routes: dict[str, tuple[int, dict[str, Any]]] = {}

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress HTTP server console logging during simulation."""
        return

    def do_GET(self) -> None:
        """Serve mock JSON responses for /nvd and /kev."""
        path = self.path.split("?", 1)[0]
        status, body = self.routes.get(path, (404, {"error": "not found"}))
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


# Start a loopback-only mock NVD/KEV HTTP server on an ephemeral port.
def _start_mock_server() -> tuple[http.server.ThreadingHTTPServer, int]:
    """Start local loopback mock server for deterministic advisory enumeration.

    Returns:
        tuple[ThreadingHTTPServer, int]: Running server and bound port.
    """
    _MockFeedHandler.routes = {
        "/nvd": (200, {
            "totalResults": 1,
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2026-83108",
                    "descriptions": [{"lang": "en", "value": "Simulated auth bypass"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                }
            }],
        }),
        "/kev": (200, {"vulnerabilities": []}),
    }
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockFeedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


# Wave 0: Create synthetic target, intake.json, and initial audit-checklist.json.
def _run_w0_intake(ws: Path) -> tuple[Path, Path]:
    """Initialize disposable workspace, synthetic target, intake, and checklist.

    Args:
        ws (Path): Disposable temporary workspace root.

    Returns:
        tuple[Path, Path]: Paths to target source root and audit-checklist.json.
    """
    target = ws / "target"
    target.mkdir(parents=True, exist_ok=True)
    (target / "formsweb.cfg").write_text("[default]\nserverURL=/forms/lservlet\n", encoding="utf-8")
    (target / "app.sql").write_text(
        "CREATE OR REPLACE PROCEDURE approve_claim IS BEGIN UPDATE claims SET status='APPROVED'; END;\n",
        encoding="utf-8",
    )
    (ws / "intake.json").write_text(json.dumps({"intake_version": 1, "target": {"local_path": str(target)}}, indent=2), encoding="utf-8")
    (ws / "snapshot.json").write_text(json.dumps({"target": "sim-target", "source_root": str(target)}, indent=2), encoding="utf-8")
    checklist = ws / "audit-checklist.json"
    ac.init_checklist(checklist, "sim-target")
    ac.update_item(checklist, "intake_and_discovery", "intake_recorded", "COMPLETED", evidence="intake.json")
    ac.update_item(checklist, "intake_and_discovery", "snapshot_recorded", "COMPLETED", evidence="snapshot.json")
    return target, checklist


# Wave 1: Run sink discovery, platform inventory, and multi-source advisory enumeration.
def _run_w1_discovery(ws: Path, target: Path, checklist: Path, port: int) -> dict[str, Any]:
    """Execute W1 discovery tools and update checklist discovery/scanner items.

    Args:
        ws (Path): Disposable temporary workspace root.
        target (Path): Synthetic target directory.
        checklist (Path): Path to audit-checklist.json.
        port (int): Loopback mock server port.

    Returns:
        dict[str, Any]: Generated operation discovery graph.
    """
    prior_files = [p for name in ("experiments", "prior-analysis") for p in (ws / name).rglob("*") if p.is_file()]
    (ws / "prior-inventory.json").write_text(json.dumps([str(p.relative_to(ws)) for p in prior_files]))
    ac.update_item(checklist, "intake_and_discovery", "prior_evidence_inventoried", "COMPLETED",
                   evidence="prior-inventory.json")
    graph = bog.build(target, evidence_root=ws)
    (ws / "operations.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
    ac.update_item(checklist, "scanners", "inventory_sinks", "COMPLETED", evidence="operations.json")
    ac.update_item(checklist, "intake_and_discovery", "operations_inventoried", "COMPLETED", evidence="operations.json")

    components, endpoints, stats = ip.scan_with_stats(target)
    (ws / "platform.json").write_text(json.dumps({
        "components": components,
        "endpoints": endpoints,
        "advisory_status": "UNVERIFIED",
        "coverage": {"exhaustive": False, **stats},
    }, indent=2), encoding="utf-8")
    ac.update_item(checklist, "scanners", "inventory_platform", "COMPLETED", evidence="platform.json")
    ac.update_item(checklist, "intake_and_discovery", "platform_inventoried", "COMPLETED", evidence="platform.json")

    pa.enumerate_inventory(
        ws / "platform-advisories.json",
        platform_path=ws / "platform.json",
        nvd_url=f"http://127.0.0.1:{port}/nvd",
        kev_url=f"http://127.0.0.1:{port}/kev",
    )
    ac.update_item(checklist, "scanners", "platform_advisories", "COMPLETED", evidence="platform-advisories.json")
    ac.update_item(checklist, "intake_and_discovery", "advisories_enumerated", "COMPLETED", evidence="platform-advisories.json")
    ac.update_item(checklist, "scanners", "semgrep", "NOT_APPLICABLE", notes="Simulated offline run")
    ac.update_item(checklist, "scanners", "codeql", "NOT_APPLICABLE", notes="Simulated offline run")
    return graph


# Waves 2-3: Triage surfaces, assert premature verify fails, and complete applicable surfaces.
def _run_w2_w3_triage(checklist: Path) -> None:
    """Triage specialist surfaces and verify premature checklist verification fails.

    Args:
        checklist (Path): Path to audit-checklist.json.

    Raises:
        AssertionError: If verify_checklist unexpectedly passes before W4/W5 gates.
    """
    premature_errors = ac.verify_checklist(checklist)
    if not premature_errors:
        raise AssertionError("Expected premature verify_checklist to fail before W4/W5 completion")

    data = json.loads(checklist.read_text(encoding="utf-8"))
    active_surfaces = {"platform_runtime", "known_vulnerabilities", "legacy_forms", "cross_entrypoint"}
    for surface in data["surfaces"]:
        if surface in active_surfaces:
            ac.update_item(checklist, "surfaces", surface, "COMPLETED", evidence="report.json")
        else:
            ac.update_item(checklist, "surfaces", surface, "NOT_APPLICABLE", notes="Not present in synthetic target")



def _sample_presentation() -> dict[str, Any]:
    """Build the presentation used to exercise the synthetic closeout workflow.

    Returns:
        Presentation sections describing the simulated review and recommended action.
    """
    return {
        "schema_version": 1,
        "sections": [
            {
                "heading": "How this assessment was done",
                "purpose": "methodology",
                "entries": [
                    {"topic": "scope", "heading": "Scope", "text": "Simulated synthetic target."},
                    {"topic": "techniques", "heading": "Techniques", "text": "Enumerated NVD and CISA KEV advisories."},
                    {"topic": "verification", "heading": "Verification", "text": "Validated schema-v2 and checklist gates."},
                    {"topic": "risk_areas", "heading": "Risk areas", "text": "Platform runtime and legacy Forms."},
                ],
            },
            {
                "heading": "Known platform vulnerabilities",
                "purpose": "known_vulnerabilities",
                "entries": [{
                    "advisory_id": "CVE-2026-83108",
                    "heading": "Oracle Forms auth bypass (simulated)",
                    "text": "Simulated NVD match.",
                    "component": "Oracle Forms",
                    "component_family": "Oracle Fusion Middleware",
                    "affected_versions": "14.1.2.0.0",
                    "vendor_source": "https://nvd.nist.gov/vuln/detail/CVE-2026-83108",
                    "vendor_severity": "CVSS v3.1 9.8 CRITICAL",
                    "applicability": "POTENTIAL - VERSION UNVERIFIED",
                    "deployed_version_evidence": "Simulated formsweb.cfg only",
                    "source_copy": "LAB",
                    "exposure": "Unknown",
                    "potential_consequence": "Unauthenticated Forms compromise",
                    "validation_approach": "Supply opatch lsinventory",
                    "remediation": "Apply Oracle CPU",
                }],
            },
            {
                "heading": "Recommendations",
                "purpose": "recommendations",
                "entries": [{"heading": "Confirm the patch level",
                             "text": "Check the installed version before deciding whether to patch."}],
            },
            {
                "heading": "Open questions (1 open)",
                "purpose": "questions",
                "entries": [{
                    "question_id": "OQ-001",
                    "question_status": "open",
                    "heading": "OQ-001: Confirm deployed Oracle Forms patch level",
                    "text": "Supply opatch lsinventory from the target container.",
                }],
            },
        ],
    }


# Waves 4-5: Build minimal v2 report + presentation, render HTML, and verify all gates.
def _run_w4_w5_closeout(ws: Path, checklist: Path, graph: dict[str, Any]) -> None:
    """Synthesize report.json, render assessment.html, and pass all W5 verification gates.

    Args:
        ws (Path): Disposable temporary workspace root.
        checklist (Path): Path to audit-checklist.json.
        graph (dict[str, Any]): Discovery operation graph dictionary.

    Raises:
        ValueError: If report, presentation, or checklist verification fails.
    """
    ac.update_item(checklist, "personas", "forensic-systems-analyst", "COMPLETED", evidence="report.json")
    graph_ref = reference(ws / "operations.json", ws)
    advisories_ref = reference(ws / "platform-advisories.json", ws)
    cfg_ref = reference(ws / "target/formsweb.cfg", ws)
    items = [
        "invariant", "entry_points", "policy_provenance", "execution_trace",
        "competing_defenses", "failure_hypothesis", "discriminating_proof",
        "classification", "coverage",
    ]
    report = {
        "schema_version": 2,
        "assurance": "PARTIAL",
        "conclusion": "INCONCLUSIVE",
        "scope": {
            "categories": [{
                "category": c,
                "status": "reviewed" if c in graph["categories"] else "absent",
                "critical": c in ("policy_store", "stored_procedure"),
                "operation_ids": [o["id"] for o in graph["operations"]] if c == "stored_procedure" else [],
                "evidence": [cfg_ref],
                "limitations": ["Simulated synthetic target only"] if c in graph["categories"] else [],
            } for c in sorted(vr.CATEGORIES)],
        },
        "operations": [{
            "id": o["id"],
            "class": o["class"],
            "status": "complete",
            "reason": "",
            "completion": {k: {"status": "complete", "evidence": [graph_ref], "needed": ""} for k in items},
        } for o in graph["operations"]],
        "findings": [],
        "references_loaded": ["platform-runtime-exposure.md", "known-vulnerability-scanning.md"],
        "artifacts": [
            {"kind": "operations.json", "ref": graph_ref},
            {"kind": "platform-advisories.json", "ref": advisories_ref},
        ],
        "discovery": graph_ref,
        "tools_executed": [{
            "tool": "platform_advisories.py",
            "version": "1",
            "command": ["python3", "scripts/platform_advisories.py", "enumerate", "--platform", "platform.json"],
            "exit_code": 0,
            "outcome": "hits",
            "output_ref": advisories_ref,
        }],
    }
    report_errors = vr.validate(report, evidence_root=ws)
    if report_errors:
        raise ValueError(f"Simulated report invalid: {report_errors}")
    (ws / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    ac.update_item(checklist, "verification_gates", "validate_report", "COMPLETED", evidence="report.json")

    presentation = _sample_presentation()
    ra.validate_presentation(presentation)
    (ws / "assessment.json").write_text(json.dumps(presentation, indent=2), encoding="utf-8")
    ac.update_item(checklist, "verification_gates", "executive_summary_and_recommendations_reviewed",
                   "COMPLETED", evidence="assessment.json", notes="Simulated executive review.")
    html = ra.render(report, title="Simulated Assessment", presentation=presentation)
    (ws / "assessment.html").write_text(html, encoding="utf-8")
    assess_errors = va.validate_assessment(report, presentation, ws / "assessment.html")
    if assess_errors:
        raise ValueError(f"Simulated assessment invalid: {assess_errors}")
    ac.update_item(checklist, "verification_gates", "validate_assessment", "COMPLETED", evidence="assessment.html")

    ac.update_item(checklist, "verification_gates", "exclusion_decisions_reviewed", "COMPLETED",
                   evidence="assessment.json", notes="Synthetic advisory remains version unverified.")
    # Delivery records: coverage ledger, secret scan of the synthetic source, independent-review record.
    import audit_records as rec

    rec.ledger_init(ws, ["target/formsweb.cfg", "target/app.sql", "surface:platform_runtime"])
    for unit in ("target/formsweb.cfg", "target/app.sql", "surface:platform_runtime"):
        rec.ledger_set(ws, unit, "ANALYZED", "")
    rec.scan_secrets(ws, ws / "target", "synthetic")
    rec.set_review(ws, "not_run", "Deterministic simulation; no independent reviewer.")
    checklist_errors = ac.verify_checklist(checklist, workspace=ws)
    if checklist_errors:
        raise ValueError(f"Simulated checklist incomplete: {checklist_errors}")


# Run the complete W0-W5 workflow simulation in an isolated temporary directory.
def simulate() -> dict[str, Any]:
    """Execute the deterministic W0-W5 audit workflow simulation end to end.

    Returns:
        dict[str, Any]: Summary dictionary with status and counts.
    """
    if not (ROOT / "references" / "audit-workflow-dag.mmd").is_file():
        raise FileNotFoundError("Missing references/audit-workflow-dag.mmd")
    server, port = _start_mock_server()
    try:
        with tempfile.TemporaryDirectory(prefix="forensic-sim-") as tmp:
            ws = Path(tmp)
            target, checklist = _run_w0_intake(ws)
            graph = _run_w1_discovery(ws, target, checklist, port)
            _run_w2_w3_triage(checklist)
            _run_w4_w5_closeout(ws, checklist, graph)
            return {"status": "PASS", "operations": len(graph["operations"]), "waves": "W0-W5"}
    finally:
        server.shutdown()
        server.server_close()


# CLI entrypoint for deterministic audit workflow simulation.
def main() -> int:
    """Run the workflow simulator and print PASS summary."""
    summary = simulate()
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
