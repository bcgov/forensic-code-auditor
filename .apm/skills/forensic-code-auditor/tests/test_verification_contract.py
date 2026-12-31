"""Purpose: Exercise the synthetic evidence handoff between auditor and verifier.

Key Input Dependencies:
    - Auditor demo fixtures, report schema, reconciliation and assessment scripts
    - Sibling verifying-audit-findings scripts and the jsonschema package

Usage:
    From the auditor skill directory, run
    python3 -m unittest discover -s tests -p test_verification_contract.py -v

Index:
    ContractTests: setUp, tearDown, changes, test_round_trip,
    test_invalid_approvals, test_schema_rejects_adjudication_metadata_in_proof,
    test_cloud_classification_stops_before_transport, test_pending_approval_stops_cli,
    test_output_must_not_alias_original, test_structured_evidence_round_trip
"""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from typing import Any
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT.parent / "verifying-audit-findings/scripts")]
import apply_verification_results as approvals
from aggregate_audits import _collect_workspace
from verification_result import TEMPLATES
from demo_authorization import demo
from plan_verification_tests import plan_verification_suite
from reconcile_report import apply_changes, reconcile_file
from validate_report import validate
from render_assessment import render
from validate_assessment import validate_assessment
from verify_finding import check_data_classification


# Exercise both skills in a fresh workspace for each case.
class ContractTests(unittest.TestCase):
    """Check evidence integrity and approval gates across the report lifecycle."""

    # Build a disposable audit and its review artifacts.
    def setUp(self) -> None:
        """Prepare a validated report and an approved synthetic result."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name).resolve() / "audit"
        self.original = demo(self.ws)
        self.report = self.ws / "report.json"
        self.baseline = self.report.read_bytes()
        self.assertEqual(validate(self.original, evidence_root=self.ws), [])
        entry = plan_verification_suite(self.report)["entries"][0]
        folder = self.ws / "verification-tests"
        self.manifest = folder / "verification-manifest.json"
        self.result = folder / "results" / entry["result_file"]
        self.result.write_text("Synthetic review record")
        self.adj = folder / "adjudications.json"
        self.data = approvals.init_adjudications_template(self.manifest, self.adj)
        self.decision = self.data["decisions"][0]
        self.decision.update(analyst_approved=True, reviewer="fixture", summary="Reviewed existing record")

    # Check the original before temporary files are removed.
    def tearDown(self) -> None:
        """Assert that the canonical report remains byte-for-byte unchanged."""
        self.assertEqual(self.report.read_bytes(), self.baseline)

    # Serialize the current decision before invoking the verifier.
    def changes(self) -> dict[str, Any]:
        """Build the proposed revision from the fixture files.

        Returns:
            dict[str, Any]: Reconciliation payload for the approved findings."""
        self.adj.write_text(json.dumps(self.data))
        return approvals.build_reconcile_changes(self.report, self.manifest, self.adj)[0]

    # Cover replay, rendering and a later edit to the evidence.
    def test_round_trip(self) -> None:
        """Verify that a valid update is idempotent and stale evidence blocks a write."""
        patch = self.ws / "patch.json"
        output = self.ws / "candidate.json"
        changes = self.changes()
        patch.write_text(json.dumps(changes))
        updated = reconcile_file(self.report, patch, output)
        self.assertEqual(validate(json.loads(output.read_text()), evidence_root=self.ws), [])
        self.assertEqual(json.loads(self.report.read_text()), self.original)
        self.assertEqual(apply_changes(updated, changes), updated)
        self.assertEqual(len(updated["findings"][0]["proof"]), len(self.original["findings"][0]["proof"]) + 1)
        self.assertEqual(reconcile_file(self.report, patch, output), updated)
        ids = [finding["id"] for finding in updated["findings"]]
        presentation = {"schema_version": 1, "sections": [
            {"purpose": "methodology", "heading": "Method", "entries": [
                {"topic": topic, "heading": topic.title(), "text": "Synthetic review."}
                for topic in ("scope", "techniques", "verification", "risk_areas")
            ]},
            {"purpose": "overview", "heading": "Overview",
             "entries": [{"heading": "Scope", "text": "Synthetic records."}]},
            {"purpose": "risk_summaries", "heading": "Risks",
             "entries": [{"heading": "Access", "text": "Review access.", "findings": ids}]},
            {"purpose": "recommendations", "heading": "Recommendations",
             "entries": [{"heading": "Review", "text": "Check policy.", "findings": ids,
                          "priority": "High", "timeframe": "Today"}]},
        ]}
        html = self.ws / "assessment.html"
        html.write_text(render(updated, presentation=presentation), encoding="utf-8")
        self.assertEqual(validate_assessment(updated, presentation, html, evidence_root=self.ws), [])
        output.unlink()
        self.result.write_text("Changed after approval")
        with self.assertRaises(ValueError):
            reconcile_file(self.report, patch, output)
        self.assertFalse(output.exists())

    # Vary decision fields and input files independently.
    def test_invalid_approvals(self) -> None:
        """Reject invalid approvals, attempt labels and missing or changed artifacts."""
        for field, value in [("analyst_approved", "true"), ("analyst_approved", 1),
                             ("analyst_approved", "false"), ("reviewer", None),
                             ("verification", "CANDIDATE_BLOCKED"), ("evidence_status", "INCONCLUSIVE"),
                             ("finding_id", "unplanned"), ("result_file", "../result.md")]:
            previous = self.decision[field]
            self.decision[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.changes()
            self.decision[field] = previous
        for path in (self.report, self.manifest, self.result):
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.changes()
            path.write_bytes(original)
        self.result.unlink()
        with self.assertRaises(ValueError):
            self.changes()

    # Keep analyst notes in the adjudication record.
    def test_schema_rejects_adjudication_metadata_in_proof(self) -> None:
        """Reject additional proof fields before writing the candidate."""
        changes = self.changes()
        changes["upsert_findings"][0]["proof"][-1]["reviewer"] = "fixture"
        patch = self.ws / "invalid.json"
        patch.write_text(json.dumps(changes))
        candidate = self.ws / "candidate.json"
        with self.assertRaisesRegex(ValueError, "Additional properties"):
            reconcile_file(self.report, patch, candidate)
        self.assertFalse(candidate.exists())

    # Call the classification gate directly without network access.
    def test_cloud_classification_stops_before_transport(self) -> None:
        """Reject internal and redacted inputs for cloud processing."""
        for label in ("internal", "redacted"):
            with self.subTest(label=label), self.assertRaisesRegex(SystemExit, "HARD BLOCK"):
                check_data_classification({"classification": label}, is_local_offline=False)

    # Compare library skip behavior with the CLI exit status.
    def test_pending_approval_stops_cli(self) -> None:
        """Ensure that a pending decision produces no change file."""
        self.decision["analyst_approved"] = False
        self.assertEqual(self.changes()["upsert_findings"], [])
        output = self.ws / "changes.json"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as stopped:
            approvals.main(["--report", str(self.report), "--manifest", str(self.manifest),
                            "--adjudications", str(self.adj), "--output", str(output)])
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("No approved", stderr.getvalue())
        self.assertFalse(output.exists())

    # Use a hard link to exercise file identity checks.
    def test_output_must_not_alias_original(self) -> None:
        """Protect the original report from both output writers."""
        alias = self.ws / "alias.json"
        alias.hardlink_to(self.report)
        patch = self.ws / "patch.json"
        patch.write_text(json.dumps(self.changes()))
        with self.assertRaisesRegex(ValueError, "separate"):
            reconcile_file(self.report, patch, alias)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            approvals.main(["--report", str(self.report), "--manifest", str(self.manifest),
                            "--adjudications", str(self.adj), "--output", str(alias)])

    # Recheck raw files after writing a proposal, before accepting a candidate.
    def test_structured_evidence_round_trip(self) -> None:
        """Bind one JSON proof and reject nested evidence changes at reconciliation."""
        record = self.result.with_suffix(".json")
        raw = self.ws / "raw.txt"
        raw.write_bytes(b"fixture")
        data = json.loads((TEMPLATES / "verification-result.example.json").read_bytes())
        data.update(finding_id=self.decision["finding_id"],
                    raw_artifacts=[{"path": "raw.txt", "sha256": hashlib.sha256(raw.read_bytes()).hexdigest()}])
        record.write_text(json.dumps(data))
        self.data = approvals.init_adjudications_template(self.manifest, self.adj)
        self.data["decisions"][0].update(analyst_approved=True, reviewer="fixture", summary="Reviewed")
        changes = self.changes()
        proof = changes["upsert_findings"][0]["proof"][-1]
        self.assertEqual(proof, {"path": record.relative_to(self.ws).as_posix(),
                                 "sha256": hashlib.sha256(record.read_bytes()).hexdigest()})
        patch = self.ws / "patch.json"
        patch.write_text(json.dumps(changes))
        candidate = self.ws / "candidate.json"
        self.result.write_text("edited view")
        reconcile_file(self.report, patch, candidate)
        self.assertEqual(_collect_workspace(self.ws)["verification_notes"], [record.name])
        candidate.unlink()
        raw.write_text("changed")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            reconcile_file(self.report, patch, candidate)
        self.assertFalse(candidate.exists())
