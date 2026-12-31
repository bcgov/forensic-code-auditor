"""Purpose: Exercise the standard-library result contract and derived tracker.

Key Input Dependencies:
    Synthetic result example, JSON schemas, planner and adjudication modules.
Usage:
    python3 -m unittest discover -s tests -p test_result_contract.py -v
Index:
    ResultTests: setUp, refresh, approve, test_authoring, test_invalid_records,
    test_tracker, test_markdown_upgrade, test_raw_drift, test_operator_fields
"""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import apply_verification_results as approvals
import plan_verification_tests as planner
import verification_result as result


# Keep the entire lifecycle in an independent disposable workspace.
class ResultTests(unittest.TestCase):
    """Check canonical file selection and state derivation without model services."""

    # Prepare a minimal original report and a draft with an unhashed artifact.
    def setUp(self) -> None:
        """Create a single planned task and snapshot the immutable manifest."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.report = self.root / "report.json"
        self.report.write_text(json.dumps({"findings": [{"id": "F-001", "evidence_status": "SUSPECTED"}]}))
        planner.plan_verification_suite(self.report)
        self.folder = self.root / "verification-tests"
        self.plan = self.folder / "verification-manifest.json"
        self.snapshot = self.plan.read_bytes()
        self.adj = self.folder / "adjudications.json"
        self.tracker = self.folder / "task-tracker.json"
        self.path = self.folder / "results/F-001-result.json"
        self.view = self.path.with_suffix(".md")
        self.raw = self.root / "raw.txt"
        self.raw.write_bytes(b"synthetic")
        self.data = json.loads((result.TEMPLATES / "verification-result.example.json").read_bytes())
        self.data["raw_artifacts"] = [{"path": "raw.txt"}]
        self.path.write_text(json.dumps(self.data))

    # Always verify that the manifest bytes survive refresh.
    def refresh(self) -> dict[str, Any]:
        """Return the first regenerated row after checking plan integrity."""
        planner.refresh_readme_status(self.folder)
        self.assertEqual(self.plan.read_bytes(), self.snapshot)
        return json.loads(self.tracker.read_bytes())["tasks"][0]

    # Simulate a human decision on the synthetic artifact.
    def approve(self) -> dict[str, Any]:
        """Return the decision after explicitly approving a fresh draft."""
        data = approvals.init_adjudications_template(self.plan, self.adj)
        decision = data["decisions"][0]
        self.assertIs(decision["analyst_approved"], False)
        decision.update(analyst_approved=True, reviewer="fixture", summary="Evidence remains incomplete")
        self.adj.write_text(json.dumps(data))
        return decision

    # Finalization computes raw digests once and preserves exact bytes thereafter.
    def test_authoring(self) -> None:
        """Check deterministic rendering, digest selection and summary counts."""
        with patch.object(sys, "argv", ["verification_result.py", str(self.path)]):
            self.assertEqual(result.main(), 0)
            before = self.path.read_bytes(), self.view.read_bytes()
            self.assertEqual(result.main(), 0)
            self.assertEqual(before, (self.path.read_bytes(), self.view.read_bytes()))
        decision = self.approve()
        self.assertEqual(decision["check_counts"], {"PASS": 1, "FAIL": 0, "NOT_RUN": 0})
        self.assertEqual(decision["raw_artifacts"][0]["sha256"], hashlib.sha256(b"synthetic").hexdigest())
        self.assertEqual(decision["result_sha256"], hashlib.sha256(before[0]).hexdigest())

    # Reject mixed authority, incorrect types and paths outside the workspace.
    def test_invalid_records(self) -> None:
        """Reject invalid data without trusting a sibling Markdown view."""
        for field, value in [
            ("model_provenance", {"model": "fixture", "verification": "DYNAMIC_REPRODUCED"}),
            ("deterministic_checks", [{"name": "control", "outcome": "PASS", "is_negative_control": 1}]),
            ("cleanup_verified", {"pre_sha256": "a" * 64, "post_sha256": "a" * 64, "diff_bytes": -1}),
            ("raw_artifacts", [{"path": "../raw.txt"}]), ("analyst_approved", True),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                result.load_result(json.dumps({**self.data, field: value}).encode(), self.root, author=True)
        self.view.write_text("legacy")
        self.path.write_text("{")
        self.assertEqual(self.refresh()["status"], "BLOCKED")
        with self.assertRaises(ValueError):
            self.approve()

    # Report adoption and proposal creation have distinct observable states.
    def test_tracker(self) -> None:
        """Check view regeneration, reconciliation, and approval invalidation."""
        self.data["raw_artifacts"] = []
        self.path.write_text(json.dumps(self.data))
        self.approve()
        self.view.write_text("untrusted edits")
        self.assertEqual(self.refresh()["review_state"], "APPROVED")
        self.assertNotIn("untrusted edits", self.view.read_text())
        changes, _ = approvals.build_reconcile_changes(self.report, self.plan, self.adj)
        (self.folder / "reconcile-changes.json").write_text(json.dumps(changes))
        self.assertEqual(self.refresh()["reporting_state"], "PROPOSED")
        self.report.write_text(json.dumps({"findings": changes["upsert_findings"]}))
        self.assertEqual(self.refresh()["reporting_state"], "RECONCILED")
        self.path.write_bytes(self.path.read_bytes() + b" ")
        self.assertEqual(self.refresh()["review_state"], "STALE")
        self.assertEqual(self.refresh()["reporting_state"], "NOT_APPLIED")

    # A JSON sibling changes the approval subject even if the view stays identical.
    def test_markdown_upgrade(self) -> None:
        """Require a fresh decision when switching formats."""
        self.path.unlink()
        self.view.write_text("original")
        self.assertTrue(self.approve()["result_file"].endswith(".md"))
        self.data["raw_artifacts"] = []
        self.path.write_text(json.dumps(self.data))
        self.assertEqual(self.refresh()["review_state"], "STALE")
        with self.assertRaises(ValueError):
            approvals.build_reconcile_changes(self.report, self.plan, self.adj)

    # Validate dependencies even when the canonical record has not changed.
    def test_raw_drift(self) -> None:
        """Prevent stale raw artifacts from entering a proposal."""
        self.data["raw_artifacts"][0]["sha256"] = hashlib.sha256(b"synthetic").hexdigest()
        self.path.write_text(json.dumps(self.data))
        self.approve()
        self.raw.write_text("different")
        self.assertEqual(self.refresh()["review_state"], "STALE")
        with self.assertRaisesRegex(ValueError, "Raw artifact changed"):
            approvals.build_reconcile_changes(self.report, self.plan, self.adj)

    # Only the explicitly supported operator fields survive a refresh.
    def test_operator_fields(self) -> None:
        """Discard synthetic status edits and preserve manual work in progress."""
        self.path.unlink()
        row = self.refresh()
        row.update(owner="test", notes="review", status="IN_PROGRESS", review_state="APPROVED",
                   evidence_status="CONFIRMED", reporting_state="RECONCILED", arbitrary=True)
        self.tracker.write_text(json.dumps({"tasks": [row]}))
        self.assertEqual(self.refresh(), dict(finding_id="F-001", owner="test", notes="review",
                         status="IN_PROGRESS", review_state="AWAITING_REVIEW",
                         evidence_status="SUSPECTED", reporting_state="NOT_APPLIED"))
