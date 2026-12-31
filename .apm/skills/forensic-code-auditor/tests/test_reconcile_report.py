import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import reconcile_report


class ReconcileReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = {
            "schema_version": 2,
            "assurance": "PARTIAL",
            "conclusion": "FINDINGS_REPORTED",
            "scope": {
                "categories": [
                    {"category": "direct_db_access", "status": "reviewed", "critical": True,
                     "operation_ids": ["op-old"], "evidence": [], "limitations": ["partial"]}
                ]
            },
            "operations": [{"id": "op-old", "class": "policy"}],
            "findings": [{"id": "F-1", "operation_id": "op-old"}],
            "references_loaded": [],
            "artifacts": [],
            "discovery": {"path": "ops.json", "sha256": "x"},
            "tools_executed": [],
        }

    def test_upsert_split_and_scope_moves_are_idempotent(self):
        changes = {
            "schema_version": 1,
            "remove_finding_ids": ["F-1"],
            "upsert_findings": [
                {"id": "F-1a", "operation_id": "op-a"},
                {"id": "F-1b", "operation_id": "op-b"},
            ],
            "remove_operation_ids": ["op-old"],
            "upsert_operations": [
                {"id": "op-a", "class": "policy"},
                {"id": "op-b", "class": "policy"},
            ],
            "scope_operation_ids": {
                "direct_db_access": ["op-a", "op-b"],
            },
        }
        updated = reconcile_report.apply_changes(self.report, changes)
        self.assertEqual([f["id"] for f in updated["findings"]], ["F-1a", "F-1b"])
        self.assertEqual([o["id"] for o in updated["operations"]], ["op-a", "op-b"])
        self.assertEqual(updated["scope"]["categories"][0]["operation_ids"], ["op-a", "op-b"])
        self.assertEqual(reconcile_report.apply_changes(updated, changes), updated)

    def test_rejects_unknown_scope_category_and_duplicate_ids(self):
        with self.assertRaisesRegex(ValueError, "unknown scope category"):
            reconcile_report.apply_changes(self.report, {
                "schema_version": 1,
                "scope_operation_ids": {"not_a_category": ["op-old"]},
            })
        with self.assertRaisesRegex(ValueError, "duplicate finding ID"):
            reconcile_report.apply_changes(self.report, {
                "schema_version": 1,
                "upsert_findings": [
                    {"id": "F-2", "operation_id": "op-old"},
                    {"id": "F-2", "operation_id": "op-old"},
                ],
            })

    def test_incomplete_v2_does_not_write_output(self):
        report_path = self.root / "report.json"
        changes_path = self.root / "changes.json"
        output_path = self.root / "updated.json"
        report_path.write_text(json.dumps(self.report))
        changes_path.write_text(json.dumps({
            "schema_version": 1,
            "report": {"handling": {"marking": "INTERNAL"}},
        }))
        with self.assertRaisesRegex(ValueError, "Invalid revised report"):
            reconcile_report.reconcile_file(report_path, changes_path, output_path)
        self.assertEqual(json.loads(report_path.read_text()), self.report)
        self.assertFalse(output_path.exists())


if __name__ == "__main__":
    unittest.main()
