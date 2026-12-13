import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import audit_checklist as ac


class AuditChecklistTests(unittest.TestCase):
    def test_init_update_and_verify_completeness(self):
        with tempfile.TemporaryDirectory() as tmp:
            checklist = Path(tmp) / "audit-checklist.json"
            rc = ac.main([
                "init",
                "--checklist", str(checklist),
                "--target", "oracle-forms-workbench",
                "--persona", "adversarial-threat-actor",
            ])
            self.assertEqual(rc, 0)
            # Pending items fail verification
            self.assertEqual(ac.main(["verify", "--checklist", str(checklist)]), 1)

            data = json.loads(checklist.read_text())
            self.assertIn("snapshot_recorded", data["intake_and_discovery"])
            for section in ac.SECTIONS:
                for item in data[section]:
                    if section == "personas" and item == "adversarial-threat-actor":
                        ac.update_item(checklist, section, item, "COMPLETED", evidence="model-verification/model-leads.json")
                    elif section == "personas" and item != "forensic-systems-analyst":
                        continue
                    elif section == "surfaces" and item not in ("platform_runtime", "known_vulnerabilities"):
                        ac.update_item(checklist, section, item, "NOT_APPLICABLE", notes="Out of scope for test")
                    else:
                        ac.update_item(checklist, section, item, "COMPLETED", evidence="report.json")

            self.assertEqual(ac.main(["verify", "--checklist", str(checklist)]), 0)

    def test_rejects_stripped_checklist_skipped_gates_and_missing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            stripped = ws / "stripped.json"
            stripped.write_text(json.dumps({
                "personas": {"forensic-systems-analyst": {"status": "COMPLETED", "evidence": "nonexistent.json"}}
            }))
            errors = ac.verify_checklist(stripped, workspace=ws)
            self.assertTrue(any("missing checklist section" in e for e in errors))
            self.assertTrue(any("evidence path missing" in e for e in errors))

            checklist = ws / "full.json"
            ac.main(["init", "--checklist", str(checklist), "--target", "demo"])
            ac.update_item(checklist, "verification_gates", "validate_report", "NOT_APPLICABLE", notes="skip")
            errors = ac.verify_checklist(checklist)
            self.assertTrue(any("mandatory gate must be COMPLETED" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
