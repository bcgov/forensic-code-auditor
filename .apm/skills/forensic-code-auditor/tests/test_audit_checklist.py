"""Regression tests for mandatory gates and artifact reconciliation.

Dependencies: audit_checklist, evidence, and synthetic local workspace files.
Usage: python3 -m unittest tests/test_audit_checklist.py -v
Index: AuditChecklistTests
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from evidence import reference
import audit_checklist as ac
import audit_records as rec


def write_records(ws):
    """Create the delivery records that checklist verification now requires."""
    rec.ledger_init(ws, ["surface:platform_runtime"])
    rec.ledger_set(ws, "surface:platform_runtime", "ANALYZED", "")
    (ws / "src").mkdir(exist_ok=True)
    rec.scan_secrets(ws, ws / "src", "synthetic")
    rec.set_review(ws, "not_run", "unit test")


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

    def test_declared_system_with_incomplete_cve_enumeration_blocks_delivery(self):
        import platform_advisories as pa

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            checklist = ws / "audit-checklist.json"
            ac.init_checklist(checklist, "oracle-forms")
            self.assertFalse(any("platform-advisories" in e for e in ac.verify_checklist(checklist, workspace=ws)))
            pa.declare_component(
                ws / "platform-advisories.json", "Oracle Forms", "12.2.1.3.0",
                role="deployed", source_copy="OWNER STATEMENT",
            )
            errors = ac.verify_checklist(checklist, workspace=ws)
            self.assertTrue(any("platform-advisories: Oracle Forms 12.2.1.3.0: enumeration incomplete" in e for e in errors))
            self.assertTrue(any("Oracle WebLogic Server unknown: enumeration incomplete" in e for e in errors))

    def test_executive_review_requires_completion_and_evidence(self) -> None:
        """Apply the template's mandatory completion rules to the pre-render review."""
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            checklist = workspace / "checklist.json"
            data = ac.init_checklist(checklist, "synthetic")
            key = "executive_summary_and_recommendations_reviewed"
            label = f"verification_gates.{key}"
            self.assertEqual(data["verification_gates"][key]["status"], "PENDING")
            self.assertIn(f"{label}: still PENDING", ac.verify_checklist(checklist))
            ac.update_item(checklist, "verification_gates", key, "COMPLETED")
            self.assertIn(f"{label}: COMPLETED requires evidence", ac.verify_checklist(checklist))
            (workspace / "review.txt").write_text("Reviewed summary and actions.", encoding="utf-8")
            ac.update_item(checklist, "verification_gates", key, "COMPLETED", evidence="review.txt")
            self.assertFalse(any(label in error for error in ac.verify_checklist(checklist, workspace=workspace)))

    def test_prior_experiment_and_component_exclusions(self) -> None:
        """Carry contradictory leads forward or resolve each with independent evidence."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            write_records(ws)
            checklist = ws / "audit-checklist.json"
            data = ac.init_checklist(checklist, "synthetic")
            evidence = ws / "review.txt"
            evidence.write_text("Review completed.")
            for section in ac.SECTIONS:
                for entry in data[section].values():
                    entry.update(status="COMPLETED", evidence=evidence.name)
            prior = data["intake_and_discovery"]["prior_evidence_inventoried"]
            review = data["verification_gates"]["exclusion_decisions_reviewed"]
            ident = "ADV-12"
            experiment = "experiments/loaded-component.txt"
            (ws / "experiments").mkdir()
            (ws / experiment).write_text("Co-deployed component was loaded in the earlier image.")
            prior["leads"] = [{"id": ident, "evidence": experiment}]
            checklist.write_text(json.dumps(data))
            card = {"advisory_id": ident, "component": "bundled service",
                    "applicability": "POTENTIAL - VERSION UNVERIFIED"}
            inventory = ws / "platform-advisories.json"
            inventory.write_text(json.dumps({"advisories": [card]}))
            section = {"purpose": "known_vulnerabilities", "entries": []}
            assessment = ws / "assessment.json"
            assessment.write_text(json.dumps({"sections": [section]}))
            self.assertIn("prior evidence lead missing", " ".join(ac.verify_checklist(checklist, workspace=ws)))
            section["entries"].append(card)
            assessment.write_text(json.dumps({"sections": [section]}))
            self.assertEqual(ac.verify_checklist(checklist, workspace=ws), [])

            card.update(applicability="ADVISORY-NOT-APPLICABLE")
            inventory.write_text(json.dumps({"advisories": [card]}))
            card.update(applicability="NOT APPLICABLE", deployed_version_evidence="Vendor omits this version")
            assessment.write_text(json.dumps({"sections": [section]}))
            errors = " ".join(ac.verify_checklist(checklist, workspace=ws))
            self.assertIn("missing exclusion decision", errors)
            self.assertIn("requires deployed_version_evidence", errors)
            self.assertIn("requires independent deployment evidence", errors)

            manifest = ws / "manifest.txt"
            manifest.write_text("Current deployment replaced the previously loaded component.")
            card["deployment_ref"] = reference(manifest, ws, source_kind="deployed_artifact")
            card["deployed_version_evidence"] = "Current image manifest records the replacement."
            assessment.write_text(json.dumps({"sections": [section]}))
            review["notes"] = f"{ident}: current image replaces the component."
            checklist.write_text(json.dumps(data))
            self.assertIn("must address prior evidence", " ".join(ac.verify_checklist(checklist, workspace=ws)))
            review["notes"] += f" {experiment} observed the retired image."
            checklist.write_text(json.dumps(data))
            self.assertEqual(ac.verify_checklist(checklist, workspace=ws), [])
            manifest.write_text("different snapshot")
            self.assertTrue(ac.verify_checklist(checklist, workspace=ws))

    def test_report_only_exclusion_and_exact_review_id(self) -> None:
        """Require a reviewed finding ID and independently pinned evidence."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            write_records(ws)
            checklist = ws / "audit-checklist.json"
            data = ac.init_checklist(checklist, "synthetic")
            for section in ac.SECTIONS:
                for entry in data[section].values():
                    entry.update(status="COMPLETED", evidence="report.json")
            gate = data["verification_gates"]["exclusion_decisions_reviewed"]
            gate["notes"] = "F-10 reviewed the replacement deployment."
            checklist.write_text(json.dumps(data))
            artifact = ws / "replacement.txt"
            artifact.write_text("Current component manifest")
            ref = reference(artifact, ws, source_kind="deployed_artifact")
            finding = {"id": "F-1", "evidence_status": "REFUTED", "proof": [ref]}
            (ws / "report.json").write_text(json.dumps({"findings": [finding]}))
            self.assertIn("F-1: missing exclusion decision", ac.verify_checklist(checklist, workspace=ws))
            gate["exclusion_decisions"] = [{"id": "F-1", "disposition": "Current manifest verifies replacement."}]
            checklist.write_text(json.dumps(data))
            self.assertEqual(ac.verify_checklist(checklist, workspace=ws), [])
            ref["source_kind"] = "vendor_advisory"
            (ws / "report.json").write_text(json.dumps({"findings": [finding]}))
            self.assertIn("independent proof", " ".join(ac.verify_checklist(checklist, workspace=ws)))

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
