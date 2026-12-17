"""Tests for the coverage ledger, secret handling and independent-review records.

Dependencies: audit_records and synthetic temporary workspaces.
Usage: python3 -m unittest tests/test_audit_records.py -v
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import audit_records as rec


class AuditRecordsTests(unittest.TestCase):
    def test_missing_records_fail_and_complete_records_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            self.assertEqual(len(rec.verify_workspace(ws)), 3)
            rec.ledger_init(ws, ["a.sql", "surface:legacy_forms"])
            self.assertTrue(any("no final disposition" in e for e in rec.ledger_errors(ws)))
            rec.ledger_set(ws, "a.sql", "ANALYZED", "")
            rec.ledger_set(ws, "surface:legacy_forms", "EXCLUDED", "owner decision in intake")
            (ws / "src").mkdir()
            rec.scan_secrets(ws, ws / "src", "internal")
            rec.set_review(ws, "performed", "second context reviewed findings F-1..F-3", reviewer="fresh-context agent")
            self.assertEqual(rec.verify_workspace(ws), [])

    def test_declined_unit_needs_hash_and_caps_assurance(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            rec.ledger_set(ws, "plsql/pkg.sql", "DECLINED_BY_MODEL", "model returned a safety-policy message")
            self.assertTrue(any("refusal text hash" in e for e in rec.ledger_errors(ws)))
            rec.ledger_set(ws, "plsql/pkg.sql", "DECLINED_BY_MODEL", "model returned a safety-policy message", refusal_text="I can't help with that")
            self.assertEqual(rec.ledger_errors(ws), [])
            (ws / "report.json").write_text(json.dumps({"assurance": "VERIFIED_SCOPE", "conclusion": "FINDINGS_REPORTED"}), encoding="utf-8")
            self.assertTrue(any("forbid VERIFIED_SCOPE" in e for e in rec.ledger_errors(ws)))
            (ws / "report.json").write_text(json.dumps({"assurance": "PARTIAL", "conclusion": "FINDINGS_REPORTED"}), encoding="utf-8")
            self.assertEqual(rec.ledger_errors(ws), [])

    def test_secret_hits_are_masked_and_need_disposition(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            src = ws / "src"
            src.mkdir()
            canary = "c4n4ry-value-0001"
            (src / "app.properties").write_text(f"db.user=app\ndb.password={canary}\n", encoding="utf-8")
            files_scanned, hit_count = rec.scan_secrets(ws, src, "internal")
            self.assertEqual((files_scanned, hit_count), (1, 1))
            record = json.loads((ws / "handling.json").read_text(encoding="utf-8"))
            self.assertEqual(record["exit_code"], 1)
            self.assertEqual(record["hits"][0]["path"], "app.properties")
            self.assertEqual(record["hits"][0]["line"], 2)
            self.assertNotIn(canary, (ws / "handling.json").read_text(encoding="utf-8"))
            self.assertTrue(any("UNREVIEWED" in e for e in rec.handling_errors(ws)))
            self.assertEqual(rec.main(["hit-set", "--workspace", str(ws), "--path", "app.properties", "--line", "2",
                                       "--disposition", "ROTATION_RECOMMENDED"]), 0)
            self.assertEqual(rec.handling_errors(ws), [])
            rec.scan_secrets(ws, src, "internal")
            kept = json.loads((ws / "handling.json").read_text(encoding="utf-8"))["hits"][0]["disposition"]
            self.assertEqual(kept, "ROTATION_RECOMMENDED")

    def test_not_run_review_blocks_verified_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            rec.set_review(ws, "not_run", "single agent")
            (ws / "report.json").write_text(json.dumps({"assurance": "VERIFIED_SCOPE", "conclusion": "FINDINGS_REPORTED"}), encoding="utf-8")
            self.assertTrue(any("requires an independent review" in e for e in rec.review_errors(ws)))
            with self.assertRaises(ValueError):
                rec.set_review(ws, "performed", "scope", reviewer="")


if __name__ == "__main__":
    unittest.main()
