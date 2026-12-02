import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from render_assessment import render
from validate_assessment import combine_reports, validate_assessment
from test_validator_v2 import golden


METHOD = {"heading": "How this assessment was done", "purpose": "methodology", "entries": [
    {"topic": t, "heading": t.title(), "text": f"Plain-language {t}."}
    for t in ("scope", "techniques", "verification", "risk_areas")]}

class ValidateAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = golden(self.root)

    def test_counts_heatmap_and_questions_match(self):
        presentation = {
            "schema_version": 1,
            "sections": [METHOD, 
                {"heading": "Key decisions", "entries": [{"heading": "Decision", "text": "Review."}]},
                {"heading": "1 open question", "purpose": "questions", "entries": [
                    {"heading": "OQ-01 · Pending", "text": "Get grants.", "question_status": "open"}
                ]},
                {"heading": "Closed question", "purpose": "questions", "entries": [
                    {"heading": "OQ-02 · Answered", "text": "Evidence exists.", "question_status": "answered"}
                ]},
            ],
        }
        html = self.root / "assessment.html"
        html.write_text(render(self.report, presentation=presentation))
        self.assertEqual(validate_assessment(self.report, presentation, html), [])

    def test_detects_rendered_count_tampering(self):
        presentation = {"schema_version": 1, "sections": [METHOD, 
            {"heading": "Overview", "entries": [{"heading": "Overview", "text": "Partial."}]}
        ]}
        html = self.root / "assessment.html"
        page = render(self.report, presentation=presentation)
        page = page.replace('"total":0', '"total":99')
        html.write_text(page)
        self.assertTrue(any("total finding count" in error for error in validate_assessment(self.report, presentation, html)))

    def test_detects_answered_question_in_open_section(self):
        presentation = {"schema_version": 1, "sections": [METHOD, {
            "heading": "1 open question",
            "purpose": "questions",
            "entries": [{"heading": "OQ-01 · Answered", "text": "Done.", "question_status": "answered"}],
        }]}
        with self.assertRaisesRegex(ValueError, "cannot contain answered"):
            validate_assessment(self.report, presentation)

    def test_detects_open_question_heading_count_drift(self):
        presentation = {"schema_version": 1, "sections": [METHOD, {
            "heading": "2 open questions",
            "purpose": "questions",
            "entries": [{"heading": "OQ-01 · Pending", "text": "Need grants.", "question_status": "open"}],
        }]}
        self.assertTrue(any("open question count" in error for error in validate_assessment(self.report, presentation)))

    def test_combines_additional_reports_without_duplicating_ids(self):
        second = dict(self.report, findings=[
            dict(id="F-2", severity="LOW", evidence_status="REFUTED",
                 verification="STATIC_PROVEN", operation_id="op.other")
        ])
        combined = combine_reports([self.report, second])
        self.assertEqual([finding["id"] for finding in combined["findings"]], ["F-2"])
        second["assurance"] = "PARTIAL"
        with self.assertRaisesRegex(ValueError, "assurance"):
            combine_reports([self.report, second])


if __name__ == "__main__":
    unittest.main()
