import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from render_assessment import heatmap, render


class AssessmentTests(unittest.TestCase):
    def test_classification_and_escaping(self):
        finding = dict(id="F-1", severity="HIGH", evidence_status="NON LIQUET",
                       verification="NOT_VERIFIED", operation_id="<script>", unresolved=["Need grants"])
        refuted = dict(finding, id="F-2", evidence_status="REFUTED")
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="INCONCLUSIVE",
                      findings=[finding, refuted])
        dashboard = heatmap(report["findings"])
        self.assertIn('href="#F-1"', dashboard)
        self.assertNotIn('href="#F-2"', dashboard)
        page = render(report)
        for expected in ("PARTIAL", "INCONCLUSIVE", "Need grants", "REFUTED", 'id="F-2"', "&lt;script&gt;"):
            self.assertIn(expected, page)
        self.assertNotIn("<script>", page)

    def test_empty_report_retains_assurance(self):
        page = render(dict(schema_version=2, assurance="NOT_ASSESSED", conclusion="NOT_ASSESSED", findings=[]))
        self.assertIn("NOT_ASSESSED", page)

    def test_unknown_classification_cannot_disappear(self):
        with self.assertRaises(ValueError):
            heatmap([dict(id="F1", severity="URGENT", evidence_status="SUSPECTED")])

    def test_optional_design_assets_are_embedded_for_offline_use(self):
        with tempfile.TemporaryDirectory() as directory:
            assets = Path(directory)
            (assets / "fonts").mkdir()
            (assets / "icons").mkdir()
            for font in ("Regular", "Bold"):
                (assets / "fonts" / f"BCSans-{font}.woff2").write_bytes(b"font")
            (assets / "icons/bc-logo.png").write_bytes(b"logo")
            (assets / "fonts/LICENSE").write_text("Font terms")
            (assets / "colors_and_type.css").write_text("@import url(external); :root{--color-danger-bg:pink}")
            page = render(dict(schema_version=2, assurance="PARTIAL", conclusion="INCONCLUSIVE", findings=[]),
                          title="Audit <draft>", design_assets=assets)
        for expected in ("Audit &lt;draft&gt;", "data:font/woff2", "data:image/png",
                         "--color-danger-bg:pink", "First Nations", "Font terms"):
            self.assertIn(expected, page)
        self.assertNotIn("@import", page)

    def test_narrative_and_multiple_reports_render_deterministically(self):
        from render_assessment import combine_reports, validate_presentation

        finding = dict(id="F-1", severity="HIGH", evidence_status="NON LIQUET",
                       verification="NOT_VERIFIED", operation_id="Read records")
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED", findings=[])
        combined = combine_reports([report, dict(report, findings=[finding])])
        narrative = {"schema_version": 1, "sections": [{"heading": "Owner questions",
                     "entries": [{"heading": "Policy scope", "text": "Check <role>.", "findings": ["F-1"]}]}]}
        validate_presentation(narrative)
        first = render(combined, presentation=narrative)
        self.assertEqual(first, render(combined, presentation=narrative))
        self.assertIn("Check &lt;role&gt;.", first)
        self.assertIn('href="#F-1"', first)
        narrative["sections"][0]["entries"][0]["findings"] = ["missing"]
        with self.assertRaisesRegex(ValueError, "missing"):
            render(combined, presentation=narrative)
        with self.assertRaises(ValueError):
            combine_reports([report, dict(report, assurance="VERIFIED_SCOPE")])
