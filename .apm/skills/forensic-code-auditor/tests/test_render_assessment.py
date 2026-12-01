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


    def test_risk_summaries_require_complete_unique_finding_coverage(self):
        from render_assessment import validate_presentation

        findings = [
            dict(id="F-1", severity="HIGH", evidence_status="SUSPECTED", verification="NOT_VERIFIED", operation_id="A"),
            dict(id="F-2", severity="MEDIUM", evidence_status="NON LIQUET", verification="NOT_VERIFIED", operation_id="B"),
        ]
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED", findings=findings)
        def presentation(ids):
            return {"schema_version": 1, "sections": [{"heading": "Risks", "purpose": "risk_summaries",
                    "entries": [{"heading": ident, "text": "Plain language summary", "findings": [ident]} for ident in ids]}]}

        complete = presentation(["F-1", "F-2"])
        validate_presentation(complete)
        self.assertIn("Plain language summary", render(report, presentation=complete))
        with self.assertRaisesRegex(ValueError, "F-2"):
            render(report, presentation=presentation(["F-1"]))
        with self.assertRaisesRegex(ValueError, "Duplicate.*F-1"):
            render(report, presentation=presentation(["F-1", "F-1"]))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            render(report, presentation={"schema_version": 1, "sections": [{"heading": "Risks", "purpose": "risk_summaries",
                  "entries": [{"heading": "Combined", "text": "Summary", "findings": ["F-1", "F-2"]}]}]})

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

    def test_bypass_matrix_renders_classes_statuses_and_finding_links(self):
        finding = dict(id="F-1", severity="HIGH", evidence_status="CONFIRMED",
                       verification="STATIC_PROVEN", operation_id="op.view_record")
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED", findings=[finding],
                      bypass_matrix=[
                          dict(operation_id="op.view_record", control="menu item visibility",
                               control_class="A", actor="authenticated low-priv user",
                               actor_holds="own <DB> login", primitive="skip",
                               hypothesis="call the form directly, bypassing the menu",
                               prerequisite="form performs no server-side check",
                               status="tested", evidence="confirmed via previewer", finding_id="F-1"),
                          dict(operation_id="op.view_record", control="database grant",
                               control_class="C", actor="DBA", actor_holds="schema access",
                               primitive="direct-call", hypothesis="unrelated hypothesis",
                               prerequisite="n/a", status="untested", evidence="not yet checked"),
                      ])
        page = render(report)
        self.assertIn("Bypass Matrix", page)
        self.assertIn('<span class="nav-count">2</span>', page)
        self.assertIn("op.view_record", page)
        self.assertIn("menu item visibility", page)
        self.assertIn("call the form directly, bypassing the menu", page)
        self.assertIn("confirmed via previewer", page)
        self.assertIn("&lt;DB&gt;", page)
        self.assertNotIn("<DB>", page)
        self.assertIn('class="cls-badge cls-a"', page)
        self.assertIn('class="cls-badge cls-c"', page)
        self.assertIn('class="status-badge st-tested"', page)
        self.assertIn('class="status-badge st-untested"', page)
        self.assertIn('href="#F-1"', page)
        self.assertIn("Hypothesis only", page)

    def test_bypass_matrix_absent_or_empty_renders_nothing(self):
        base = dict(schema_version=2, assurance="PARTIAL", conclusion="NO_FINDINGS_IN_VERIFIED_SCOPE", findings=[])
        self.assertNotIn("Bypass Matrix", render(base))
        self.assertNotIn("Bypass Matrix", render(dict(base, bypass_matrix=[])))

    def test_bypass_matrix_rejects_unknown_finding_reference(self):
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="NO_FINDINGS_IN_VERIFIED_SCOPE", findings=[],
                      bypass_matrix=[dict(operation_id="op.x", control="c", control_class="A", actor="a",
                                          actor_holds="h", primitive="skip", hypothesis="h", prerequisite="p",
                                          status="tested", evidence="e", finding_id="missing")])
        with self.assertRaisesRegex(ValueError, "missing"):
            render(report)

    def test_bypass_matrix_rejects_unknown_classification(self):
        from render_assessment import bypass_matrix_table

        base = dict(operation_id="op.x", control="c", actor="a", actor_holds="h", primitive="skip",
                   hypothesis="h", prerequisite="p", evidence="e")
        with self.assertRaises(ValueError):
            bypass_matrix_table([dict(base, control_class="Z", status="tested")], set())
        with self.assertRaises(ValueError):
            bypass_matrix_table([dict(base, control_class="A", status="maybe")], set())

    def test_filter_controls_and_inline_risk_summary(self):
        findings = [
            dict(id="F-1", severity="HIGH", evidence_status="CONFIRMED",
                 verification="STATIC_PROVEN", operation_id="op.auth", category="AUTHZ-BYPASS"),
        ]
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED", findings=findings)
        presentation = {
            "schema_version": 1,
            "sections": [{"heading": "Risks", "purpose": "risk_summaries",
                          "entries": [{"heading": "F-1", "text": "Plain explanation.", "findings": ["F-1"]}]}],
        }
        page = render(report, presentation=presentation)
        for expected in ('id="f-sev"', 'id="f-stat"', 'id="f-cat"', 'id="f-kw"',
                         'data-severity="HIGH"', 'data-status="CONFIRMED"', 'data-category="AUTHZ-BYPASS"',
                         '<dt>Category</dt><dd>AUTHZ-BYPASS</dd>',
                         '<dt>Plain-language summary</dt><dd>Plain explanation.</dd>',
                         'Showing 1 of 1 findings'):
            self.assertIn(expected, page)
