import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from render_assessment import heatmap, render


METHOD = {"heading": "How this assessment was done", "purpose": "methodology", "entries": [
    {"topic": t, "heading": t.title(), "text": f"Plain-language {t}."}
    for t in ("scope", "techniques", "verification", "risk_areas")]}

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

    def test_methodology_panel_default_and_override(self):
        from render_assessment import validate_presentation
        from validate_assessment import validate_presentation as check
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="INCONCLUSIVE", findings=[])
        page = render(report)
        self.assertIn("How this assessment was done", page)
        self.assertLess(page.index("methodology-heading"), page.index("ai-limits-heading"))
        self.assertLess(page.index("ai-limits-heading"), page.index('id="view-overview"'))
        self.assertIn("guardrail block notifications", page)
        self.assertIn("cannot, by itself, establish", page)
        self.assertIn("lower bound", page)
        custom = {"schema_version": 1, "sections": [
            {"heading": "Scope <b>", "purpose": "methodology",
             "entries": [dict(e) for e in METHOD["entries"]]},
            {"heading": "Context", "purpose": "overview", "entries": [{"heading": "Note", "text": "Body"}]}]}
        validate_presentation(custom)
        page = render(report, presentation=custom)
        self.assertIn("Scope &lt;b&gt;", page)
        self.assertNotIn("methodology-heading", page)
        self.assertIn("ai-limits-heading", page)
        self.assertNotIn('data-view="view-sec-', page)
        self.assertIn("Context", page[page.index('id="view-overview"'):])
        topics = [e["topic"] for e in custom["sections"][0]["entries"]]
        self.assertEqual(topics, ["scope", "techniques", "verification", "risk_areas"])
        self.assertLess(page.index("Plain-language scope."), page.index('id="view-overview"'))
        missing = {"schema_version": 1, "sections": [custom["sections"][1]]}
        with self.assertRaisesRegex(ValueError, "(?i)methodology"):
            validate_presentation(missing)
        self.assertTrue(any("methodology" in e for e in check(missing, report, check_risk_coverage=False)))
        partial = {"schema_version": 1, "sections": [dict(METHOD, entries=METHOD["entries"][:2])]}
        with self.assertRaisesRegex(ValueError, "verification, risk_areas"):
            validate_presentation(partial)
        custom["sections"][0]["entries"][0]["findings"] = ["F-1"]
        with self.assertRaises(ValueError):
            validate_presentation(custom)
        self.assertTrue(any("methodology" in e for e in check(custom, report, check_risk_coverage=False)))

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
            return {"schema_version": 1, "sections": [METHOD, {"heading": "Risks", "purpose": "risk_summaries",
                    "entries": [{"heading": ident, "text": "Plain language summary", "findings": [ident]} for ident in ids]}]}

        complete = presentation(["F-1", "F-2"])
        validate_presentation(complete)
        self.assertIn("Plain language summary", render(report, presentation=complete))
        with self.assertRaisesRegex(ValueError, "F-2"):
            render(report, presentation=presentation(["F-1"]))
        with self.assertRaisesRegex(ValueError, "Duplicate.*F-1"):
            render(report, presentation=presentation(["F-1", "F-1"]))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            render(report, presentation={"schema_version": 1, "sections": [METHOD, {"heading": "Risks", "purpose": "risk_summaries",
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
        narrative = {"schema_version": 1, "sections": [METHOD, {"heading": "Owner questions",
                     "entries": [{"heading": "Policy scope", "text": "Check <role>.", "findings": ["F-1"]}]}]}
        validate_presentation(narrative)
        first = render(combined, presentation=narrative)
        self.assertEqual(first, render(combined, presentation=narrative))
        self.assertIn("Check &lt;role&gt;.", first)
        self.assertIn('href="#F-1"', first)
        narrative["sections"][1]["entries"][0]["findings"] = ["missing"]
        with self.assertRaisesRegex(ValueError, "missing"):
            render(combined, presentation=narrative)
        with self.assertRaises(ValueError):
            combine_reports([report, dict(report, assurance="VERIFIED_SCOPE")])

    def test_filter_controls_and_inline_risk_summary(self):
        findings = [
            dict(id="F-1", severity="HIGH", evidence_status="CONFIRMED",
                 verification="STATIC_PROVEN", operation_id="op.auth", category="AUTHZ-BYPASS"),
        ]
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED", findings=findings)
        presentation = {
            "schema_version": 1,
            "sections": [METHOD, {"heading": "Risks", "purpose": "risk_summaries",
                          "entries": [{"heading": "F-1", "text": "Plain explanation.", "findings": ["F-1"]}]}],
        }
        page = render(report, presentation=presentation)
        for expected in ('id="f-sev"', 'id="f-stat"', 'id="f-cat"', 'id="f-kw"',
                         'data-severity="HIGH"', 'data-status="CONFIRMED"', 'data-category="AUTHZ-BYPASS"',
                         '<dt>Category</dt><dd>AUTHZ-BYPASS</dd>',
                         '<dt>Plain-language summary</dt><dd>Plain explanation.</dd>',
                         'Showing 1 of 1 findings'):
            self.assertIn(expected, page)

    def test_summary_and_question_classifications_are_checked(self):
        from render_assessment import validate_presentation_consistency

        finding = dict(id="F-1", severity="HIGH", evidence_status="CONFIRMED",
                       verification="DYNAMIC_REPRODUCED", operation_id="op.auth")
        presentation = {
            "schema_version": 1,
            "sections": [METHOD, 
                {
                    "heading": "Open questions",
                    "purpose": "questions",
                    "entries": [{
                        "heading": "OQ-01 · Pending",
                        "text": "Collect grants.",
                        "findings": ["F-1"],
                        "question_status": "open",
                    }],
                },
                {
                    "heading": "Risks",
                    "purpose": "risk_summaries",
                    "entries": [{
                        "heading": "F-1 summary",
                        "text": "Plain explanation.",
                        "findings": ["F-1"],
                        "severity": "HIGH",
                        "evidence_status": "CONFIRMED",
                    }],
                },
            ],
        }
        self.assertEqual(validate_presentation_consistency(presentation, [finding]), [])
        presentation["sections"][2]["entries"][0]["severity"] = "LOW"
        self.assertTrue(any("severity" in error for error in validate_presentation_consistency(presentation, [finding])))
        presentation["sections"][2]["entries"][0]["severity"] = "HIGH"
        presentation["sections"][1]["entries"][0]["question_status"] = "answered"
        self.assertTrue(any("Open question" in error for error in validate_presentation_consistency(presentation, [finding])))

    def test_rendered_assessment_contains_machine_readable_counts_and_source_snapshot(self):
        finding = dict(id="F-1", severity="HIGH", evidence_status="CONFIRMED",
                       verification="STATIC_PROVEN", operation_id="op.auth")
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED",
                      findings=[finding],
                      source_snapshot={"id": "commit-abc123", "description": "Reviewed snapshot"},
                      handling={"marking": "INTERNAL", "distribution": "Security team"})
        page = render(report)
        self.assertIn('id="assessment-counts"', page)
        self.assertIn("commit-abc123", page)
        self.assertIn("INTERNAL", page)

    def test_question_cards_use_question_state_not_linked_finding_status(self):
        finding = dict(id="F-1", severity="HIGH", evidence_status="CONFIRMED",
                       verification="STATIC_PROVEN", operation_id="op.auth")
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED", findings=[finding])
        presentation = {
            "schema_version": 1,
            "sections": [METHOD, {
                "heading": "Open questions",
                "purpose": "questions",
                "entries": [{
                    "heading": "OQ-01 · Pending grant evidence",
                    "text": "Need production grants.",
                    "question_status": "open",
                    "findings": ["F-1"],
                }],
            }],
        }
        page = render(report, presentation=presentation)
        section = page.split('<h3>OQ-01 · Pending grant evidence</h3>', 1)[0]
        card = section.rsplit('<div class="info-card', 1)[1]
        self.assertIn("OPEN QUESTION", card)
        self.assertNotIn(">CONFIRMED<", card)

    def test_threat_vectors_render_structured_status_and_evidence_gates(self):
        from render_assessment import validate_presentation

        finding = dict(id="F-1", severity="HIGH", evidence_status="CONFIRMED",
                       verification="DYNAMIC_REPRODUCED", operation_id="op.direct")
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED",
                      findings=[finding])
        vector = {
            "vector_id": "TV-1",
            "heading": "Direct database bootstrap",
            "text": "A valid session can reach the bootstrap outside Forms.",
            "status": "CONFIRMED MECHANISM",
            "evidence_confidence": "HIGH",
            "current_severity": "HIGH",
            "potential_severity": "CRITICAL",
            "established": "A direct client retained activated roles.",
            "unresolved": "The effective object and record reach is unknown.",
            "potential_consequence": "Restricted data or operations may be reachable outside Forms.",
            "prerequisites": "Valid user credentials and effective bootstrap grants.",
            "security_boundary": "Oracle-independent authorization for the authenticated user.",
            "evidence_required": "Effective grants plus approved non-destructive capability matrix.",
            "validation_approach": "Compare direct-session results with the Forms authorization intent.",
            "confirms": "A specific restricted capability is accepted from the direct session.",
            "refutes": "Oracle denies the same capability independently of Forms.",
            "findings": ["F-1"],
        }
        presentation = {
            "schema_version": 1,
            "sections": [METHOD, {
                "heading": "Threat vectors",
                "purpose": "threat_vectors",
                "entries": [vector],
            }],
        }

        validate_presentation(presentation)
        page = render(report, presentation=presentation)
        start = page.index('<article class="threat-vector-card" data-vector-id="TV-1"')
        card = page[start:page.index("</article>", start)]
        for expected in (
            "CONFIRMED MECHANISM",
            "Evidence confidence",
            "HIGH",
            "Current severity",
            "Potential severity",
            "CRITICAL",
            "What remains unresolved",
            "Oracle-independent authorization",
            "What would confirm",
            "What would refute",
            'href="#F-1"',
        ):
            self.assertIn(expected, card)
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "assessment.html"
            html_path.write_text(page, encoding="utf-8")
            from validate_assessment import validate_assessment
            self.assertEqual(validate_assessment(report, presentation, html_path), [])

    def test_threat_vectors_require_complete_evidence_gate_fields(self):
        from render_assessment import validate_presentation, validate_presentation_consistency

        incomplete = {
            "schema_version": 1,
            "sections": [METHOD, {
                "heading": "Threat vectors",
                "purpose": "threat_vectors",
                "entries": [{
                    "heading": "Reports",
                    "text": "Report identity is not established.",
                    "vector_id": "TV-3",
                    "status": "HYPOTHESIS - NOT TESTED",
                }],
            }],
        }
        with self.assertRaisesRegex(ValueError, "is a required property"):
            validate_presentation(incomplete)

        hypothesis = dict(
            incomplete["sections"][1]["entries"][0],
            evidence_confidence="LOW",
            current_severity="HIGH",
            potential_severity="CRITICAL",
            established="Reports are submitted to a configured server.",
            unresolved="The runtime database identity is unknown.",
            potential_consequence="A broader identity could return protected data.",
            prerequisites="A shared account and missing requester-context checks.",
            security_boundary="Report-time requester authorization.",
            evidence_required="Runtime connection and privilege evidence.",
            validation_approach="Trace one approved synthetic report request.",
            confirms="A broader account returns a denied case.",
            refutes="The requester's policy is independently reconstructed.",
        )
        complete = {"schema_version": 1, "sections": [METHOD, {
            "heading": "Threat vectors",
            "purpose": "threat_vectors",
            "entries": [hypothesis],
        }]}
        validate_presentation(complete)
        errors = validate_presentation_consistency(complete, [])
        self.assertTrue(any("NOT RATED" in error for error in errors))
