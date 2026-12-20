"""Exercise assessment rendering, finding parity, and advisory applicability.

Dependencies: render_assessment, validate_assessment, and synthetic local evidence.
Usage: python -m unittest tests/test_render_assessment.py -v
Index: assessment rendering, methodology, threat vectors, KnownVulnerabilityTests
"""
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
        self.assertIn("<ol>", page[:page.index("ai-limits-heading")])
        self.assertIn("Check findings and challenge exclusions.", page)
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

    def test_recommendations_and_technical_details(self) -> None:
        """Keep action summaries visible and escape each collapsed engineering note."""
        from validate_assessment import validate_assessment

        finding = dict(id="F-1", severity="HIGH", evidence_status="SUSPECTED",
                       verification="NOT_VERIFIED", operation_id="read")
        report = dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED",
                      findings=[finding])
        presentation = {"schema_version": 1, "sections": [
            METHOD,
            {"purpose": "overview", "heading": "Overview", "entries": [
                {"heading": "Access", "text": "Review access.", "technical_details": "GET /a?x&y"}]},
            {"purpose": "risk_summaries", "heading": "Risks", "entries": [
                {"heading": "Access risk", "text": "Check permissions.", "findings": ["F-1"],
                 "technical_details": ["Read <scope>", "Check grants"]}]},
            {"purpose": "recommendations", "heading": "Recommendations", "entries": [
                {"heading": "Limit access", "text": "Review who can read records.", "priority": "High",
                 "timeframe": "This week", "findings": ["F-1"], "technical_steps": ["Set <role>", "Check /a"]}]},
        ]}
        page = render(report, presentation=presentation)
        disclosure = '<details class="tech-details"><summary>Technical details</summary><ul>'
        for bullets in ("<li>GET /a?x&amp;y</li>", "<li>Read &lt;scope&gt;</li><li>Check grants</li>",
                        "<li>Set &lt;role&gt;</li><li>Check /a</li>"):
            self.assertIn(disclosure + bullets + "</ul></details>", page)
        card = page.split("<h3>Limit access</h3>", 1)[1].split("</div></div>", 1)[0]
        self.assertIn('<a class="id-pill" href="#F-1">F-1</a>', card)
        self.assertLess(card.index("Review who can read records."), card.index(disclosure))
        for label in ("Priority: High", "Timeframe: This week"):
            self.assertIn(f'<span class="badge b-status">{label}</span>', page)
        with tempfile.TemporaryDirectory() as tmp:
            html = Path(tmp) / "assessment.html"
            html.write_text(page, encoding="utf-8")
            self.assertEqual(validate_assessment(report, presentation, html), [])

    def test_empty_report_retains_assurance(self):
        page = render(dict(schema_version=2, assurance="NOT_ASSESSED", conclusion="NOT_ASSESSED", findings=[]))
        self.assertIn("NOT_ASSESSED", page)

    def test_unknown_classification_cannot_disappear(self):
        with self.assertRaises(ValueError):
            heatmap([dict(id="F1", severity="URGENT", evidence_status="SUSPECTED")])

    def test_risk_matrix_plots_active_findings_offline(self):
        import re
        from render_assessment import risk_matrix

        findings = [
            dict(id="CVE-2026-83099", severity="CRITICAL", evidence_status="NON LIQUET", verification="NOT_VERIFIED"),
            dict(id="F-2", severity="HIGH", evidence_status="CONFIRMED", verification="STATIC_PROVEN"),
            dict(id="F-3", severity="LOW", evidence_status="REFUTED", verification="STATIC_PROVEN"),
        ]
        summaries = {
            "CVE-2026-83099": {"heading": "CVE-2026-83099 — CVSS 10.0 (CRITICAL)", "text": "RCE."},
        }
        html = risk_matrix(findings, summaries)
        self.assertIn('href="#CVE-2026-83099"', html)
        self.assertIn(">10.0<", html)
        self.assertIn("CVSS 10.0", html)
        self.assertIn("CVSS score or severity midpoint", html)
        self.assertIn('href="#F-2"', html)
        self.assertNotIn('href="#F-3"', html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertIn("2 active findings plotted", html)

        # Stress test: 22 findings across all 3 columns including 10 tied Criticals.
        stress = []
        stress_sum = {}
        scores = [10.0, 9.9, 9.8, 9.8, 9.8, 9.8, 9.8, 9.8, 9.1, 9.0, 8.6, 8.1, 7.9, 7.5, 7.5, 7.4, 6.5, 6.1, 5.3]
        for i, sc in enumerate(scores):
            fid = f"S-{i}"
            sev = "CRITICAL" if sc >= 9.0 else "HIGH" if sc >= 7.0 else "MEDIUM"
            stress.append(dict(id=fid, severity=sev, evidence_status="NON LIQUET", verification="NOT_VERIFIED"))
            stress_sum[fid] = f"CVSS {sc:.1f}"
        stress.append(dict(id="S-SUSP", severity="MEDIUM", evidence_status="SUSPECTED", verification="NOT_VERIFIED"))
        stress_sum["S-SUSP"] = "CVSS 6.5"
        stress.append(dict(id="S-CONF", severity="LOW", evidence_status="CONFIRMED", verification="STATIC_PROVEN"))
        stress_sum["S-CONF"] = "CVSS 0.5"
        stress_html = risk_matrix(stress, stress_sum)
        coords = [(float(x), float(y)) for x, y in re.findall(r'<circle cx="([0-9.]+)" cy="([0-9.]+)"', stress_html)]
        self.assertEqual(len(coords), len(stress))
        for i, (x1, y1) in enumerate(coords):
            for x2, y2 in coords[i + 1 :]:
                self.assertGreaterEqual(((x1 - x2) ** 2 + (y1 - y2) ** 2) ** 0.5, 23.5)
        self.assertNotIn("http://", stress_html)
        self.assertNotIn("https://", stress_html)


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


KNOWN_VULN = {
    "advisory_id": "CVE-2026-21992",
    "heading": "CVE-2026-21992: Identity Manager REST WebServices",
    "text": "Oracle reports unauthenticated remote code execution in the named component.",
    "component": "Oracle Identity Manager",
    "component_family": "Oracle Fusion Middleware",
    "affected_versions": "12.2.1.4.0, 14.1.2.1.0",
    "vendor_source": "https://www.oracle.com/security-alerts/alert-cve-2026-21992.html",
    "vendor_severity": "9.8 (CVSS 3.1, as printed by Oracle)",
    "applicability": "POTENTIAL - VERSION UNVERIFIED",
    "deployed_version_evidence": "none: no production version or patch level supplied",
    "source_copy": "NOT EVIDENCED",
    "exposure": "Unknown: network reachability of the component is not evidenced.",
    "potential_consequence": "If present and reachable, an unauthenticated attacker could take over the component.",
    "validation_approach": "Owner supplies installed product versions and latest applied patch.",
    "remediation": "Apply the vendor fix for a supported release, or upgrade from an unsupported one.",
}


ADVISORY_METHOD = dict(METHOD, entries=[
    dict(entry, text=entry["text"] + " Vendor advisories were compared with component versions."
         " Every Oracle CPU and Security Alert for the component was enumerated and NVD was queried by product and version.")
    if entry["topic"] == "techniques" else entry
    for entry in METHOD["entries"]
])


class KnownVulnerabilityTests(unittest.TestCase):
    def presentation(self, **overrides):
        entry = dict(KNOWN_VULN, **overrides)
        return {"schema_version": 1, "sections": [METHOD, {
            "heading": "Known platform vulnerabilities",
            "purpose": "known_vulnerabilities",
            "entries": [entry],
        }]}

    def report(self, status="SUSPECTED"):
        finding = dict(id="F-1", severity="HIGH", evidence_status=status,
                       verification="STATIC_TRACE", operation_id="op.x")
        return dict(schema_version=2, assurance="PARTIAL", conclusion="FINDINGS_REPORTED",
                    findings=[finding])

    def test_potential_entry_renders_without_claiming_presence(self):
        from render_assessment import validate_presentation
        from validate_assessment import validate_assessment

        presentation = self.presentation()
        presentation["sections"][0] = ADVISORY_METHOD
        validate_presentation(presentation)
        report = self.report()
        page = render(report, presentation=presentation)
        start = page.index('<article class="known-vuln-card" data-advisory-id="CVE-2026-21992"')
        card = page[start:page.index("</article>", start)]
        for expected in ("POTENTIAL - VERSION UNVERIFIED", "12.2.1.4.0, 14.1.2.1.0",
                         "9.8 (CVSS 3.1, as printed by Oracle)", "NOT EVIDENCED",
                         "alert-cve-2026-21992.html"):
            self.assertIn(expected, card)
        self.assertNotIn(">CONFIRMED PRESENT<", card)
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "a.html"
            html_path.write_text(page, encoding="utf-8")
            self.assertEqual([e for e in validate_assessment(report, presentation, html_path)
                              if "risk summar" not in e], [])

    def test_excluded_component_requires_independent_deployment_reference(self) -> None:
        """Resolve the first-hand evidence for an excluded co-deployed component."""
        from evidence import reference
        from validate_assessment import validate_assessment

        presentation = self.presentation(applicability="NOT APPLICABLE",
                                         deployed_version_evidence="Vendor table omits deployed version")
        presentation["sections"][0] = ADVISORY_METHOD
        entry = presentation["sections"][1]["entries"][0]
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            report = self.report()
            errors = validate_assessment(report, presentation, evidence_root=ws)
            self.assertIn("independent deployment_ref", " ".join(errors))
            path = ws / "inventory.txt"
            path.write_text("Owner inventory records a fixed bundled component.")
            entry.update(deployed_version_evidence="Owner inventory records the fixed version.",
                         source_copy="OWNER STATEMENT", deployment_ref=reference(path, ws, source_kind="deployed_artifact"))
            self.assertEqual(validate_assessment(report, presentation, evidence_root=ws), [])
            path.unlink()
            self.assertIn("independent deployment_ref", " ".join(validate_assessment(report, presentation, evidence_root=ws)))

    def test_confirmed_presence_needs_production_evidence_and_confirmed_finding(self):
        from render_assessment import validate_presentation_consistency

        lab = self.presentation(applicability="CONFIRMED PRESENT", source_copy="LAB",
                                deployed_version_evidence="Lab image banner shows 14.1.2.1.0")
        errors = validate_presentation_consistency(lab, [])
        self.assertTrue(any("CVE-2026-21992" in e and "production" in e for e in errors))

        unlinked = self.presentation(applicability="CONFIRMED PRESENT", source_copy="PRODUCTION",
                                     deployed_version_evidence="Owner patch inventory 2026-12-02")
        errors = validate_presentation_consistency(unlinked, [])
        self.assertTrue(any("CONFIRMED finding" in e for e in errors))

    def test_missing_fields_and_duplicates_are_rejected(self):
        from render_assessment import validate_presentation, validate_presentation_consistency

        bad = self.presentation()
        del bad["sections"][1]["entries"][0]["vendor_source"]
        with self.assertRaisesRegex(ValueError, "is a required property"):
            validate_presentation(bad)

        dup = self.presentation()
        dup["sections"][1]["entries"].append(dict(KNOWN_VULN))
        errors = validate_presentation_consistency(dup, [])
        self.assertTrue(any("more than once" in e for e in errors))

    def test_known_vulnerability_section_requires_advisory_methodology(self):
        from render_assessment import validate_presentation_consistency

        presentation = self.presentation()
        errors = validate_presentation_consistency(presentation, [])
        self.assertTrue(any("methodology" in e and "advisor" in e for e in errors))

        presentation["sections"][0] = ADVISORY_METHOD
        errors = validate_presentation_consistency(presentation, [])
        self.assertFalse(any("advisor" in e and "methodology" in e for e in errors))


    def test_enumeration_statement_required_beyond_requester_supplied_advisory(self):
        from render_assessment import validate_presentation_consistency

        reconciled_only = dict(METHOD, entries=[
            dict(entry, text=entry["text"] + " Vendor advisories were compared with component versions.")
            if entry["topic"] == "techniques" else entry
            for entry in METHOD["entries"]
        ])
        presentation = self.presentation()
        presentation["sections"][0] = reconciled_only
        errors = validate_presentation_consistency(presentation, [])
        self.assertTrue(any("enumerated" in e for e in errors))

        presentation["sections"][0] = ADVISORY_METHOD
        errors = validate_presentation_consistency(presentation, [])
        self.assertFalse(any("enumerated" in e for e in errors))

    def test_two_advisories_for_one_product_both_render(self):
        from render_assessment import validate_presentation_consistency

        second = dict(KNOWN_VULN, advisory_id="CVE-0000-00001", heading="Placeholder second advisory",
                      component="Oracle Forms", affected_versions="14.1.2.0.0")
        presentation = self.presentation()
        presentation["sections"][0] = ADVISORY_METHOD
        presentation["sections"][1]["entries"].append(second)
        self.assertEqual([], validate_presentation_consistency(presentation, []))
