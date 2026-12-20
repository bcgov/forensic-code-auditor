"""Deterministic regression and invariant tests for scripts/remediation_policy.py.

Key Input Dependencies:
    - scripts/remediation_policy.py
    - scripts/render_assessment.py
    - scripts/validate_assessment.py
    - assets/templates/remediation-policy.schema.json
    - assets/assessment/dashboard-d3.js

Usage:
    python3 -m unittest tests/test_remediation_policy.py -v

Index:
    RemediationScenarioTests, TypedClosureTests, RemediationInvariantTests,
    DashboardParityTests
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL_ROOT / "scripts"))

import jsonschema
from remediation_policy import (
    PRIORITY_RANK,
    PolicyConfig,
    evaluate_assessment,
    evaluate_vulnerability,
)
from render_assessment import render
from validate_assessment import validate_assessment

SCHEMA = json.loads((SKILL_ROOT / "assets/templates/remediation-policy.schema.json").read_text(encoding="utf-8"))
CFG = PolicyConfig(reference_date="2026-12-19")


def _valid_closure(cve: str, proposition: str, asset: str = "forms-prod-01") -> dict[str, str]:
    """Build a valid, fresh, affirmative typed closure evidence object."""
    return {
        "artifact": "opatch-lsinventory-2026-12-18.txt",
        "proposition": proposition,
        "target_cve": cve,
        "target_asset": asset,
        "collected_at": "2026-12-18",
        "provenance": "opatch_lsinventory",
        "verdict": "AFFIRMATIVE",
    }


class RemediationScenarioTests(unittest.TestCase):
    """Verify all 11 mandatory regression scenarios."""

    def test_01_cvss_10_demonstrated_exploit_unknown_patch(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-01",
                "cvss_score": 10.0,
                "exploit_maturity": "DEMONSTRATED_POC",
                "product_applicability": "CONFIRMED_AFFECTED",
                "component_applicability": "CREDIBLE_APPLICABILITY",
                "installed_patch_verification": "UNKNOWN",
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "EMERGENCY_ACTION")
        self.assertEqual(res["technical_severity"], "CRITICAL")
        self.assertEqual(res["cvss_score"], 10.0)

    def test_02_cvss_9_8_known_exploitation_unknown_patch(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-02",
                "cvss_score": 9.8,
                "known_exploitation": "CISA_KEV",
                "product_applicability": "CREDIBLE_APPLICABILITY",
                "installed_patch_verification": "UNKNOWN",
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "EMERGENCY_ACTION")
        self.assertIn("ESC-KNOWN-EXPLOITATION-KEV", res["triggered_policy_rules"])

    def test_03_cvss_9_9_confirmed_affected_unpatched(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-03",
                "cvss_score": 9.9,
                "product_applicability": "CONFIRMED_AFFECTED",
                "component_applicability": "CONFIRMED_INSTALLED",
                "installed_patch_verification": "CONFIRMED_UNPATCHED",
                "vendor_patch_availability": "PATCH_AVAILABLE",
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "CRITICAL_REMEDIATION")
        self.assertEqual(res["remediation_action_label"], "Immediate remediation")

    def test_04_cvss_9_8_verified_patched_with_typed_evidence(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-04",
                "asset_id": "forms-prod-01",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "closure_evidence": [_valid_closure("CVE-TEST-04", "PATCH_INSTALLED")],
                "evidence_references": ["opatch-lsinventory-2026-12-18.txt"],
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
        self.assertEqual(res["cvss_score"], 9.8)
        self.assertEqual(res["technical_severity"], "CRITICAL")

    def test_05_cvss_9_8_verified_non_applicable_with_typed_evidence(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-05",
                "asset_id": "forms-prod-01",
                "cvss_score": 9.8,
                "product_applicability": "VERIFIED_NOT_APPLICABLE",
                "closure_evidence": [_valid_closure("CVE-TEST-05", "NON_APPLICABLE")],
                "evidence_references": ["inventory-export.json"],
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "VERIFIED_NOT_APPLICABLE")
        self.assertEqual(res["remediation_action_label"], "Excluded with evidence")

    def test_06_cvss_5_3_confirmed_affected(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-06",
                "cvss_score": 5.3,
                "product_applicability": "CONFIRMED_AFFECTED",
                "component_applicability": "CONFIRMED_INSTALLED",
                "installed_patch_verification": "CONFIRMED_UNPATCHED",
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "SCHEDULED_REMEDIATION")

    def test_07_critical_unsupported_no_patch_available(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-07",
                "cvss_score": 9.8,
                "product_applicability": "CREDIBLE_APPLICABILITY",
                "lifecycle_status": "UNSUPPORTED_EOS",
                "installed_patch_verification": "UNKNOWN",
                "vendor_patch_availability": "NO_PATCH_AVAILABLE",
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "EMERGENCY_ACTION")
        self.assertEqual(res["remediation_action_label"], "Emergency mitigation and migration planning")

    def test_08_critical_restricted_external_credible_internal_path(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-08",
                "cvss_score": 9.1,
                "product_applicability": "CONFIRMED_AFFECTED",
                "component_applicability": "CONFIRMED_INSTALLED",
                "installed_patch_verification": "CONFIRMED_UNPATCHED",
                "attack_surface": "INTERNAL_LATERAL",
            },
            config=CFG,
        )
        self.assertIn(res["remediation_priority"], {"EMERGENCY_ACTION", "CRITICAL_REMEDIATION"})
        self.assertIn("ESC-INTERNAL-LATERAL-PATH", res["triggered_policy_rules"])

    def test_09_critical_no_host_access_credible_applicability(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-09",
                "cvss_score": 9.8,
                "product_applicability": "CREDIBLE_APPLICABILITY",
                "installed_patch_verification": "UNKNOWN",
                "audit_assurance": "PARTIAL",
            },
            config=CFG,
        )
        self.assertEqual(res["remediation_priority"], "EMERGENCY_ACTION")
        self.assertEqual(res["audit_assurance"], "PARTIAL")

    def test_10_missing_cvss_score_not_fabricated(self) -> None:
        res = evaluate_vulnerability(
            {"id": "CVE-TEST-10", "cvss_score": None, "installed_patch_verification": "UNKNOWN"},
            config=CFG,
        )
        self.assertIsNone(res["cvss_score"])
        self.assertEqual(res["technical_severity"], "UNSCORED")

    def test_11_critical_cve_no_component_applicability_evidence(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-TEST-11",
                "cvss_score": 9.8,
                "component_applicability": "NOT_ESTABLISHED",
                "installed_patch_verification": "UNKNOWN",
            },
            config=CFG,
        )
        self.assertEqual(res["deployment_bucket"], "APPLICABILITY_NOT_ESTABLISHED")
        self.assertEqual(res["remediation_priority"], "APPLICABILITY_NOT_ESTABLISHED")


class TypedClosureTests(unittest.TestCase):
    """P0: Unrelated, stale, wrong-proposition, empty, or contradictory evidence cannot close."""

    def test_generic_evidence_ref_without_typed_closure_rejected(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-CL-1",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "evidence_references": ["some-random-file.txt"],
            },
            config=CFG,
        )
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
        self.assertIn("INV-3.7-CLOSURE-REJECTED-NO-TYPED-EVIDENCE", res["triggered_policy_rules"])

    def test_unrelated_cve_evidence_rejected(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-CL-2",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "closure_evidence": [_valid_closure("CVE-OTHER-9999", "PATCH_INSTALLED")],
            },
            config=CFG,
        )
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")

    def test_stale_evidence_rejected(self) -> None:
        stale = _valid_closure("CVE-CL-3", "PATCH_INSTALLED")
        stale["collected_at"] = "2025-01-01"
        res = evaluate_vulnerability(
            {
                "id": "CVE-CL-3",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "closure_evidence": [stale],
            },
            config=CFG,
        )
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
        self.assertIn("INV-3.7-CLOSURE-REJECTED-STALE-EVIDENCE", res["triggered_policy_rules"])

    def test_contradictory_evidence_rejected(self) -> None:
        contra = _valid_closure("CVE-CL-4", "PATCH_INSTALLED")
        contra["verdict"] = "CONTRADICTORY"
        res = evaluate_vulnerability(
            {
                "id": "CVE-CL-4",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "closure_evidence": [_valid_closure("CVE-CL-4", "PATCH_INSTALLED"), contra],
            },
            config=CFG,
        )
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
        self.assertIn("INV-3.7-CLOSURE-REJECTED-CONTRADICTORY-EVIDENCE", res["triggered_policy_rules"])

    def test_wrong_proposition_rejected(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-CL-5",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "closure_evidence": [_valid_closure("CVE-CL-5", "NON_APPLICABLE")],
            },
            config=CFG,
        )
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")


class RemediationInvariantTests(unittest.TestCase):
    """P1 invariants: host-verification reconciliation, monotonicity, schema v2."""

    def test_host_verification_count_reconciles_when_no_vendor_patch(self) -> None:
        records = [
            {
                "id": f"CVE-2026-{i}",
                "cvss_score": 9.8,
                "installed_patch_verification": "UNKNOWN",
                "vendor_patch_availability": "NO_PATCH_AVAILABLE",
                "lifecycle_status": "UNSUPPORTED_EOS",
            }
            for i in range(21)
        ]
        records.append(
            {
                "id": "CVE-2019-2886",
                "cvss_score": 6.1,
                "installed_patch_verification": "UNKNOWN",
                "vendor_patch_availability": "PATCH_AVAILABLE",
                "lifecycle_status": "UNSUPPORTED_EOS",
            }
        )
        payload = evaluate_assessment(records, config=CFG)
        self.assertEqual(payload["summary"]["awaiting_host_verification"], 22)
        self.assertEqual(payload["summary"]["no_vendor_patch_available"], 21)

    def test_increasing_exploit_maturity_never_reduces_priority(self) -> None:
        ladder = ("UNKNOWN", "THEORETICAL", "DEMONSTRATED_POC", "ACTIVE_EXPLOITATION")
        for score in (9.8, 8.1, 5.3, 3.1):
            ranks = [
                PRIORITY_RANK[
                    evaluate_vulnerability(
                        {
                            "id": f"INV-{score}-{m}",
                            "cvss_score": score,
                            "exploit_maturity": m,
                            "product_applicability": "CONFIRMED_AFFECTED",
                            "component_applicability": "CONFIRMED_INSTALLED",
                            "installed_patch_verification": "CONFIRMED_UNPATCHED",
                        },
                        config=CFG,
                    )["remediation_priority"]
                ]
                for m in ladder
            ]
            self.assertEqual(ranks, sorted(ranks))

    def test_schema_v2_validation_passes(self) -> None:
        payload = evaluate_assessment(
            [{"id": "CVE-2026-83099", "cvss_score": 10.0, "lifecycle_status": "UNSUPPORTED_EOS", "installed_patch_verification": "UNKNOWN", "vendor_patch_availability": "NO_PATCH_AVAILABLE"}],
            components=[
                {
                    "name": "Oracle Forms",
                    "version": "12.2.1.3.0",
                    "inventory_status": "OWNER_STATED",
                    "installation_evidenced": True,
                    "support_status": "Out of Error Correction",
                    "patch_eligibility": "None",
                    "deployment_critical_count": 1,
                    "deployment_high_count": 0,
                    "verification_status": "Owner-stated",
                    "recommended_path": "Upgrade to 14.1.2.0.0",
                },
                {
                    "name": "Oracle WebLogic Server",
                    "version": "unknown",
                    "inventory_status": "VERSION_UNKNOWN",
                    "installation_evidenced": False,
                    "support_status": "Unknown",
                    "patch_eligibility": "Unknown",
                    "deployment_critical_count": None,
                    "deployment_high_count": None,
                    "verification_status": "Inventory required",
                    "recommended_path": "Collect opatch lsinventory",
                },
            ],
            config=CFG,
        )
        jsonschema.validate(payload, SCHEMA)


class DashboardParityTests(unittest.TestCase):
    """P1: Single source of truth in JS, unverified component count guard, offline parity."""

    def test_dashboard_js_has_no_duplicated_policy_tables(self) -> None:
        js = (SKILL_ROOT / "assets/assessment/dashboard-d3.js").read_text(encoding="utf-8")
        self.assertNotIn("CELL_DEFAULTS", js)
        self.assertIn("payload.policy_metadata", js)

    def test_unverified_component_with_non_null_deployment_counts_rejected(self) -> None:
        bad_payload = evaluate_assessment(
            [{"id": "CVE-2026-83099", "cvss_score": 10.0}],
            components=[
                {
                    "name": "Oracle WebLogic Server",
                    "version": "unknown",
                    "inventory_status": "VERSION_UNKNOWN",
                    "installation_evidenced": False,
                    "support_status": "Unknown",
                    "patch_eligibility": "Unknown",
                    "deployment_critical_count": 119,
                    "deployment_high_count": 128,
                    "verification_status": "Inventory required",
                    "recommended_path": "Collect opatch",
                }
            ],
            config=CFG,
        )
        report = {
            "schema_version": 2,
            "assurance": "PARTIAL",
            "conclusion": "INCONCLUSIVE",
            "findings": [
                {"id": "CVE-2026-83099", "severity": "CRITICAL", "evidence_status": "NON LIQUET", "verification": "NOT_VERIFIED", "operation_id": "OP-1"}
            ],
        }
        presentation = {
            "schema_version": 1,
            "remediation_assessment": bad_payload,
            "sections": [
                {"heading": "Methodology", "purpose": "methodology", "entries": [{"topic": t, "heading": t.title(), "text": f"Reconciled vendor advisories for {t}."} for t in ("scope", "techniques", "verification", "risk_areas")]},
                {"heading": "Overview", "purpose": "overview", "entries": [{"heading": "Summary", "text": "Test."}]},
                {"heading": "Risk Summaries", "purpose": "risk_summaries", "entries": [{"heading": "CVE-2026-83099 — CVSS 10.0 (CRITICAL)", "findings": ["CVE-2026-83099"], "severity": "CRITICAL", "evidence_status": "NON LIQUET", "text": "Test."}]},
            ],
        }
        html = render(report, presentation=presentation)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "assessment.html"
            out.write_text(html, encoding="utf-8")
            errors = validate_assessment(report, presentation, out)
            self.assertTrue(any("unverified installation/version" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
