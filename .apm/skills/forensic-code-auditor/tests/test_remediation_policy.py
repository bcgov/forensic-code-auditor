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
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "opatch-lsinventory-2026-12-18.txt"
            art.write_text("Asset: forms-prod-01\nPatch  37000001  : applied on 2026-12-18\n", encoding="utf-8")
            ev = _valid_closure("CVE-TEST-04", "PATCH_INSTALLED")
            ev["sha256"] = sha256(art)
            ev["patch_id"] = "37000001"
            res = evaluate_vulnerability(
                {
                    "id": "CVE-TEST-04",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["37000001"],
                    "closure_evidence": [ev],
                    "evidence_references": ["opatch-lsinventory-2026-12-18.txt"],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertEqual(res["cvss_score"], 9.8)
            self.assertEqual(res["technical_severity"], "CRITICAL")

    def test_05_cvss_9_8_verified_non_applicable_with_typed_evidence(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "inventory-export.json"
            art.write_text(json.dumps({"asset_id": "forms-prod-01", "installed_components": ["core"]}), encoding="utf-8")
            ev = _valid_closure("CVE-TEST-05", "NON_APPLICABLE")
            ev["artifact"] = "inventory-export.json"
            ev["sha256"] = sha256(art)
            res = evaluate_vulnerability(
                {
                    "id": "CVE-TEST-05",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "product_applicability": "VERIFIED_NOT_APPLICABLE",
                    "closure_evidence": [ev],
                    "evidence_references": ["inventory-export.json"],
                },
                config=CFG,
                evidence_root=root,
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
                "asset_id": "forms-prod-01",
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
                "asset_id": "forms-prod-01",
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


class HardenedEvidenceAndApplicabilityTests(unittest.TestCase):
    """P3: All 12 deterministic artifact-integrity and applicability regression scenarios."""

    def test_p3_01_valid_patch_artifact_correct_asset_and_cve(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "opatch-prod.txt"
            art.write_text("Asset: forms-prod-01\nPatch  37112233  : applied on 2026-12-18\n", encoding="utf-8")
            ev = {
                "artifact": "opatch-prod.txt",
                "sha256": sha256(art),
                "proposition": "PATCH_INSTALLED",
                "target_cve": "CVE-2026-99010",
                "target_asset": "forms-prod-01",
                "patch_id": "37112233",
                "collected_at": "2026-12-18",
                "provenance": "opatch_lsinventory",
                "verdict": "AFFIRMATIVE",
            }
            res = evaluate_vulnerability(
                {
                    "id": "CVE-2026-99010",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["37112233"],
                    "closure_evidence": [ev],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertEqual(res["closure_certainty"], "DETERMINISTIC_ARTIFACT_VERIFIED")

    def test_p3_02_correct_patch_wrong_asset_rejected(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "opatch-dev.txt"
            art.write_text("Asset: forms-dev-99\nPatch  37112233  : applied\n", encoding="utf-8")
            ev = {
                "artifact": "opatch-dev.txt",
                "sha256": sha256(art),
                "proposition": "PATCH_INSTALLED",
                "target_cve": "CVE-2026-99010",
                "target_asset": "forms-prod-01",
                "patch_id": "37112233",
                "collected_at": "2026-12-18",
                "provenance": "opatch_lsinventory",
                "verdict": "AFFIRMATIVE",
            }
            res = evaluate_vulnerability(
                {
                    "id": "CVE-2026-99010",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["37112233"],
                    "closure_evidence": [ev],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertIn("INV-3.7-CLOSURE-REJECTED-CONTENT-MISMATCH", res["triggered_policy_rules"])

    def test_p3_03_real_artifact_missing_claimed_patch_rejected(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "opatch-other.txt"
            art.write_text("Asset: forms-prod-01\nPatch  11111111  : unrelated patch\n", encoding="utf-8")
            ev = {
                "artifact": "opatch-other.txt",
                "sha256": sha256(art),
                "proposition": "PATCH_INSTALLED",
                "target_cve": "CVE-2026-99010",
                "target_asset": "forms-prod-01",
                "patch_id": "37112233",
                "collected_at": "2026-12-18",
                "provenance": "opatch_lsinventory",
                "verdict": "AFFIRMATIVE",
            }
            res = evaluate_vulnerability(
                {
                    "id": "CVE-2026-99010",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["37112233"],
                    "closure_evidence": [ev],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertIn("INV-3.7-CLOSURE-REJECTED-CONTENT-MISMATCH", res["triggered_policy_rules"])

    def test_p3_04_fabricated_nonexistent_artifact_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev = {
                "artifact": "does-not-exist.txt",
                "sha256": "0" * 64,
                "proposition": "PATCH_INSTALLED",
                "target_cve": "CVE-2026-99010",
                "target_asset": "forms-prod-01",
                "patch_id": "37112233",
                "collected_at": "2026-12-18",
                "provenance": "opatch_lsinventory",
                "verdict": "AFFIRMATIVE",
            }
            res = evaluate_vulnerability(
                {
                    "id": "CVE-2026-99010",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["37112233"],
                    "closure_evidence": [ev],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertIn("INV-3.7-CLOSURE-REJECTED-MISSING-ARTIFACT", res["triggered_policy_rules"])

    def test_p3_05_superseded_evidence_rejected(self) -> None:
        ev = _valid_closure("CVE-2026-99011", "PATCH_INSTALLED")
        ev["superseded_by"] = "opatch-2026-12-19.txt"
        res = evaluate_vulnerability(
            {
                "id": "CVE-2026-99011",
                "asset_id": "forms-prod-01",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "closure_evidence": [ev],
            },
            config=CFG,
        )
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
        self.assertIn("INV-3.7-CLOSURE-REJECTED-SUPERSEDED-EVIDENCE", res["triggered_policy_rules"])

    def test_p3_07_inherited_shared_component_inferred_applicable(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-2026-99012",
                "cvss_score": 9.8,
                "product_applicability": "CREDIBLE_APPLICABILITY",
                "applicability_evidence": {"shared_component_present": True},
                "lifecycle_status": "UNSUPPORTED_EOS",
                "installed_patch_verification": "UNKNOWN",
            },
            config=CFG,
        )
        self.assertEqual(res["applicability_grade"], "INFERRED_APPLICABLE")
        self.assertEqual(res["remediation_priority"], "EMERGENCY_ACTION")

    def test_p3_08_feature_introduced_only_in_newer_release_excluded(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "release-notes-14c.txt"
            art.write_text("New in Oracle Forms 14.1.2.0.0: REST Gateway feature introduced.\n", encoding="utf-8")
            ev = {
                "artifact": "release-notes-14c.txt",
                "sha256": sha256(art),
                "proposition": "FEATURE_INTRODUCED_LATER",
                "target_cve": "CVE-2026-99013",
                "target_asset": "forms-prod-01",
                "expected_content_token": "14.1.2.0.0",
                "collected_at": "2026-12-18",
                "provenance": "vendor_release_notes",
                "verdict": "AFFIRMATIVE",
            }
            res = evaluate_vulnerability(
                {
                    "id": "CVE-2026-99013",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "deployed_version": "12.2.1.3.0",
                    "applicability_evidence": {
                        "deployed_version": "12.2.1.3.0",
                        "feature_introduced_in": "14.1.2.0.0",
                        "authoritative_source": "release-notes-14c.txt",
                    },
                    "closure_evidence": [ev],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertEqual(res["applicability_grade"], "VERIFIED_NOT_APPLICABLE")
            self.assertEqual(res["remediation_priority"], "VERIFIED_NOT_APPLICABLE")
            self.assertIn("APP-FEATURE-INTRODUCED-LATER", res["triggered_policy_rules"])

    def test_p3_09_unsupported_release_omitted_from_advisory_potentially_applicable(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-2026-99014",
                "cvss_score": 9.8,
                "product_applicability": "CREDIBLE_APPLICABILITY",
                "lifecycle_status": "UNSUPPORTED_EOS",
                "installed_patch_verification": "UNKNOWN",
                "vendor_patch_availability": "NO_PATCH_AVAILABLE",
            },
            config=CFG,
        )
        self.assertEqual(res["applicability_grade"], "POTENTIALLY_APPLICABLE")
        self.assertEqual(res["remediation_priority"], "EMERGENCY_ACTION")

    def test_p3_10_historical_backported_patch_verified_remediated(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "backport-inventory.json"
            art.write_text(json.dumps({"asset_id": "forms-prod-01", "patches": ["BP-2019-2886"]}), encoding="utf-8")
            ev = {
                "artifact": "backport-inventory.json",
                "sha256": sha256(art),
                "proposition": "PATCH_INSTALLED",
                "target_cve": "CVE-2019-2886",
                "target_asset": "forms-prod-01",
                "patch_id": "BP-2019-2886",
                "collected_at": "2026-12-18",
                "provenance": "opatch_lsinventory",
                "verdict": "AFFIRMATIVE",
            }
            res = evaluate_vulnerability(
                {
                    "id": "CVE-2019-2886",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 6.1,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["BP-2019-2886"],
                    "closure_evidence": [ev],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertEqual(res["closure_certainty"], "DETERMINISTIC_ARTIFACT_VERIFIED")

    def test_p3_11_unknown_applicability_with_critical_lifecycle_risk_escalates(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-2026-99015",
                "cvss_score": 9.8,
                "product_applicability": "NOT_ESTABLISHED",
                "component_applicability": "NOT_ESTABLISHED",
                "lifecycle_status": "UNSUPPORTED_EOS",
                "installed_patch_verification": "UNKNOWN",
            },
            config=CFG,
        )
        self.assertEqual(res["applicability_grade"], "APPLICABILITY_UNRESOLVED")
        self.assertEqual(res["remediation_priority"], "EMERGENCY_ACTION")
        self.assertIn("ESC-INDEPENDENT-LIFECYCLE-RISK", res["triggered_policy_rules"])

    def test_p3_12_duplicate_cves_across_product_families_deduplicated(self) -> None:
        payload = evaluate_assessment(
            [
                {"id": "CVE-2026-99020", "asset_id": "app-01", "product": "Oracle Fusion Middleware", "cvss_score": 9.8, "installed_patch_verification": "UNKNOWN"},
                {"id": "CVE-2026-99020", "asset_id": "app-01", "product": "Oracle WebLogic Server", "cvss_score": 9.8, "known_exploitation": "CISA_KEV", "installed_patch_verification": "UNKNOWN"},
            ],
            config=CFG,
        )
        self.assertEqual(payload["summary"]["total_evaluated"], 1)
        self.assertEqual(len(payload["decisions"]), 1)
        self.assertEqual(payload["decisions"][0]["remediation_priority"], "EMERGENCY_ACTION")
        self.assertIn("removed 1 duplicate", payload["populations"]["deduplication_note"])


class FalseClosureRedTeamTests(unittest.TestCase):
    """Independent negative regression tests for all 6 reviewer-identified false-closure defects."""

    def test_rt_01_missing_evidence_root_fails_closed(self) -> None:
        ev = _valid_closure("CVE-RT-01", "PATCH_INSTALLED")
        ev["patch_id"] = "12345"
        res = evaluate_vulnerability(
            {
                "id": "CVE-RT-01",
                "asset_id": "forms-prod-01",
                "cvss_score": 9.8,
                "installed_patch_verification": "VERIFIED_PATCHED",
                "fixed_by_patches": ["12345"],
                "closure_evidence": [ev],
            },
            config=CFG,
            evidence_root=None,
        )
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
        self.assertIn("INV-3.7-CLOSURE-REJECTED-NO-EVIDENCE-ROOT", res["triggered_policy_rules"])

    def test_rt_02_semantic_judgment_requires_hashed_artifact_and_rationale(self) -> None:
        from evidence import sha256

        ev_no_root = _valid_closure("CVE-RT-02", "NON_APPLICABLE")
        ev_no_root["verification_mode"] = "SEMANTIC_JUDGMENT"
        ev_no_root["reviewer_id"] = "analyst-1"
        res_no_root = evaluate_vulnerability(
            {
                "id": "CVE-RT-02",
                "asset_id": "forms-prod-01",
                "cvss_score": 9.8,
                "product_applicability": "VERIFIED_NOT_APPLICABLE",
                "closure_evidence": [ev_no_root],
            },
            config=CFG,
            evidence_root=None,
        )
        self.assertNotEqual(res_no_root["remediation_priority"], "VERIFIED_NOT_APPLICABLE")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "config-review.txt"
            art.write_text("Asset: forms-prod-01\nModule X disabled.\n", encoding="utf-8")
            ev_no_rationale = _valid_closure("CVE-RT-02", "NON_APPLICABLE")
            ev_no_rationale["artifact"] = "config-review.txt"
            ev_no_rationale["sha256"] = sha256(art)
            ev_no_rationale["verification_mode"] = "SEMANTIC_JUDGMENT"
            ev_no_rationale["reviewer_id"] = "analyst-1"
            res_no_rat = evaluate_vulnerability(
                {
                    "id": "CVE-RT-02",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "product_applicability": "VERIFIED_NOT_APPLICABLE",
                    "closure_evidence": [ev_no_rationale],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertNotEqual(res_no_rat["remediation_priority"], "VERIFIED_NOT_APPLICABLE")
            self.assertIn("INV-3.7-CLOSURE-REJECTED-UNREVIEWED-SEMANTIC", res_no_rat["triggered_policy_rules"])

            ev_valid = dict(ev_no_rationale, review_rationale="Verified config-review.txt shows Module X disabled.")
            res_ok = evaluate_vulnerability(
                {
                    "id": "CVE-RT-02",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "product_applicability": "VERIFIED_NOT_APPLICABLE",
                    "closure_evidence": [ev_valid],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertEqual(res_ok["remediation_priority"], "VERIFIED_NOT_APPLICABLE")
            self.assertEqual(res_ok["closure_certainty"], "SEMANTIC_JUDGMENT_NOT_DETERMINISTIC")

    def test_rt_03_negated_patch_statement_in_artifact_rejected(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art = root / "opatch-neg.txt"
            art.write_text("Asset: forms-prod-01\nPatch 12345 not installed\n", encoding="utf-8")
            ev = {
                "artifact": "opatch-neg.txt",
                "sha256": sha256(art),
                "proposition": "PATCH_INSTALLED",
                "target_cve": "CVE-RT-03",
                "target_asset": "forms-prod-01",
                "patch_id": "12345",
                "collected_at": "2026-12-18",
                "provenance": "opatch_lsinventory",
                "verdict": "AFFIRMATIVE",
            }
            res = evaluate_vulnerability(
                {
                    "id": "CVE-RT-03",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["12345"],
                    "closure_evidence": [ev],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertNotEqual(res["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertIn("INV-3.7-CLOSURE-REJECTED-CONTENT-MISMATCH", res["triggered_policy_rules"])

    def test_rt_04_missing_asset_identity_and_missing_fix_mapping_rejected(self) -> None:
        from evidence import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            art_no_asset = root / "opatch-no-asset.txt"
            art_no_asset.write_text("Patch  12345  : applied on 2026-12-18\n", encoding="utf-8")
            ev_no_asset = {
                "artifact": "opatch-no-asset.txt",
                "sha256": sha256(art_no_asset),
                "proposition": "PATCH_INSTALLED",
                "target_cve": "CVE-RT-04A",
                "target_asset": "forms-prod-01",
                "patch_id": "12345",
                "collected_at": "2026-12-18",
                "provenance": "opatch_lsinventory",
                "verdict": "AFFIRMATIVE",
            }
            res_a = evaluate_vulnerability(
                {
                    "id": "CVE-RT-04A",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "fixed_by_patches": ["12345"],
                    "closure_evidence": [ev_no_asset],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertNotEqual(res_a["remediation_priority"], "VERIFIED_REMEDIATED")

            art_ok = root / "opatch-ok.txt"
            art_ok.write_text("Asset: forms-prod-01\nPatch  12345  : applied on 2026-12-18\n", encoding="utf-8")
            ev_no_map = dict(ev_no_asset, artifact="opatch-ok.txt", sha256=sha256(art_ok), target_cve="CVE-RT-04B")
            res_b = evaluate_vulnerability(
                {
                    "id": "CVE-RT-04B",
                    "asset_id": "forms-prod-01",
                    "cvss_score": 9.8,
                    "installed_patch_verification": "VERIFIED_PATCHED",
                    "closure_evidence": [ev_no_map],
                },
                config=CFG,
                evidence_root=root,
            )
            self.assertNotEqual(res_b["remediation_priority"], "VERIFIED_REMEDIATED")
            self.assertIn("INV-3.7-CLOSURE-REJECTED-MISSING-FIX-MAPPING", res_b["triggered_policy_rules"])

    def test_rt_05_feature_introduced_later_plain_string_cannot_bypass_evidence(self) -> None:
        res = evaluate_vulnerability(
            {
                "id": "CVE-RT-05",
                "asset_id": "forms-prod-01",
                "cvss_score": 9.8,
                "deployed_version": "12.2.1.3.0",
                "applicability_evidence": {
                    "deployed_version": "12.2.1.3.0",
                    "feature_introduced_in": "14.1.2.0.0",
                    "authoritative_source": "unverified string claim",
                },
            },
            config=CFG,
            evidence_root=None,
        )
        self.assertNotEqual(res["applicability_grade"], "VERIFIED_NOT_APPLICABLE")
        self.assertNotEqual(res["remediation_priority"], "VERIFIED_NOT_APPLICABLE")
        self.assertIn("APP-FEATURE-INTRODUCED-LATER-UNVERIFIED", res["triggered_policy_rules"])

    def test_rt_06_skill_and_platform_advisories_reconciled(self) -> None:
        skill_md = (SKILL_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("older-than-listed releases are presumed affected", skill_md)
        self.assertIn("remediation_policy.py", skill_md)
        pa_src = (SKILL_ROOT / "scripts/platform_advisories.py").read_text(encoding="utf-8")
        self.assertNotIn("the flaw is presumed present", pa_src)
        self.assertIn("remediation_policy.py", pa_src)


if __name__ == "__main__":
    unittest.main()
