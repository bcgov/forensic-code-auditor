"""Unit and fail-closed regression tests for adversarial-poc-verifier.

Key Input Dependencies:
    - scripts/build_discovery_payloads.py
    - scripts/verify_finding.py
    - assets/synthetic-fixture/verify_local.py and synthetic fixture JSON files

Usage:
    python3 -m unittest discover -s .apm/skills/adversarial-poc-verifier/tests -v

Index:
    AdversarialPocVerifierTests
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "assets" / "synthetic-fixture"
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(FIXTURE_DIR))

import build_discovery_payloads as bdp
import verify_finding as vf
import verify_local as vl


# Regression suite for gating, schema validation, provenance, and fail-closed verification.
class AdversarialPocVerifierTests(unittest.TestCase):
    """Verify classification gating, strict model schema validation, and non-false-closure."""

    def test_classification_gate_blocks_internal_and_non_dict(self) -> None:
        """Internal/missing classifications and non-dict findings must fail closed."""
        with self.assertRaises(SystemExit):
            vf.check_data_classification({"classification": "internal"}, is_local_offline=False)
        with self.assertRaises(SystemExit):
            vf.check_data_classification(["not-a-dict"], is_local_offline=False)
        with self.assertRaises(SystemExit):
            vf.check_data_classification("not-a-dict", is_local_offline=True)
        vf.check_data_classification({"classification": "internal"}, is_local_offline=True)
        vf.check_data_classification({"classification": "public"}, is_local_offline=False)

    def test_query_endpoint_rejects_non_loopback(self) -> None:
        """Zero-Tunnel invariant rejects non-loopback inference URLs."""
        with self.assertRaises(ValueError):
            vf.query_endpoint("https://tunnel.ngrok.io/v1/chat/completions", "m", {}, "pass", 5)

    def test_validate_model_response_strips_self_asserted_confirmed(self) -> None:
        """Model cannot self-assert CONFIRMED or DYNAMIC_REPRODUCED status."""
        raw = {
            "step_by_step_execution_trace": "1. user_role=None bypasses guard.",
            "reachable": True,
            "poc_counterexample": {"input_vector": {"user_role": None, "amount": 100}},
            "evidence_status": "CONFIRMED",
            "verification": "DYNAMIC_REPRODUCED",
        }
        cleaned = vf.validate_model_response(raw)
        self.assertNotIn("evidence_status", cleaned)
        self.assertNotIn("verification", cleaned)
        stamped = vf.stamp_epistemic_envelope(
            cleaned,
            model="test-model",
            finding={"id": "F-1", "classification": "synthetic"},
            code_slice="def f(): pass\n",
        )
        self.assertEqual(stamped["evidence_status"], "SUSPECTED")
        self.assertEqual(stamped["verification"], "TEST_GENERATED")
        self.assertTrue(stamped["deterministic_verdict_required"])
        self.assertEqual(
            stamped["provenance"]["slice_sha256"],
            hashlib.sha256(b"def f(): pass\n").hexdigest(),
        )

    def test_validate_model_response_rejects_invalid_shapes(self) -> None:
        """Non-boolean reachable, missing input_vector, or non-null unreachable PoC must fail."""
        bad_cases = [
            "not-an-object",
            {"step_by_step_execution_trace": "", "reachable": False, "poc_counterexample": None},
            {"step_by_step_execution_trace": "ok", "reachable": "false", "poc_counterexample": None},
            {"step_by_step_execution_trace": "ok", "reachable": 1, "poc_counterexample": {"input_vector": {}}},
            {"step_by_step_execution_trace": "ok", "reachable": True, "poc_counterexample": None},
            {"step_by_step_execution_trace": "ok", "reachable": True, "poc_counterexample": {"input_vector": "bad"}},
            {"step_by_step_execution_trace": "ok", "reachable": False, "poc_counterexample": {"input_vector": {}}},
        ]
        for payload in bad_cases:
            with self.assertRaises(ValueError, msg=f"Expected failure for {payload!r}"):
                vf.validate_model_response(payload)

    def test_verify_local_positive_control_confirms_breach(self) -> None:
        """True-positive counterexample reproduces invariant breach deterministically."""
        data = json.loads((FIXTURE_DIR / "observed_abliterated_positive.json").read_text(encoding="utf-8"))
        code, rec = vl.verify_poc(data, slice_name="vuln_authz_slice")
        self.assertEqual(code, 0)
        self.assertEqual(rec["evidence_status"], "CONFIRMED")
        self.assertEqual(rec["verification"], "DYNAMIC_REPRODUCED")

    def test_verify_local_model_unreachable_claim_never_refutes(self) -> None:
        """Model reporting reachable=false with null PoC must remain INCONCLUSIVE, never REFUTED."""
        data = {
            "step_by_step_execution_trace": "Model believes guard blocks all inputs.",
            "reachable": False,
            "poc_counterexample": None,
        }
        code, rec = vl.verify_poc(data, slice_name="vuln_authz_slice")
        self.assertEqual(code, 1)
        self.assertEqual(rec["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec["verification"], "NOT_VERIFIED")
        self.assertEqual(rec["candidate_status"], "NO_POC_PROVIDED")

    def test_verify_local_single_blocked_candidate_never_refutes_finding(self) -> None:
        """A single blocked candidate PoC returns CANDIDATE_BLOCKED, not REFUTED."""
        neg_data = json.loads(
            (FIXTURE_DIR / "observed_abliterated_negative_false_positive.json").read_text(encoding="utf-8")
        )
        # Blocked on safe slice
        code_safe, rec_safe = vl.verify_poc(neg_data, slice_name="safe_authz_slice")
        self.assertEqual(code_safe, 2)
        self.assertEqual(rec_safe["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec_safe["verification"], "CANDIDATE_BLOCKED")

        # Blocked on vulnerable slice (bad candidate input must NOT refute a real vulnerability!)
        code_vuln, rec_vuln = vl.verify_poc(neg_data, slice_name="vuln_authz_slice")
        self.assertEqual(code_vuln, 2)
        self.assertEqual(rec_vuln["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec_vuln["verification"], "CANDIDATE_BLOCKED")

        # ValueError on vulnerable slice (e.g. amount=-5 with user_role=None) must NOT refute either
        bad_amount = {
            "reachable": True,
            "poc_counterexample": {"input_vector": {"user_role": None, "amount": -5}},
        }
        code_amt, rec_amt = vl.verify_poc(bad_amount, slice_name="vuln_authz_slice")
        self.assertEqual(code_amt, 2)
        self.assertEqual(rec_amt["evidence_status"], "INCONCLUSIVE")
        self.assertEqual(rec_amt["verification"], "CANDIDATE_BLOCKED")

    def test_verify_local_non_adversarial_and_malformed_inputs(self) -> None:
        """Admin input and malformed PoC inputs must return INCONCLUSIVE (exit 1)."""
        admin_poc = {
            "reachable": True,
            "poc_counterexample": {"input_vector": {"user_role": "admin", "amount": 100}},
        }
        code_admin, rec_admin = vl.verify_poc(admin_poc, slice_name="vuln_authz_slice")
        self.assertEqual(code_admin, 1)
        self.assertEqual(rec_admin["evidence_status"], "INCONCLUSIVE")

        code_bad, rec_bad = vl.verify_poc(["not-a-dict"], slice_name="vuln_authz_slice")
        self.assertEqual(code_bad, 1)
        self.assertEqual(rec_bad["evidence_status"], "INCONCLUSIVE")

    def test_discovery_payloads_rejects_traversal_symlinks_and_bad_overlap(self) -> None:
        """Discovery payload builder blocks path traversal, symlinks, and invalid overlap."""
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            src = ws / "src"
            src.mkdir()
            outside = ws / "secret.txt"
            outside.write_text("SECRET\n")
            (src / "app.py").write_text("def ok():\n    return 1\n")
            (src / "link.py").symlink_to(outside)
            out = ws / "out"

            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "../secret.txt",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                2,
            )
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "link.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                2,
            )
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "app.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                    "--chunk-lines", "10", "--overlap", "10",
                ]),
                2,
            )
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "app.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                0,
            )
            idx = json.loads((out / "index.json").read_text())
            self.assertEqual(len(idx["chunks"]), 1)


if __name__ == "__main__":
    unittest.main()
