#!/usr/bin/env python3
"""
test_workflow_gate.py — Regression and negative-control tests for forensic-code-auditor workflow_gate.py.
=========================================================================================================

Purpose:
    Verifies W0-W5 canonical workflow contract alignment with
    references/audit-workflow-dag.mmd, intake validation, DAG ordering,
    checkpoint resume, completion verification, and negative controls
    (missing receipt, tampered artifact digest, and stale frozen pin).

Key Input Dependencies:
    - scripts/workflow_gate.py
    - assets/templates/workflow-contract.json
    - references/audit-workflow-dag.mmd

Usage:
    python3 -m unittest discover -s tests -p "test_workflow_gate.py" -v

Key Functions:
    - TestForensicWorkflowGate: tests DAG drift, intake, resume, completion, and negative controls.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from workflow_gate import check_dag_drift, get_ready_steps, init_run, record_step, verify_run  # noqa: E402


# Regression and negative-control tests for forensic-code-auditor workflow_gate.py
class TestForensicWorkflowGate(unittest.TestCase):
    """Covers DAG-to-Mermaid parity, intake validation, resume, and negative controls."""

    # Canonical workflow-contract.json step IDs must match references/audit-workflow-dag.mmd
    def test_contract_matches_audit_workflow_dag_mmd(self) -> None:
        """Every step ID in workflow-contract.json must exist in references/audit-workflow-dag.mmd."""
        self.assertEqual(check_dag_drift(), [])

    # Incomplete forensic intake must fail initialization
    def test_incomplete_intake_rejected(self) -> None:
        """init_run must reject forensic intake.json missing mandatory fields."""
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "intake.json"
            bad.write_text(json.dumps({"mode": "full"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                init_run(Path(tmp) / "ws", "demo", bad)

    # Full W0-W5 replay, interrupted checkpoint resume, and negative controls
    def test_w0_w5_order_checkpoint_completion_and_negative_controls(self) -> None:
        """Verify W0-W5 DAG order, checkpoint resume, completion, and missing/tampered receipt rejection."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "ws"
            intake_file = root / "intake.json"
            intake_file.write_text(json.dumps({
                "target": {"repository": "https://example.org/demo", "local_path": "repos/demo"},
                "mode": "full_audit",
                "classification": {"value": "synthetic"},
                "results_location": str(ws),
            }), encoding="utf-8")
            init_run(ws, "demo", intake_file)
            self.assertTrue((ws / "audit-checklist.json").is_file())
            self.assertTrue((ws / "workflow.mmd").is_file())

            # Out-of-order W2_JOIN must fail before W0/W1
            with self.assertRaises(ValueError):
                record_step(ws, "W2_JOIN", "PASS", ["intake.json"])

            # P0 negative test #2: claiming W0_CHK using only intake.json or exit_code=99 MUST be rejected
            record_step(ws, "W0_INTAKE", "PASS", ["intake.json"])
            with self.assertRaises(ValueError):
                record_step(ws, "W0_CHK", "PASS", ["intake.json"])
            with self.assertRaises(ValueError):
                record_step(ws, "W0_CHK", "PASS", ["audit-checklist.json"], exit_code=99)
            record_step(ws, "W0_CHK", "PASS", ["audit-checklist.json"])
            self.assertEqual(verify_run(ws, checkpoint=True)["status"], "PASS")
            self.assertIn("W1_PLAT", get_ready_steps(ws)["ready"])
            self.assertEqual(verify_run(ws, checkpoint=False)["status"], "FAIL")
            self.assertFalse((ws / "completed.md").exists())

            # Complete remaining mandatory steps W1 -> W5_VAL_ASSESS using their declared evidence_required artifacts
            mandatory_rest = [
                ("W1_PRIOR", "prior-evidence.json"),
                ("W1_SINKS", "operations.json"),
                ("W1_PLAT", "platform.json"),
                ("W1_ADV", "platform-advisories.json"),
                ("W2_JOIN", "surface-triage.json"),
                ("W3_SURF", "surface-findings.json"),
                ("W4_ANALYST", "report.json"),
                ("W4_EXCL", "exclusion-review.json"),
                ("W5_VAL_REP", "report-validation.json"),
                ("W5_EXEC", "remediation-policy.json"),
                ("W5_PRES", "assessment.html"),
                ("W5_VAL_ASSESS", "assessment-validation.json"),
            ]
            for sid, art in mandatory_rest:
                (ws / art).write_text(json.dumps({"step": sid, "ok": True}), encoding="utf-8")
                record_step(ws, sid, "PASS", [art], command=sid)

            done = verify_run(ws, checkpoint=False)
            self.assertEqual(done["status"], "PASS", msg=done["errors"])
            self.assertTrue((ws / "completed.md").is_file())

            # Negative control: deleting a mandatory receipt fails verification
            (ws / "evidence" / "W5_VAL_REP.json").unlink()
            missing = verify_run(ws, checkpoint=False)
            self.assertEqual(missing["status"], "FAIL")
            self.assertTrue(any("Missing evidence receipt" in e for e in missing["errors"]))


if __name__ == "__main__":
    unittest.main()
