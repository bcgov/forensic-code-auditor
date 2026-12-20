#!/usr/bin/env python3
"""
test_workflow_runner.py — Regression and negative-control tests for workflow_runner.py.
=======================================================================================

Purpose:
    Tests guided intake validation, plan-approval pin binding, native
    precondition enforcement in generate_security_pipeline.py, DAG prerequisite
    ordering, interrupted checkpoint resume, and negative controls (missing
    receipt, tampered artifact digest, contradictory checklist, premature
    completion, and refused local-write authorization).

Key Input Dependencies:
    - scripts/workflow_runner.py
    - scripts/generate_security_pipeline.py
    - assets/templates/workflow-contract.json

Usage:
    python3 -m unittest discover -s tests -v

Key Functions:
    - TestWorkflowRunner: covers all 11 workflow-discipline and negative-control scenarios.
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

from generate_security_pipeline import generate_pipeline  # noqa: E402
from workflow_runner import get_ready_steps, init_run, record_step, verify_run  # noqa: E402


# Regression and negative-control tests for configuring-security-pipelines workflow runner
class TestWorkflowRunner(unittest.TestCase):
    """Tests intake, plan-pin preconditions, DAG enforcement, resume, and negative controls."""

    # Write a valid intake.json fixture inside dest
    def _write_intake(self, dest: Path, modify_local: bool = True) -> Path:
        """Create a valid intake.json file with configurable local-write permission."""
        payload = {
            "intake_version": "1.0.0",
            "target_repo": "sample-repo",
            "default_branch": "main",
            "desired_controls": ["pre-commit", "trivy-iac-deps", "semgrep"],
            "enforcement_mode": "report-only",
            "permissions": {
                "modify_local_files": modify_local,
                "modify_remote_settings": False,
                "remote_settings_verified": False,
            },
        }
        dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return dest

    # Incomplete intake must be rejected before initializing a run
    def test_incomplete_intake_rejected(self) -> None:
        """init_run must reject intake.json missing mandatory fields."""
        with tempfile.TemporaryDirectory() as tmp:
            bad_intake = Path(tmp) / "intake.json"
            bad_intake.write_text(json.dumps({"target_repo": "x"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                init_run(Path(tmp) / "run", "x", bad_intake)

    # User refusal or unapproved plan natively blocks generate_security_pipeline writes
    def test_native_precondition_blocks_unapproved_or_refused_writes(self) -> None:
        """generate_pipeline(--run-dir) must refuse writes when approval is missing or refused."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "repo"
            target.mkdir()
            (target / "app.py").write_text("print('hi')\n", encoding="utf-8")

            # 1. Write without any run_dir MUST be blocked (P0 negative test #4)
            with self.assertRaises(PermissionError):
                generate_pipeline(target, dry_run=False)
            self.assertFalse((target / "security").exists())

            # 2. Refused modify_local_files=False
            run_refused = root / "run_refused"
            intake_refused = self._write_intake(root / "intake_refused.json", modify_local=False)
            init_run(run_refused, str(target), intake_refused)
            with self.assertRaises(PermissionError):
                generate_pipeline(target, run_dir=run_refused)
            self.assertFalse((target / "security").exists())

            # 3. Missing S2_PLAN_APPROVAL receipt even when modify_local_files=True
            run_unapproved = root / "run_unapproved"
            intake_ok = self._write_intake(root / "intake_ok.json", modify_local=True)
            init_run(run_unapproved, str(target), intake_ok)
            with self.assertRaises(PermissionError):
                generate_pipeline(target, run_dir=run_unapproved)

            # 4. Approved report-only plan for Repo A reused on Repo B or in enforce mode MUST be blocked (P0 negative test #3)
            other_repo = root / "other_repo"
            other_repo.mkdir()
            (other_repo / "app.py").write_text("print('other')\n", encoding="utf-8")
            record_step(run_unapproved, "S0_INTAKE", "PASS", ["intake.json"])
            (run_unapproved / "evidence" / "inventory.json").write_text('{"ok": true}\n', encoding="utf-8")
            record_step(run_unapproved, "S1_INVENTORY", "PASS", ["evidence/inventory.json"])
            (run_unapproved / "evidence" / "governance-review.json").write_text(
                '{"status": "AUDITED", "recommendations": ["Enable strict_required_status_checks_policy"]}\n',
                encoding="utf-8",
            )
            record_step(run_unapproved, "S1B_GOVERNANCE_REVIEW", "PASS", ["evidence/governance-review.json"])
            record_step(run_unapproved, "S2_PLAN_APPROVAL", "PASS", ["execution-plan.json"])
            with self.assertRaises(PermissionError):
                generate_pipeline(other_repo, mode="report-only", run_dir=run_unapproved)
            with self.assertRaises(PermissionError):
                generate_pipeline(target, mode="enforce", run_dir=run_unapproved)
            self.assertFalse((other_repo / "security").exists())

    # P0 negative test #1: exit_code=99 or unrelated intake.json evidence MUST be rejected
    def test_rejects_exit_code_99_and_unrelated_evidence(self) -> None:
        """Workflow runner must reject PASS with exit_code=99 or unrelated intake.json artifact."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "repo"
            target.mkdir()
            run_dir = root / "run_bad"
            init_run(run_dir, str(target), self._write_intake(root / "intake.json", modify_local=True))
            record_step(run_dir, "S0_INTAKE", "PASS", ["intake.json"])
            # Unrelated intake.json passed for S1_INVENTORY (requires evidence/inventory.json)
            with self.assertRaises(ValueError):
                record_step(run_dir, "S1_INVENTORY", "PASS", ["intake.json"], exit_code=0)
            # exit_code=99 on PASS
            (run_dir / "evidence" / "inventory.json").write_text('{"ok": true}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                record_step(run_dir, "S1_INVENTORY", "PASS", ["evidence/inventory.json"], exit_code=99)

    # Out-of-order steps, changed requirements, checkpoint resume, and negative controls
    def test_dag_order_resume_pin_invalidation_and_negative_controls(self) -> None:
        """Verify DAG ordering, checkpoint resume, full completion, and tamper/missing-receipt failures."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "repo"
            target.mkdir()
            (target / "app.py").write_text("print('ok')\n", encoding="utf-8")
            run_dir = root / "run1"
            init_run(run_dir, str(target), self._write_intake(root / "intake.json", modify_local=True))

            # Out-of-order step S3_CONFIGURE must fail before S0-S2
            with self.assertRaises(ValueError):
                record_step(run_dir, "S3_CONFIGURE", "PASS", ["intake.json"])

            # Complete S0 -> S1 -> S1B -> S2 (skipping S1B_GOVERNANCE_REVIEW must block S2)
            record_step(run_dir, "S0_INTAKE", "PASS", ["intake.json"], command="intake")
            (run_dir / "evidence" / "inventory.json").write_text('{"ok": true}\n', encoding="utf-8")
            record_step(run_dir, "S1_INVENTORY", "PASS", ["evidence/inventory.json"], command="inventory")
            with self.assertRaises(ValueError):
                record_step(run_dir, "S2_PLAN_APPROVAL", "PASS", ["execution-plan.json"], command="skip-gov")
            (run_dir / "evidence" / "governance-review.json").write_text(
                '{"status": "AUDITED", "recommendations": ["Enable Dependabot security updates"]}\n',
                encoding="utf-8",
            )
            record_step(run_dir, "S1B_GOVERNANCE_REVIEW", "PASS", ["evidence/governance-review.json"], command="gov-audit")
            record_step(run_dir, "S2_PLAN_APPROVAL", "PASS", ["execution-plan.json"], command="owner-approve")

            # Interrupted checkpoint verify must pass while full verify rejects premature completion
            cp = verify_run(run_dir, checkpoint=True)
            self.assertEqual(cp["status"], "PASS")
            self.assertEqual(get_ready_steps(run_dir)["ready"], ["S3_CONFIGURE"])
            premature = verify_run(run_dir, checkpoint=False)
            self.assertEqual(premature["status"], "FAIL")
            self.assertFalse((run_dir / "completed.md").exists())

            # Native precondition now passes and writes target pipeline files
            generate_pipeline(target, mode="report-only", run_dir=run_dir)
            self.assertTrue((target / "security" / "policy.yaml").is_file())

            # Complete S3 -> S4; claiming S4B_INSTALL_HOOKS with hook_installed=false MUST be rejected
            for step_id, fname in [
                ("S3_CONFIGURE", "evidence/generation-receipt.json"),
                ("S4_VALIDATE_CONFIG", "evidence/pipeline-validation.json"),
            ]:
                (run_dir / fname).write_text('{"status": "PASS"}\n', encoding="utf-8")
                record_step(run_dir, step_id, "PASS", [fname], command=step_id)

            (run_dir / "evidence" / "pre-commit-receipt.json").write_text(
                '{"status": "PASS", "hook_installed": false}\n', encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                record_step(run_dir, "S4B_INSTALL_HOOKS", "PASS", ["evidence/pre-commit-receipt.json"], command="fake-hook")
            (run_dir / "evidence" / "pre-commit-receipt.json").write_text(
                '{"status": "PASS", "hook_installed": true}\n', encoding="utf-8"
            )
            record_step(run_dir, "S4B_INSTALL_HOOKS", "PASS", ["evidence/pre-commit-receipt.json"], command="pre-commit install && pre-commit run --all-files")

            # Complete remaining mandatory steps S5 -> S6
            for step_id, fname in [
                ("S5_EXECUTE_SCANNERS", "evidence/scanner-output.json"),
                ("S6_EVALUATE_GATES", "evidence/gate-result.json"),
            ]:
                (run_dir / fname).write_text('{"status": "PASS"}\n', encoding="utf-8")
                record_step(run_dir, step_id, "PASS", [fname], command=step_id)

            final = verify_run(run_dir, checkpoint=False)
            self.assertEqual(final["status"], "PASS", msg=final["errors"])
            self.assertTrue((run_dir / "completed.md").is_file())
            self.assertEqual(final["conclusions"]["6_production_readiness"], "REMOTE_SETTINGS_UNVERIFIED")

            # Negative control 1: tampered artifact hash fails verification
            (run_dir / "evidence" / "gate-result.json").write_text('{"status": "TAMPERED"}\n', encoding="utf-8")
            tampered = verify_run(run_dir, checkpoint=False)
            self.assertEqual(tampered["status"], "FAIL")
            self.assertTrue(any("tampered" in e for e in tampered["errors"]))

            # Negative control 2: contradictory manual checklist edit fails verification
            (run_dir / "evidence" / "gate-result.json").write_text('{"status": "PASS"}\n', encoding="utf-8")
            (run_dir / "checklist.md").write_text("# Fake all done\n", encoding="utf-8")
            bad_chk = verify_run(run_dir, checkpoint=False)
            self.assertEqual(bad_chk["status"], "FAIL")

            # Negative control 3: mutating intake.json after freeze invalidates pin
            (run_dir / "intake.json").write_text((run_dir / "intake.json").read_text(encoding="utf-8") + "\n", encoding="utf-8")
            stale = verify_run(run_dir, checkpoint=False)
            self.assertEqual(stale["status"], "FAIL")
            self.assertTrue(any("pin mismatch" in e for e in stale["errors"]))


if __name__ == "__main__":
    unittest.main()
