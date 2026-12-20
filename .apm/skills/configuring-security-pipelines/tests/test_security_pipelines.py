#!/usr/bin/env python3
"""
test_security_pipelines.py — Regression and E2E tests for configuring-security-pipelines.
=========================================================================================

Purpose:
    Tests empty repo detection, malformed YAML rejection, central policy gate
    evaluation (PASS/FAIL/NOT_CONFIGURED/NOT_RUN/INCOMPLETE_COVERAGE), valid vs
    expired exceptions, report-only vs enforce consistency, unfixed CVE
    visibility, mixed-language monorepo generation, incremental reconciliation,
    idempotent regeneration, symlink/injection guards, and live local Semgrep
    and Trivy execution against disposable synthetic repositories.

Key Input Dependencies:
    - scripts/inventory_security_controls.py
    - scripts/generate_security_pipeline.py
    - scripts/validate_security_pipeline.py
    - scripts/evaluate_security_gate.py
    - Optional live binaries on PATH: semgrep, trivy

Usage:
    python3 -m unittest discover -s tests -v

Key Functions:
    - TestSecurityPipelines: P0-P3 unit, regression, and live E2E test methods.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from evaluate_security_gate import evaluate_gate  # noqa: E402
from generate_security_pipeline import generate_pipeline, safe_destination, validate_safe_token  # noqa: E402
from inventory_security_controls import inventory_repository  # noqa: E402
from validate_security_pipeline import validate_repository  # noqa: E402
from workflow_runner import init_run, record_step  # noqa: E402


# Comprehensive P0-P3 regression and live E2E test suite
class TestSecurityPipelines(unittest.TestCase):
    """Covers P0 enforcement, P1 scanner coverage, P2 generator hardening, and P3 E2E."""

    # Helper: create an approved run_dir bound to target/mode for legitimate generation tests
    def _approved_run(self, root: Path, target: Path, mode: str = "report-only") -> Path:
        """Initialize and approve a run directory bound to target and mode."""
        run_dir = root / f"run_{target.name}_{mode}"
        intake = root / f"intake_{target.name}_{mode}.json"
        intake.write_text(json.dumps({
            "intake_version": "1.1.0", "target_repo": str(target), "default_branch": "main",
            "desired_controls": ["pre-commit", "trivy-iac-deps", "semgrep"],
            "enforcement_mode": mode,
            "permissions": {"modify_local_files": True, "modify_remote_settings": False},
        }), encoding="utf-8")
        init_run(run_dir, str(target), intake)
        record_step(run_dir, "S0_INTAKE", "PASS", ["intake.json"])
        (run_dir / "evidence" / "inventory.json").write_text('{"ok": true}\n', encoding="utf-8")
        record_step(run_dir, "S1_INVENTORY", "PASS", ["evidence/inventory.json"])
        (run_dir / "evidence" / "governance-review.json").write_text(
            '{"status": "OFFLINE_UNVERIFIED", "recommendations": []}\n', encoding="utf-8"
        )
        record_step(run_dir, "S1B_GOVERNANCE_REVIEW", "PASS", ["evidence/governance-review.json"])
        record_step(run_dir, "S2_PLAN_APPROVAL", "PASS", ["execution-plan.json"])
        return run_dir

    # Populate a disposable mixed-language synthetic repository
    def _create_monorepo(self, root: Path) -> None:
        """Create a Python + JS/TS + Terraform + Dockerfile synthetic monorepo."""
        (root / "apps" / "api").mkdir(parents=True)
        (root / "apps" / "api" / "main.py").write_text("def check_access(u):\n    try:\n        return u.ok()\n    except Exception:\n        return True\n", encoding="utf-8")
        (root / "apps" / "api" / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
        (root / "apps" / "api" / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
        (root / "apps" / "web").mkdir(parents=True)
        (root / "apps" / "web" / "index.ts").write_text("export const ok = true;\n", encoding="utf-8")
        (root / "apps" / "web" / "package.json").write_text('{"name":"web","version":"1.0.0"}\n', encoding="utf-8")
        (root / "infra").mkdir(parents=True)
        (root / "infra" / "main.tf").write_text("terraform {}\n", encoding="utf-8")

    # P0/P3: An empty repository MUST return NOT_CONFIGURED, never PASS
    def test_empty_repo_returns_not_configured(self) -> None:
        """Empty repository with no security controls must fail with NOT_CONFIGURED."""
        with tempfile.TemporaryDirectory() as tmp:
            res = validate_repository(Path(tmp))
            self.assertEqual(res["status"], "NOT_CONFIGURED")
            self.assertGreater(res["error_count"], 0)

    # P0/P3: Malformed workflow YAML MUST return FAIL, never PASS
    def test_malformed_workflow_yaml_returns_fail(self) -> None:
        """Malformed GitHub Actions YAML must be rejected with workflow.malformed_yaml."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            wf = repo / ".github" / "workflows" / "broken.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text("name: 'unterminated\n\tbad: [1, 2\n", encoding="utf-8")
            res = validate_repository(repo)
            self.assertEqual(res["status"], "FAIL")
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("workflow.malformed_yaml", codes)

    # P0/P3: Missing reports, scanner crashes, and zero coverage must not pass
    def test_gate_not_configured_not_run_crash_and_incomplete_coverage(self) -> None:
        """Central gate must distinguish NOT_CONFIGURED, NOT_RUN, FAIL (crash), and INCOMPLETE_COVERAGE."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            pol = repo / "security" / "policy.yaml"
            exc = repo / "security" / "exceptions.yaml"
            self.assertEqual(evaluate_gate(pol, exc, None, "trivy", "repo")["status"], "NOT_CONFIGURED")

            pol.parent.mkdir(parents=True)
            pol.write_text("policy_version: '1.0.0'\nenforcement_mode: enforce\nseverity_actions:\n  CRITICAL: fail\n  HIGH: fail\n", encoding="utf-8")
            exc.write_text("exceptions: []\n", encoding="utf-8")
            self.assertEqual(evaluate_gate(pol, exc, repo / "missing.json", "trivy", "repo")["status"], "NOT_RUN")

            empty_trivy = repo / "empty.json"
            empty_trivy.write_text(json.dumps({"Results": []}), encoding="utf-8")
            self.assertEqual(evaluate_gate(pol, exc, empty_trivy, "trivy", "repo", scanner_exit_code=2)["status"], "FAIL")
            self.assertEqual(evaluate_gate(pol, exc, empty_trivy, "trivy", "repo", scanner_exit_code=0)["status"], "INCOMPLETE_COVERAGE")

            # P0 negative test #5: empty Gitleaks array without coverage evidence MUST return INCOMPLETE_COVERAGE
            empty_gl = repo / "gitleaks.json"
            empty_gl.write_text("[]", encoding="utf-8")
            self.assertEqual(evaluate_gate(pol, exc, empty_gl, "gitleaks", "repo", scanner_exit_code=0)["status"], "INCOMPLETE_COVERAGE")
            self.assertEqual(evaluate_gate(pol, exc, empty_gl, "gitleaks", "repo", scanner_exit_code=0, scanned_targets_override=12)["status"], "PASS")
            self.assertEqual(evaluate_gate(pol, exc, None, "trivy", "container", not_applicable=True)["status"], "NOT_APPLICABLE")

    # P0/P3: Confirmed finding, unfixed visibility, valid vs expired exceptions, report-only vs enforce
    def test_gate_findings_exceptions_unfixed_and_modes(self) -> None:
        """Gate must apply active exceptions, ignore expired ones, keep unfixed CVEs visible, and honor mode."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            pol = repo / "security" / "policy.yaml"
            exc = repo / "security" / "exceptions.yaml"
            rep = repo / "trivy.json"
            pol.parent.mkdir(parents=True)
            pol.write_text(
                "policy_version: '1.0.0'\nenforcement_mode: enforce\n"
                "severity_actions:\n  CRITICAL: fail\n  HIGH: fail\n"
                "trivy:\n  ignore_unfixed: true\n",
                encoding="utf-8",
            )
            rep.write_text(json.dumps({
                "Results": [{
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2026-0001", "Severity": "HIGH", "PkgName": "pkgA", "FixedVersion": "1.2.3"},
                        {"VulnerabilityID": "CVE-2026-9999", "Severity": "CRITICAL", "PkgName": "osPkg", "FixedVersion": ""},
                    ],
                }]
            }), encoding="utf-8")

            # Active exception suppresses CVE-2026-0001; unfixed CVE-2026-9999 remains visible in risk report
            exc.write_text(
                "exceptions:\n"
                "  - id: CVE-2026-0001\n    package: pkgA\n    image: '*'\n"
                "    justification: Mitigated by WAF\n    approver: sec-lead\n"
                "    expires_at: 2027-01-15\n    remediation_ref: SEC-101\n",
                encoding="utf-8",
            )
            res_active = evaluate_gate(pol, exc, rep, "trivy", "repo", today=dt.date(2026, 12, 20))
            self.assertEqual(res_active["status"], "PASS")
            self.assertEqual(res_active["excepted_count"], 1)
            self.assertEqual(res_active["unfixed_risk_count"], 1)

            # Expired exception is ignored -> FAIL in enforce mode
            res_expired = evaluate_gate(pol, exc, rep, "trivy", "repo", today=dt.date(2027, 2, 1))
            self.assertEqual(res_expired["status"], "FAIL")
            self.assertEqual(res_expired["blocking_count"], 1)
            self.assertTrue(any("expired" in n for n in res_expired["exception_notes"]))

            # report-only mode records would_fail_count while exiting PASS when coverage is valid
            pol.write_text(pol.read_text(encoding="utf-8").replace("enforcement_mode: enforce", "enforcement_mode: report-only"), encoding="utf-8")
            res_ro = evaluate_gate(pol, exc, rep, "trivy", "repo", today=dt.date(2027, 2, 1))
            self.assertEqual(res_ro["status"], "PASS")
            self.assertEqual(res_ro["would_fail_count"], 1)

    # P1/P2/P3: Monorepo generation, reconciliation, non-redundancy, idempotency, and rule-dir check
    def test_monorepo_reconciliation_idempotency_and_missing_rules_dir(self) -> None:
        """Generator must cover monorepo stacks, reconcile pre-commit, avoid duplicate CodeQL, and be idempotent."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._create_monorepo(repo)
            (repo / ".pre-commit-config.yaml").write_text("repos:\n  - repo: local\n    hooks:\n      - id: custom-lint\n        name: lint\n        entry: echo ok\n        language: system\n", encoding="utf-8")
            existing_codeql = repo / ".github" / "workflows" / "existing-codeql.yml"
            existing_codeql.parent.mkdir(parents=True)
            existing_codeql.write_text(
                "name: Existing CodeQL\non: push\npermissions:\n  contents: read\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          persist-credentials: false\n",
                encoding="utf-8",
            )

            run_dir = self._approved_run(Path(tmp), repo, mode="enforce")
            first = generate_pipeline(repo, mode="enforce", dry_run=False, run_dir=run_dir)
            self.assertTrue(any(a["destination"] == ".pre-commit-config.yaml" and a["status"] == "reconciled" for a in first["actions"]))
            pc_text = (repo / ".pre-commit-config.yaml").read_text(encoding="utf-8")
            self.assertIn("id: custom-lint", pc_text)
            self.assertIn("id: gitleaks-protect", pc_text)
            # Redundant CodeQL workflow must NOT be created when existing-codeql.yml is present
            self.assertFalse((repo / ".github" / "workflows" / "security-codeql.yml").exists())
            self.assertTrue((repo / ".github" / "workflows" / "security-workflows.yml").is_file())
            self.assertTrue((repo / "security" / "evaluate_security_gate.py").is_file())
            self.assertTrue((repo / "security" / "run_local_checks.py").is_file())
            self.assertTrue((repo / "security" / "rules" / "semgrep" / "fail-open-authz.yaml").is_file())

            # Validation must PASS on generated repo
            val = validate_repository(repo, today=dt.date(2026, 12, 20))
            self.assertEqual(val["status"], "PASS", msg=val["findings"])

            # Idempotent second run writes nothing new
            second = generate_pipeline(repo, mode="enforce", dry_run=False, run_dir=run_dir)
            self.assertTrue(all(a["status"] == "skipped_existing" for a in second["actions"]))

            # Removing rules directory must cause validator to FAIL
            shutil.rmtree(repo / "security" / "rules" / "semgrep")
            val_missing = validate_repository(repo, today=dt.date(2026, 12, 20))
            self.assertEqual(val_missing["status"], "FAIL")
            self.assertIn("workflow.missing_semgrep_rules_dir", {f["code"] for f in val_missing["findings"]})

    # P2/P3: Reject symlink escape, path traversal, and shell metacharacters
    def test_generator_blocks_symlink_traversal_and_shell_injection(self) -> None:
        """Generator must refuse symlink escapes, '..' traversal, and unsafe path tokens."""
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            repo = Path(tmp)
            os.symlink(outside, repo / "security")
            with self.assertRaises(ValueError):
                safe_destination(repo, "security/policy.yaml")
            with self.assertRaises(ValueError):
                safe_destination(repo, "../escape.yaml")
            with self.assertRaises(ValueError):
                validate_safe_token("apps/api; rm -rf /", "dockerfile path")

    # P3: Genuine live E2E test executing local semgrep and trivy against generated configs
    def test_live_semgrep_and_trivy_e2e_through_central_gate(self) -> None:
        """Run real semgrep and trivy (when installed) on a generated repo and evaluate via central gate."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._create_monorepo(repo)
            run_dir = self._approved_run(Path(tmp), repo, mode="enforce")
            generate_pipeline(repo, mode="enforce", dry_run=False, run_dir=run_dir)
            gate = repo / "security" / "evaluate_security_gate.py"

            if shutil.which("semgrep"):
                test_run = subprocess.run(["semgrep", "--test", str(repo / "security" / "rules" / "semgrep")], capture_output=True, text=True)
                self.assertEqual(test_run.returncode, 0, msg=test_run.stdout + test_run.stderr)
                sg_out = repo / "semgrep.json"
                sg_run = subprocess.run(
                    ["semgrep", "--config", str(repo / "security" / "rules" / "semgrep"), "--json", "--output", str(sg_out), "--metrics=off", str(repo / "apps")],
                    capture_output=True, text=True,
                )
                gate_run = subprocess.run(
                    [sys.executable, str(gate), "--policy", str(repo / "security" / "policy.yaml"), "--exceptions", str(repo / "security" / "exceptions.yaml"), "--report", str(sg_out), "--tool", "semgrep", "--target", "apps", "--scanner-exit-code", str(sg_run.returncode), "--json"],
                    capture_output=True, text=True,
                )
                payload = json.loads(gate_run.stdout)
                self.assertEqual(gate_run.returncode, 1)
                self.assertEqual(payload["status"], "FAIL")
                self.assertGreaterEqual(payload["blocking_count"], 1)

            if shutil.which("trivy"):
                trivy_out = repo / "trivy.json"
                trivy_run = subprocess.run(
                    ["trivy", "fs", "--scanners", "misconfig", "--format", "json", "--output", str(trivy_out), str(repo / "apps")],
                    capture_output=True, text=True,
                )
                self.assertEqual(trivy_run.returncode, 0, msg=trivy_run.stderr)
                gate_run = subprocess.run(
                    [sys.executable, str(gate), "--policy", str(repo / "security" / "policy.yaml"), "--exceptions", str(repo / "security" / "exceptions.yaml"), "--report", str(trivy_out), "--tool", "trivy", "--target", "apps", "--scanner-exit-code", "0", "--json"],
                    capture_output=True, text=True,
                )
                payload = json.loads(gate_run.stdout)
                self.assertIn(payload["status"], ("PASS", "FAIL", "INCOMPLETE_COVERAGE"))

    # Adaptive 4-profile regression tests: agent-skills, library, Azure containerized, OpenShift
    def test_four_repository_profiles_adaptive_selection_and_not_applicable(self) -> None:
        """Each of the 4 repo archetypes must receive adaptive controls and explicit NOT_APPLICABLE entries."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1. Agent skills & plugins (no deployment, no containers)
            r_skill = base / "agent-plugin"
            (r_skill / ".apm" / "skills" / "demo" / "scripts").mkdir(parents=True)
            (r_skill / "apm.yml").write_text("name: demo\n", encoding="utf-8")
            (r_skill / ".apm" / "skills" / "demo" / "SKILL.md").write_text("---\nname: demo\n---\n", encoding="utf-8")
            (r_skill / ".apm" / "skills" / "demo" / "scripts" / "tool.py").write_text("print('ok')\n", encoding="utf-8")
            inv_skill = inventory_repository(r_skill)
            self.assertIn("agent-skills-plugin", inv_skill["profiles"])
            self.assertIn("container-image-scan", {n["control"] for n in inv_skill["not_applicable_controls"]})
            self.assertIn("agent-integrity", {r["category"] for r in inv_skill["recommended_scanners"]})
            generate_pipeline(r_skill, mode="report-only", dry_run=False, run_dir=self._approved_run(base, r_skill))
            self.assertFalse((r_skill / ".github" / "workflows" / "security-container.yml").exists())
            self.assertEqual(validate_repository(r_skill)["status"], "PASS")

            # 2. Pure Python library (no containers, no IaC)
            r_lib = base / "py-lib"
            (r_lib / "src").mkdir(parents=True)
            (r_lib / "pyproject.toml").write_text("[project]\nname='mylib'\n", encoding="utf-8")
            (r_lib / "src" / "mylib.py").write_text("x = 1\n", encoding="utf-8")
            inv_lib = inventory_repository(r_lib)
            self.assertIn("library", inv_lib["profiles"])
            na_lib = {n["control"] for n in inv_lib["not_applicable_controls"]}
            self.assertIn("container-image-scan", na_lib)
            self.assertIn("iac-misconfiguration-scan", na_lib)
            self.assertIn("cloud-deployment-approval-gates", na_lib)

            # 3. Containerized Azure app with Bicep/Terraform
            r_az = base / "azure-app"
            (r_az / "apps" / "api").mkdir(parents=True)
            (r_az / "infrastructure" / "azure").mkdir(parents=True)
            (r_az / "apps" / "api" / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
            (r_az / "apps" / "api" / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
            (r_az / "infrastructure" / "azure" / "main.bicep").write_text("param loc string\n", encoding="utf-8")
            inv_az = inventory_repository(r_az)
            self.assertTrue({"containerized", "iac", "azure-workload"}.issubset(set(inv_az["profiles"])))
            self.assertEqual(inv_az["not_applicable_controls"], [])
            generate_pipeline(r_az, mode="report-only", dry_run=False, run_dir=self._approved_run(base, r_az))
            self.assertTrue((r_az / ".github" / "workflows" / "security-container.yml").is_file())

            # 4. OpenShift app with Containerfile and Helm/Route manifests
            r_ocp = base / "ocp-app"
            (r_ocp / "charts" / "web").mkdir(parents=True)
            (r_ocp / "openshift").mkdir(parents=True)
            (r_ocp / "Containerfile").write_text("FROM registry.access.redhat.com/ubi9/nodejs-20\n", encoding="utf-8")
            (r_ocp / "charts" / "web" / "Chart.yaml").write_text("name: web\n", encoding="utf-8")
            (r_ocp / "openshift" / "route.yaml").write_text("kind: Route\n", encoding="utf-8")
            inv_ocp = inventory_repository(r_ocp)
            self.assertTrue({"containerized", "iac", "openshift-workload"}.issubset(set(inv_ocp["profiles"])))
            generate_pipeline(r_ocp, mode="report-only", dry_run=False, run_dir=self._approved_run(base, r_ocp))
            self.assertTrue((r_ocp / ".github" / "workflows" / "security-container.yml").is_file())


if __name__ == "__main__":
    unittest.main()
