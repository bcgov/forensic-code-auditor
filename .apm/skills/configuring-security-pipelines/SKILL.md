---
name: configuring-security-pipelines
description: >-
  Establishes, configures, validates, and maintains automated security pipelines
  (pre-commit hooks, GitHub Actions, SAST/SCA/IaC/container/secret scanners,
  regression rules, and policy gates) in target repositories. Use when setting up
  or hardening repository security controls or turning forensic audit findings
  into permanent preventive checks; not for running a full forensic audit (use
  forensic-code-auditor) or dynamic PoC verification (use
  verifying-vulnerability-pocs).
argument-hint: "[inventory|configure|rules|validate|harden] [target-repo]"
allowed-tools: Bash, Read, Write, Edit, Glob, Grep
---

# Configuring Security Pipelines (`configuring-security-pipelines`)

Establishes, validates, and incrementally hardens automated security controls (pre-commit hooks, GitHub Actions workflows, scanner rules, and policy gates) in target repositories without breaking working configurations.

## Contents

- [Constraints](#constraints) • [Quick start](#quick-start) • [Workflow](#workflow) • [Verification](#verification) • [References](#references)

## Constraints

1. **Inventory before editing**: Run `scripts/inventory_security_controls.py` first; preserve and reconcile existing controls incrementally without duplicating working scanners.
2. **Fail-closed central gate**: Every scanner feeds `scripts/evaluate_security_gate.py`, which enforces `security/policy.yaml` + `security/exceptions.yaml` and distinguishes `PASS`, `FAIL`, `NOT_CONFIGURED`, `NOT_RUN`, and `INCOMPLETE_COVERAGE`. Unfixed CVEs always remain visible in risk reports.
3. **Time-limited exceptions & owner approval**: Every suppression requires `id`, `package`, `image`/`target`, `justification`, `approver`, `expires_at`, and `remediation_ref`. Changing remote GitHub branch protection or flipping `report-only` -> `enforce` requires explicit owner approval.
4. **Hardened pipelines & pinned tools**: Pin all third-party GitHub Actions to verified 40-char commit SHAs, set `persist-credentials: false` on `actions/checkout`, declare explicit minimal `permissions:`, forbid `continue-on-error: true` on mandatory scanners, redact secret-scanner output (never upload raw secrets), and install Python scanners only from `pip-compile`-locked `security/requirements-security.txt`.
5. **Defense-in-depth shift-left order**: Install and run local pre-commit hooks (`pre-commit install && pre-commit run --all-files`) and local scanners **first** (Layer 1) before pushing to GitHub Actions (Layer 2 authoritative merge gate). Record tool version, DB date, target, and exit code, and confirm non-zero file coverage; never rely on only one layer, and remember passing scans never prove absence of logic flaws.

## Quick start

Run from this skill's root against a target repository:

```bash
python3 scripts/inventory_security_controls.py /path/to/target-repo --json
python3 scripts/workflow_runner.py init --run-dir ../security-runs/target --target /path/to/target-repo --intake ../security-runs/target/intake.json
python3 scripts/generate_security_pipeline.py /path/to/target-repo --run-dir ../security-runs/target --mode report-only --dry-run
python3 scripts/validate_security_pipeline.py /path/to/target-repo --json
python3 scripts/workflow_runner.py verify --run-dir ../security-runs/target
```

## Workflow

1. **Inventory**: Run `inventory_security_controls.py` to detect languages, frameworks, IaC, containers, and existing workflows, hooks, rules, and policies.
2. **Select stack**: Map detected surfaces to SAST, SCA, secret, IaC, and container scanners using [scanner-selection.md](references/scanner-selection.md); plan incremental rollout (`report-only` -> `enforce`). For a small repository with one owner, offer the [small setup](references/scanner-selection.md#small-setup-for-a-one-owner-repository) first.
3. **Render templates incrementally**: Run `generate_security_pipeline.py --dry-run`, then write missing controls from `assets/templates/**/*.jinja` (`.pre-commit-config.yaml`, split `.github/workflows/security-*.yml`, `security/policy.yaml`, `security/exceptions.yaml`, `security/README.md`, `security/deployment-manifest.yaml`) without overwriting working configs. See [pre-commit-configuration.md](references/pre-commit-configuration.md) and [github-actions-security.md](references/github-actions-security.md).
4. **Author regression rules**: Turn confirmed `forensic-code-auditor` vulnerability classes into repository-specific Semgrep/CodeQL rules with paired positive/negative tests (`assets/templates/scanner-configs/semgrep-regression-rule.yaml.jinja`).
5. **Establish policy & merge gates**: Tune `security/policy.yaml` and `security/exceptions.yaml` ([security-gate-policy.md](references/security-gate-policy.md)) and document required branch-protection checks.
6. **Verify Layer 1 hooks & audit pipelines before pushing**: Install and run local pre-commit hooks (`pre-commit install && pre-commit run --all-files`), run local scanners/rule tests to confirm non-zero file coverage, and run `validate_security_pipeline.py` to audit SHA pins, permissions, unsafe patterns, and exception expiry **before** opening a PR for Layer 2 GitHub Actions verification.

## Verification

- Run `python3 -m unittest discover -s tests -v` from this skill's root to verify bundled inventory, generator, gate, and workflow-runner scripts.
- On every target repo change, run `validate_security_pipeline.py <target-repo>` (must exit `0`), execute local scanners/rule tests, and verify via `workflow_runner.py verify`.
- For an independent, read-only review of another repository's GitHub Actions and scanning stack without modifying files, delegate to the companion `security-pipeline-reviewer` sub-agent (`.apm/agents/security-pipeline-reviewer.md`).

## References

- [guided-intake.md](references/guided-intake.md) — One-decision-at-a-time intake interview, conditional deployment questions, plan-approval pin, and standardized run artifacts ([visual overview](references/pipeline-workflow-overview.mmd)).
- [github-repository-governance.md](references/github-repository-governance.md) — Branch protection, Rulesets, CODEOWNERS, signed commits, release tags, and post-change verification.
- [scanner-selection.md](references/scanner-selection.md) — Language, framework, IaC, and container scanner matrix plus incremental rollout strategy.
- [github-actions-security.md](references/github-actions-security.md) — Workflow hardening, 40-char SHA pinning, least-privilege permissions, SARIF upload, and anti-patterns.
- [pre-commit-configuration.md](references/pre-commit-configuration.md) — Fast shift-left hook design, local/CI parity, and opt-in strict mode.
- [security-gate-policy.md](references/security-gate-policy.md) — `policy.yaml`, time-limited `exceptions.yaml`, baselines, merge gates, and forensic-to-regression rule workflow.
- [reference-architecture-exemplar.md](references/reference-architecture-exemplar.md) — Sanitized multi-service reference baseline and real-world hardening anti-patterns.
