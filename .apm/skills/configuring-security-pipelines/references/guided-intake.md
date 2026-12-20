# Guided Intake for Configuring Security Pipelines

Discover repository facts deterministically with `scripts/inventory_security_controls.py` and local tool readiness with `run_local_checks.py --check-env` **before** asking the operator anything. Ask only unresolved decisions, **strictly one simple question per turn**, in **plain language**:

- **Explain options in everyday terms**: say what happens on your computer before a commit vs. what happens on a GitHub Pull Request (for example, "reports issues without blocking merges" instead of raw config keys).
- **Never bundle multiple decisions into one question**: ask one clear choice, wait for the answer, then move to the next.
- **No jargon dumps**: avoid listing raw filenames, CLI flags, or YAML keys during the interview unless the user asks for technical details.
- **Guide missing local tool setup**: if local tools (`trivy`, `gitleaks`, `semgrep`, `actionlint`, `zizmor`, `pre-commit`) are missing, tell the user clearly what each tool checks and offer the exact OS install command (`brew` on macOS, `winget` on Windows) before enabling pre-commit hooks.

## Contents

- [Auto-Discovered vs Operator Decisions](#auto-discovered-vs-operator-decisions)
- [Plan Freeze and Approval Binding](#plan-freeze-and-approval-binding)
- [Standardized Run Artifacts](#standardized-run-artifacts)

## Auto-Discovered vs Operator Decisions

| Decision | Source |
|---|---|
| Repository profile (`agent-skills-plugin`, `library`, `containerized`, `iac`, `azure-workload`, `openshift-workload`, `monorepo`), languages, manifests, Dockerfiles, IaC, agent assets, existing controls, and `NOT_APPLICABLE` controls | Auto-discovered by `scripts/inventory_security_controls.py` |
| Target repository path & default branch | Auto-discovered from `git`, confirm if ambiguous |
| Detected vs planned future capabilities | Confirm whether any planned containers/deployments exist before generating deployment controls |
| GitHub licensing (GHAS Code Scanning, Default CodeQL Setup, Dependency Review) | Ask operator if unknown |
| Branch governance (protected branches, PR/review rules, CODEOWNERS, signed commits, tag protection) | Follow [github-repository-governance.md](github-repository-governance.md); never assume multi-branch GitFlow |
| Desired controls & exclusions | Propose adaptive stack from inventory, ask to confirm |
| Rollout mode (`report-only` vs `enforce`) and severity thresholds | Default `report-only`, ask before `enforce` |
| Exception handling policy (max expiry, approver role) | Default 90-day expiry + named approver |
| Runner restrictions, network access, credential rules | Ask only if self-hosted or air-gapped |
| Permission to modify local files vs remote branch protection / Rulesets | Separate explicit approvals required; default `modify_remote_settings: false` |

## Conditional Deployment Interview (Only When Containers or Deployments Exist)

Skip this section completely for `agent-skills-plugin` or `library` repositories with no containers or cloud deployments (record `deployment_context: "NOT_APPLICABLE"`). Ask only when `containerized`, `azure-workload`, or `openshift-workload` is detected or explicitly planned:

1. Build contexts, Dockerfiles/Containerfiles, and approved container base images.
2. Container image registries, artifact promotion flow, SBOM generation, and image signing/provenance.
3. Deployment targets (Azure Container Apps/AKS, OpenShift Silver/Gold/Emerald, etc.) and IaC roots.
4. Environments (`dev`, `test`, `prod`), workload identities/OIDC/service accounts, and human deployment approval gates.
5. Runtime/scheduled CVE rescanning, baseline tracking, and rollback/release strategies.

## Plan Freeze and Approval Binding

1. Persist confirmed answers to `<RUN_DIR>/intake.json` (matching `assets/templates/intake.template.json`).
2. Run `scripts/workflow_runner.py init --run-dir <RUN_DIR> --target <REPO> --intake <RUN_DIR>/intake.json`.
3. Present `<RUN_DIR>/execution-plan.json` (bound to a SHA-256 pin in `run.json`) and confirm owner approval before running `S3_CONFIGURE`.
4. If intake or plan changes materially, re-freeze and request reconfirmation; downstream receipts are invalidated automatically.

## Standardized Run Artifacts

Store each run in a separate directory outside the plugin source repository (e.g., `../security-runs/<repo>-<YYYY-MM-DD>/`):

- `intake.json` — validated intake decisions and permissions
- `execution-plan.json` — frozen scope, scanner stack, and target files
- `workflow.mmd` — Mermaid DAG generated directly from `workflow-contract.json`
- `checklist.md` — executable checklist generated from `workflow-contract.json`
- `run.json` — unique run ID, pinned contract + plan + intake SHA-256 digests
- `trace.json` — ordered step execution trace
- `evidence/` — per-step JSON receipts (`<STEP_ID>.json`) and raw scanner/validator outputs
- `validation-report.json` — 6-conclusion verification report
- `completed.md` — written **only** when `workflow_runner.py verify` exits `0`
