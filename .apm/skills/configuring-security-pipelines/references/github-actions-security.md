# GitHub Actions Security and Pipeline Hardening

Security workflows run with elevated repository tokens (`security-events: write`, `issues: write`, `pull-requests: write`) and must be hardened as privileged code.

## Contents

- [Split Workflow Architecture](#split-workflow-architecture)
- [Hardening Checklist](#hardening-checklist)
- [Common Pipeline Vulnerabilities to Reject](#common-pipeline-vulnerabilities-to-reject)
- [SARIF and Artifact Hygiene](#sarif-and-artifact-hygiene)

## Split Workflow Architecture

Separate security concerns into focused workflows so each runs with the minimum required `permissions:` and clear branch-protection check names:

| Workflow | Trigger | Minimal Permissions | Purpose |
|---|---|---|---|
| `security-code.yml` | `pull_request`, `push` (`main`), `workflow_dispatch` | `contents: read`, `security-events: write` | SAST (Semgrep / CodeQL), IaC misconfig, and secret scanning. |
| `security-dependencies.yml` | `pull_request` (`main`), `workflow_dispatch` | `contents: read`, `pull-requests: write` | GitHub Dependency Review, Trivy manifest scan, ecosystem audit (`pip-audit`, `npm audit`, etc.). |
| `security-container.yml` | `pull_request` (`main`), `workflow_dispatch`, `workflow_call` | `contents: read`, `security-events: write` | Build deployable images, scan OS + app packages, emit CycloneDX SBOM + SARIF, enforce `security/policy.yaml`. |
| `security-scheduled.yml` | `schedule` (weekly), `workflow_dispatch` | `contents: read`, `security-events: write`, `issues: write` | Re-scan images/dependencies against `security/baselines/` and open or update a single deduplicated tracking issue. |

## Hardening Checklist

1. **Pin every external action to a 40-char commit SHA**:
   - Use `uses: owner/repo@<40-hex-sha> # vX.Y.Z` (never mutable `@main`, `@v4`, or `@latest`).
   - Add `.github/dependabot.yml` with `package-ecosystem: "github-actions"` to keep pinned SHAs current.
   - Enforce SHA pinning in pre-commit and CI (`validate_security_pipeline.py`).
2. **Declare explicit top-level `permissions:`**:
   - Start with `contents: read` and add only the narrowest write scope needed per job.
   - Never use `permissions: write-all`.
3. **Protect untrusted PR execution**:
   - Run PR scans on `pull_request`, not `pull_request_target`.
   - Never pass secrets to fork PR workflows unless isolated behind an approved environment gate.
4. **Prevent script injection**:
   - Pass untrusted GitHub context values (`github.event.pull_request.title`, `github.head_ref`, issue bodies) through `env:` variables rather than inline `${{ ... }}` interpolation in `run:` blocks.
5. **Fail closed on policy evaluation**:
   - Run the policy evaluator (`security-policy.py` or equivalent) as a required step without `continue-on-error: true`.
   - Reserve `continue-on-error: true` strictly for optional UI integrations (e.g., SARIF upload when GHAS Code Scanning is disabled on private repos without a license).

## Common Pipeline Vulnerabilities to Reject

`scripts/validate_security_pipeline.py` flags these patterns as errors:

- Unpinned third-party `uses:` references (anything not starting with `./` and lacking `@<40-hex-sha>`).
- Missing top-level `permissions:` or `permissions: write-all`.
- `pull_request_target` combined with `actions/checkout` using `github.event.pull_request.head.sha` or `head.ref`.
- Inline shell interpolation of untrusted PR/issue fields in `run:` scripts.
- TLS/SSH bypasses (`--insecure`, `curl -k`, `StrictHostKeyChecking=no`).
- Unpinned ad-hoc `pip install <pkg>` in workflow `run:` steps (must install from a `pip-compile`-locked `-r` requirements file).
- `continue-on-error: true` on the primary security enforcement/policy gate step.

## SARIF and Artifact Hygiene

- Upload SARIF with a distinct `category:` per scanner/image (e.g., `trivy-config-secrets`, `trivy-container-<name>`) so GitHub Code Scanning does not overwrite previous results.
- Upload JSON, SARIF, and CycloneDX SBOM artifacts with `if: always()` and bounded `retention-days` (30 days for PRs, 90 days for scheduled scans).
- Never print raw secrets or full `.env` files to workflow logs or `$GITHUB_STEP_SUMMARY`.
