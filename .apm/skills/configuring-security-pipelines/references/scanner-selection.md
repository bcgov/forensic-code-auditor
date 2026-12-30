# Scanner Selection and Incremental Rollout

Select the smallest scanner stack that covers every detected surface without duplicating noisy alerts.

## Contents

- [Surface-to-Scanner Matrix](#surface-to-scanner-matrix)
- [Small Setup for a One-Owner Repository](#small-setup-for-a-one-owner-repository)
- [Incremental Adoption Strategy](#incremental-adoption-strategy)
- [Coverage Verification](#coverage-verification)

## Surface-to-Scanner Matrix

| Detected Surface | Primary Scanners | Complementary / Deep Scanners | Notes |
|---|---|---|---|
| Python (`pyproject.toml`, `requirements*.txt`) | Semgrep, Trivy `fs` (`vuln`), `pip-audit` | CodeQL (`python`), Bandit | Pin `requirements.txt` or lockfiles so SCA resolves transitive packages. |
| JS/TS (`package.json`, `pnpm-lock.yaml`) | Semgrep, Trivy `fs` (`vuln`), GitHub Dependency Review | CodeQL (`javascript-typescript`) | Prefer lockfile-backed scans over `package.json`-only checks. |
| Java / Kotlin (`pom.xml`, `build.gradle*`) | Semgrep, Trivy `fs` (`vuln`) | CodeQL (`java-kotlin`), OWASP Dependency-Check | Ensure build-tool cache or lockfiles are present for transitive SCA. |
| .NET (`*.csproj`, `*.sln`) | Semgrep, Trivy `fs` (`vuln`), `dotnet list package --vulnerable` | CodeQL (`csharp`) | Include NuGet `packages.lock.json` for deterministic SCA. |
| Go (`go.mod`) | Semgrep, `govulncheck`, Trivy `fs` | CodeQL (`go`) | `govulncheck` filters to reachable symbols. |
| PHP (`composer.json`) | Semgrep, `composer audit`, Trivy `fs` | PHPStan / Psalm | Pair with `forensic-code-auditor` rules for authz/session checks. |
| Terraform / Bicep / Helm / K8s | Trivy `fs` (`misconfig`), `tflint` | Checkov | Run on both PRs and pre-commit for fast feedback. |
| Dockerfiles / Containers | Trivy `config` + Trivy `image` (`vuln,secret`) + CycloneDX SBOM | Hadolint | Build and scan every deployable image; track base-OS unfixed CVEs separately via baseline deltas. |
| Secrets (all repos) | Trivy `fs` (`secret`) or Gitleaks | GitHub Secret Scanning + Push Protection | Enable pre-commit secret scanning to stop leaks before push. |
| GitHub Actions (`.github/workflows/`) | Action SHA-pin verifier, `actionlint` | CodeQL (`actions`), zizmor | Treat workflow files as privileged code. |
| Legacy Oracle Forms / PL/SQL | `forensic-code-auditor` custom Semgrep rules | Manual forensic audit | Off-the-shelf SAST rarely covers Forms/PL/SQL; rely on custom regression rules. |

## Small Setup for a One-Owner Repository

For a small repository that one person maintains, with no containers, IaC or package lockfiles, offer this first. The full policy and exception files can cost more upkeep than they return.

| Control | Setup |
|---|---|
| Secrets, before each commit | Gitleaks as a local `language: system` hook on staged changes |
| Private terms, before each commit (optional) | A small script that reads a word list kept outside the repository. It reports the line, never the word |
| SAST and shell checks | Semgrep and ShellCheck inside the existing test suite, so there is one command to run |
| Backup in CI | One read-only workflow: secret scan of the full history, the same tests, pinned tools |

- Prove each hook blocks something: try a made-up key and confirm the commit is refused.
- Check whether the plan allows branch protection (`gh api repos/OWNER/REPO/branches/main/protection`). On a private repository under a free personal plan GitHub refuses it, so a red check can't block a merge. Say so.
- Move to the full setup when containers, dependencies, a second maintainer or a deployment appear.

## Incremental Adoption Strategy

Never overwrite working security workflows. Adopt in three reversible phases:

1. **Phase 1 — Observe (`report-only`)**:
   - Inventory existing controls with `scripts/inventory_security_controls.py`.
   - Enable new scanners in `enforcement_mode: report-only` (upload JSON/SARIF artifacts and job summaries without blocking merges).
   - Capture an initial baseline (`security/baselines/`) for known upstream/unfixed debt so new regressions stand out immediately.
2. **Phase 2 — Gate new regressions (`enforce` on PRs)**:
   - Switch `security/policy.yaml` to `enforcement_mode: enforce` for fixable `CRITICAL` and `HIGH` findings.
   - Require time-limited entries in `security/exceptions.yaml` for any temporarily accepted finding.
   - Add pre-commit hooks so developers catch secrets, IaC misconfigs, and unpinned actions locally.
3. **Phase 3 — Continuous hygiene & custom rules**:
   - Add `security-scheduled.yml` (weekly) to detect newly disclosed CVEs and newly available OS/package fixes against baselines.
   - Convert confirmed findings from `forensic-code-auditor` into custom Semgrep/CodeQL regression rules with paired positive/negative test fixtures.

## Coverage Verification

A green check that scanned 0 files is a false sense of security. For every configured scanner, confirm:

- **Target paths match reality**: Every app directory, `requirements*.txt`, `Dockerfile`, and Terraform/Helm root in the inventory appears in workflow inputs or `security/policy.yaml`.
- **Non-zero file coverage**: Inspect scanner logs/JSON outputs for scanned target count > 0.
- **Semgrep's default ignores**: Without a `.semgrepignore`, Semgrep skips folders such as `tests/`. Pass an explicit file list with `--x-ignore-semgrepignore-files`, or add a reviewed `.semgrepignore`. Then compare `paths.scanned` in the JSON output with the files you expected.
- **No accidental global ignores**: Audit `.trivyignore`, `.semgrepignore`, and `codeql` path filters to ensure production directories are not excluded.
- **Avoid duplicate CodeQL runs**: If GitHub Default CodeQL Setup is already enabled on the repository, document it in `security-code.yml` instead of adding a conflicting manual CodeQL workflow.
