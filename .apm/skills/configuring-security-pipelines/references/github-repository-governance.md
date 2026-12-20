# GitHub Repository Governance and Branch Protection

Local workflow files alone do **not** enforce branch protection, required status checks, or review rules. Always inventory existing remote settings (where authorized), interview the owner for unresolved governance decisions, obtain explicit approval before applying remote changes, and verify the applied remote state afterward.

## Contents

- [Discovery Commands (Read-Only)](#discovery-commands-read-only)
- [Guided Governance Interview](#guided-governance-interview)
- [Recommended Defaults by Repository Profile](#recommended-defaults-by-repository-profile)
- [Approval and Post-Change Verification](#approval-and-post-change-verification)

## Discovery Commands (Read-Only)

When `gh` CLI is authenticated and read-only remote inspection is authorized:

```bash
gh repo view --json defaultBranchRef,visibility,deleteBranchOnMerge,allowMergeCommit,allowSquashMerge,allowRebaseMerge
gh api repos/{owner}/{repo}/branches --jq '.[].name'
gh api repos/{owner}/{repo}/rulesets
gh api repos/{owner}/{repo}/branches/{default_branch}/protection
gh api repos/{owner}/{repo}/environments --jq '.environments[].name'
```

If remote access is unavailable or unauthorized, record `remote_settings_verified: false` and `6_production_readiness: REMOTE_SETTINGS_UNVERIFIED` in `validation-report.json`.

## Guided Governance Interview

Ask only unresolved questions, one decision at a time:

1. **Branch topology**: Which branches serve development, integration, release, and production purposes? (Do not assume GitFlow; protected `main` + short-lived feature branches is preferred for small/skill/library repos.)
2. **Protected branches**: Which branches require protection rules or Rulesets?
3. **Direct pushes**: Are direct pushes to protected branches prohibited?
4. **Pull requests**: Are pull requests mandatory for all changes to protected branches?
5. **Approving reviews**: How many approving human reviews are required before merge?
6. **Stale approvals**: Should new commits dismiss prior approvals?
7. **CODEOWNERS**: Is CODEOWNERS approval required (especially for `.github/workflows/`, `security/`, `.apm/agents/`, and `.apm/hooks/`)?
8. **Required status checks**: Which security and functional checks must pass before merge (and must branches be up to date)?
9. **Signed commits**: Should signed commits (SSH/GPG) be required?
10. **Force push & deletion**: Are force pushes and branch deletion blocked on protected branches?
11. **Bypass authority**: Which administrators, teams, or automation identities (if any) have bypass authority?
12. **Release tags**: Should release tags (e.g., `v*`) be protected against deletion or re-tagging?
13. **Deployment environments**: Where deployment environments exist (`dev`, `test`, `prod`), which require human deployment approvals and branch restrictions?

## Recommended Defaults by Repository Profile

| Setting | Agent Skills / Library (Small Team) | Application / Containerized / Cloud Workload |
|---|---|---|
| **Branch model** | Protected `main` + short-lived feature branches | Protected `main` (+ optional `release/*` if versioned deploys) |
| **Direct push / force push / delete** | Blocked on `main` | Blocked on `main` and release branches |
| **PRs & approving reviews** | Mandatory PR, 1 approval (or 0 with required checks for solo repo) | Mandatory PR, 1–2 approvals + dismiss stale approvals |
| **CODEOWNERS** | Required on `.github/workflows/`, `security/`, `.apm/` | Required on `.github/workflows/`, `security/`, `infrastructure/` |
| **Required checks** | Unit tests + `security-code` + `security-dependencies` + `security-workflows` + skill/schema audits | Unit tests + `security-code` + `security-dependencies` + `security-container` + `security-workflows` |
| **Signed commits** | Recommended (required if org policy mandates) | Required for regulated/Protected B workloads |
| **Release tag protection** | Protect `v*` tags if published as APM/PyPI/npm package | Protect `v*` tags and immutable container digests |
| **Deployment environments** | `NOT_APPLICABLE` (no cloud deployment) | Protected `test`/`prod` environments with required reviewers & OIDC |

## Approval and Post-Change Verification

1. Present the exact proposed Ruleset / branch-protection JSON diff to the owner and obtain **separate explicit approval** from local file edits.
2. Never add path-filtered workflows (e.g., `security-workflows.yml` with `paths:`) as mandatory `required_status_checks` on `main`, or unrelated PRs will hang waiting for a skipped check. Reconcile required check names against the actual check names emitted on a real PR run.
3. Never apply remote GitHub settings silently during local pipeline generation.
4. After authorized application, re-run the read-only `gh api` discovery commands, save the JSON output as an evidence receipt, and only then set `permissions.remote_settings_verified: true`.
