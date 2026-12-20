# Security Gate Policy, Exceptions, and Regression Rules

Centralize thresholds, exceptions, and baselines in version-controlled files under `security/` so policy decisions are auditable, reviewable in PRs, and enforced identically across local runs and CI.

## Contents

- [Policy File (`security/policy.yaml`)](#policy-file-securitypolicyyaml)
- [Time-Limited Exceptions (`security/exceptions.yaml`)](#time-limited-exceptions-securityexceptionsyaml)
- [Baselines and Scheduled Delta Tracking](#baselines-and-scheduled-delta-tracking)
- [Branch Protection and Merge Gates](#branch-protection-and-merge-gates)
- [Turning Forensic Audit Findings into Regression Rules](#turning-forensic-audit-findings-into-regression-rules)

## Policy File (`security/policy.yaml`)

Keep one declarative policy file consumed by both local runners and CI:

- `policy_version`: Semantic version string (e.g., `"1.0.0"`).
- `enforcement_mode`: `report-only` (initial rollout) or `enforce` (blocks merges on failing severities).
- `severity_actions`: Map `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` to `fail`, `warn`, or `report`.
- `ignore_unfixed`: Boolean controlling whether upstream OS CVEs without a vendor fix block PRs (when `true`, pair with `security-scheduled.yml` to alert as soon as a fix lands).
- `languages`, `scan_paths`, `images`: Explicit inventory of what must be scanned so new apps or Dockerfiles are not silently skipped.

Use `assets/templates/scanner-configs/policy.yaml.jinja` as the starting template.

## Time-Limited Exceptions (`security/exceptions.yaml`)

Never use permanent inline `# nosemgrep` or unbounded `.trivyignore` entries for high-severity findings. Every exception in `security/exceptions.yaml` MUST include:

| Field | Requirement |
|---|---|
| `id` | Exact CVE, GHSA, AVD, or rule ID (never `*`). |
| `package` | Affected package name, or `*` for IaC/config checks. |
| `image` / `target` | Scoped image name or path (`*` only for repo-wide findings). |
| `justification` | Why the risk is mitigated or temporarily accepted. |
| `approver` | Named human approver or security role. |
| `expires_at` | ISO-8601 date (`YYYY-MM-DD`); maximum 90 days recommended. |
| `remediation_ref` | Issue or PR link/key tracking the permanent fix. |

The policy evaluator MUST ignore expired or incomplete exceptions automatically and fail closed.

## Baselines and Scheduled Delta Tracking

- Store known, accepted baseline findings (such as unfixed base-image OS CVEs) in `security/baselines/` as JSON snapshots.
- Run `security-scheduled.yml` weekly to compare live scans against the baseline and open or update a single deduplicated GitHub issue whenever a new CVE appears or a previously unfixed CVE gains an upstream fix.

## Branch Protection and Merge Gates

Configure GitHub Rulesets / Branch Protection on `main`:

1. Require PRs with at least one human review (and CODEOWNERS review on `.github/workflows/` and `security/`).
2. Require status checks from `security-code.yml`, `security-dependencies.yml`, and (when containers exist) `security-container.yml`.
3. Disallow force-push and bypasses for routine merges.

## Turning Forensic Audit Findings into Regression Rules

When `forensic-code-auditor` confirms a vulnerability class (e.g., fail-open authz, ambient header trust, unscoped tenant lookup, missing state-transition guard):

1. Generalize the confirmed sink/anti-pattern into a custom Semgrep rule under `security/rules/semgrep/` using `assets/templates/scanner-configs/semgrep-regression-rule.yaml.jinja`.
2. Add a paired test fixture containing both `# ruleid: <rule-id>` (vulnerable) and `# ok: <rule-id>` (safe) cases.
3. Run `semgrep --test security/rules/semgrep` and confirm 100% pass.
4. Wire `security/rules/semgrep` into `security-code.yml` (and optionally `.pre-commit-config.yaml`) so the vulnerability class cannot recur.
