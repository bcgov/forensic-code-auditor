# Reference Architecture Exemplar (Sanitized Multi-Service Baseline)

Anonymized reference baseline distilled from production multi-service Python + Docker + Terraform repositories, highlighting what a mature shift-left and CI security pipeline looks like and the real-world drift patterns reviewers catch most often.

## Contents

- [Reference Control Layout](#reference-control-layout)
- [Strengths to Emulate](#strengths-to-emulate)
- [Common Real-World Gaps Caught on Existing Repos](#common-real-world-gaps-caught-on-existing-repos)

## Reference Control Layout

A well-structured multi-service repository separates concerns cleanly across four workflow files, declarative policy files, and a cross-platform pre-commit runner:

```text
<target-repo>/
├── .pre-commit-config.yaml                    # Calls security/run_local_checks.py (strict opt-in)
├── .github/
│   ├── dependabot.yml                         # Weekly github-actions SHA updates (+ incident ignores)
│   └── workflows/
│       ├── security-code.yml                  # Trivy IaC/config + Gitleaks (redacted) + Semgrep
│       ├── security-dependencies.yml          # Dependency Review + Trivy vuln + locked pip-audit
│       ├── security-container.yml             # Matrix build + Trivy image + CycloneDX SBOM
│       ├── security-workflows.yml             # actionlint + zizmor on .github/workflows/
│       └── security-scheduled.yml             # Weekly rescan + baseline delta + deduplicated issue
└── security/
    ├── README.md                              # Rollout mode, local install & verification guide
    ├── policy.yaml                            # Severity actions, enforcement_mode, scan_paths, images
    ├── exceptions.yaml                        # Scoped, approver-attributed, ISO-expiry suppressions
    ├── requirements-security.in / .txt        # Pinned scanner floors compiled via pip-compile
    ├── evaluate_security_gate.py              # Fail-closed central gate (stdlib-only via yaml_lite.py)
    ├── run_local_checks.py                    # Cross-platform hook wrapper (SECURITY_HOOKS_STRICT=1)
    ├── baselines/trivy-baseline.json          # Accepted upstream/OS baseline for weekly delta tracking
    └── rules/semgrep/                         # Custom forensic regression rules + paired test fixtures
```

## Strengths to Emulate

1. **40-char SHA pinning + Dependabot**: Every `uses:` pins an immutable 40-char commit SHA with a `# vX.Y.Z` version comment, kept fresh by `.github/dependabot.yml`.
2. **Central fail-closed policy evaluation**: Scanners emit JSON/SARIF/SBOM and hand off to a single deterministic gate that enforces `policy.yaml` and `exceptions.yaml` identically locally and in CI.
3. **Cross-platform developer ergonomics**: Pre-commit hooks call a Python wrapper (`SECURITY_HOOKS_STRICT=1` / `CI=true`) so contributors without local binaries receive an install hint while CI and strict workstations fail closed.
4. **GitHub Default CodeQL Setup awareness**: When GitHub Default CodeQL Setup is already active in repository settings, record it in `intake.json` (`default_codeql_setup: true`) rather than adding a conflicting `security-codeql.yml`.
5. **Scheduled OS CVE tracking**: Weekly rescans compare against `security/baselines/` and update a single deduplicated tracking issue rather than spamming duplicate issues.

## Common Real-World Gaps Caught on Existing Repos

When auditing an existing repository (even one with mature security workflows), check specifically for these recurring defects:

| Defect | Risk | Remediation |
|---|---|---|
| `actions/checkout` without `persist-credentials: false` | Leaves `GITHUB_TOKEN` persisted in `.git/config` for later build steps | Add `with: { persist-credentials: false }` on every checkout |
| Ad-hoc `pip install pyyaml` / `pip-audit` / `semgrep` in CI | Unpinned supply-chain exposure and non-reproducible CI | Compile `security/requirements-security.in` -> `.txt` and install with `-r` |
| `continue-on-error: true` on `dependency-review` or scanners | Silently turns scanner/gate failures into green PR checks | Remove `continue-on-error: true` from mandatory security jobs |
| Dockerfile-to-matrix drift (e.g., 7 Dockerfiles on disk, 6 in matrix) | New services ship unscanned | Reconcile `inventory_security_controls.py` output against `policy.yaml` `images:` |
| Unfixed OS CVEs hidden globally with `--ignore-unfixed` | Hides real exposure from risk reports | Scan all severities and let `evaluate_security_gate.py` report `unfixed_risk_findings` visibly |
| Missing `security/rules/semgrep/` or zero custom rules | Confirmed forensic logic flaws can recur in future PRs | Seed custom Semgrep regression rules + `semgrep --test` in CI |
