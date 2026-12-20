# Security Pipeline & Gate (`forensic-code-auditor`)

Generated from `configuring-security-pipelines` templates. Current enforcement mode: **`report-only`**.

## Target Repository Structure

```text
forensic-code-auditor/
├── .pre-commit-config.yaml                    # Shift-left secret, IaC & Semgrep hooks
├── .github/
│   ├── dependabot.yml                         # Weekly SHA-pin updates for GitHub Actions
│   └── workflows/
│       ├── security-code.yml                  # Trivy IaC/secret + custom Semgrep regression rules
│       ├── security-dependencies.yml          # Dependency Review + Trivy vuln (+ pip-audit if Python)
│       ├── security-container.yml             # (If Dockerfiles exist) Build + Trivy image + CycloneDX SBOM
│       └── security-scheduled.yml             # Weekly CVE rescan
└── security/
    ├── README.md                              # This deployment guide
    ├── policy.yaml                            # Declarative thresholds, scan paths & images
    ├── exceptions.yaml                        # Time-limited, approver-attributed suppressions
    ├── requirements-security.in               # Pinned scanner floors (compile to requirements-security.txt via pip-compile)
    ├── baselines/                             # Accepted baseline snapshots for delta tracking
    └── rules/semgrep/                         # Custom regression rules from forensic audits
```

## Rollout Phases

1. **Phase 1 — Observe (`report-only`)**: Merge the generated workflows with `enforcement_mode: report-only`, confirm non-zero file coverage in CI artifacts, and capture known baseline debt under `security/baselines/`.
2. **Phase 2 — Enforce (`enforce`)**: Switch `security/policy.yaml` to `enforcement_mode: enforce`, require `security-code.yml`, `security-dependencies.yml`, and (when applicable) `security-container.yml` in branch protection on `main`.
3. **Phase 3 — Continuous Hardening**: Keep pinned action SHAs fresh via Dependabot and convert confirmed findings from `forensic-code-auditor` into custom rules under `security/rules/semgrep/`.

## Local Developer Verification

```bash
pip install pre-commit && pre-commit install
pre-commit run --all-files
```
