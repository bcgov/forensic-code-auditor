# Pre-Commit Hook Configuration

Shift-left pre-commit hooks catch leaked secrets, IaC misconfigurations, unpinned GitHub Actions, and targeted SAST regressions before code leaves the developer workstation.

## Contents

- [Design Principles](#design-principles)
- [Recommended Hook Tiers](#recommended-hook-tiers)
- [Local/CI Parity and Missing-Tool Behavior](#localci-parity-and-missing-tool-behavior)
- [Incremental Adoption in Existing Repos](#incremental-adoption-in-existing-repos)

## Design Principles

1. **Defense-in-depth — Layer 1 runs FIRST, before GitHub Actions (Layer 2)**: Never rely on a single layer. Install and verify pre-commit hooks (`pre-commit install && pre-commit run --all-files`) **before** committing or pushing a branch so leaked secrets, unpinned actions, workflow security issues, and regressions are caught on the workstation before entering Git history. GitHub Actions then runs independently as Layer 2 (the authoritative merge gate) to catch anything bypassed with `--no-verify` or pushed from an unconfigured machine.
2. **Keep `pre-commit` fast (< 10 seconds)**: Run filesystem secret/misconfig checks, action-pin and workflow lint/security validation, and scoped Semgrep rules on staged files—never full Docker builds or full-repo CodeQL analysis.
3. **Avoid heavy external fetches on every commit**: Use local `language: system` hooks or pinned pre-commit repo revisions (`rev: <40-char-sha>`).

## Recommended Hook Tiers

| Hook | Stage | Target Files | What It Catches |
|---|---|---|---|
| `check-github-action-pins` | `pre-commit` | `^\.github/workflows/.*\.ya?ml$` | Unpinned actions, unsafe workflow flags (`--insecure`, `StrictHostKeyChecking=no`). |
| `check-github-workflows` | `pre-commit` | `^\.github/workflows/.*\.ya?ml$` | Workflow syntax/expression errors (`actionlint`) and workflow security risks like workflow-level write permissions (`zizmor`). |
| `trivy-fs-fast` (or `gitleaks`) | `pre-commit` | repo / staged files | Hardcoded secrets, Dockerfile/Terraform/K8s misconfigurations (skipping gitignored/vendor paths). |
| `semgrep-local-rules` (optional) | `pre-commit` | repo code (excluding `^security/rules/semgrep/`) | Repository-specific security regression rules (e.g., from `forensic-code-auditor`). |
| `security-policy-syntax` | `pre-commit` | `^security/(policy\|exceptions)\.ya?ml$` | Malformed policy YAML, missing exception fields, or expired `expires_at` dates. |

## Local/CI Parity and Missing-Tool Behavior

- **Verify local tools during setup**: Before enabling pre-commit hooks, run `python3 security/run_local_checks.py --check-env` (or `inventory_security_controls.py`) to report which local tools (`trivy`, `gitleaks`, `semgrep`, `actionlint`, `zizmor`, `pre-commit`) are installed vs missing, and guide the user through installing missing tools for their OS (`brew` on macOS, `winget` on Windows, locked `-r security/requirements-security.txt` for Python tools).
- Call the same underlying helper scripts locally and in CI so developers see the exact same findings CI will block on.
- For optional system binaries like `trivy`, `gitleaks`, or `semgrep`, `security/run_local_checks.py` prints the OS-specific install command when missing and fails closed when `SECURITY_HOOKS_STRICT=1` or `CI=true` is set.
- Pin external `pre-commit` repositories to full 40-char commit SHAs (not mutable tags) to prevent supply-chain tampering of developer hooks.

## Incremental Adoption in Existing Repos

If `.pre-commit-config.yaml` already exists:

1. Preserve all existing formatter, linter, and type-check hooks.
2. Append the security hooks under a dedicated `repo: local` block (or merge into the existing `repo: local` hooks list without duplicating IDs).
3. Test with `pre-commit run --all-files` (or execute each hook's `entry` command directly if `pre-commit` is not installed) before committing.
