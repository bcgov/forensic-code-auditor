# Updating Audit Reports & Consolidated HTML Outputs

Close the verification loop by reconciling analyst-approved results from `WORKSPACE/verification-tests/results/` back into `forensic-code-auditor`'s `report.json`, regenerating `assessment.json` and `assessment.html`, and optionally refreshing a consolidated multi-round program rollup.

## Contents

- [1. Epistemic Gate (No Auto-Confirmation)](#1-epistemic-gate-no-auto-confirmation)
- [2. Reconcile a Single Audit Workspace](#2-reconcile-a-single-audit-workspace)
- [3. Regenerate Single-Workspace HTML Assessment](#3-regenerate-single-workspace-html-assessment)
- [4. Refresh a Consolidated Multi-Round HTML Rollup](#4-refresh-a-consolidated-multi-round-html-rollup)

## 1. Epistemic Gate (No Auto-Confirmation)

Local model scripts and `results/*.md` outputs are **`TEST_GENERATED` leads** until a human analyst inspects:

1. **The script logic** (`verification-tests/check_*.py`) for brittle checks (e.g., matching `{AES}` instead of `{AES256}`), broken relative paths, or invalid negative controls (e.g., `GET /forms/frmservlet` never spawning `frmweb`).
2. **Both positive and negative controls** on live loopback checks.
3. **File integrity** (`result_sha256` recorded automatically by `apply_verification_results.py`).

`apply_verification_results.py` defaults every finding to `"analyst_approved": false` and skips any unapproved entry. With zero approvals the CLI exits 2 without writing a patch. Never use an earlier patch after an error.

### Stop and resume checklist

- [ ] Confirm the report revision and manifest before review. Use a separate destination for every candidate.
- [ ] Keep attempt-only labels in the result. A single blocked candidate leaves the underlying finding unresolved.
- [ ] If the result changes, preserve the earlier files, initialize a new decision file under a fresh name and request fresh analyst review. For report or plan changes regenerate the plan first.
- [ ] After approval, run steps 3–5 and check each exit code before proceeding. On failure preserve the original report and resolve the reported gap.

## 2. Reconcile a Single Audit Workspace

Read the [contract and diagrams](../../forensic-code-auditor/references/verification-contract.md). Use a fresh plan and initialize adjudications after results are complete. Preserve prior decisions before generating a new template. Install the auditor’s jsonschema dependency in the active Python environment.

Run from `.apm/skills/verifying-audit-findings/` (adjust paths to your `WORKSPACE`):

```bash
# 1. Refresh verification-tests/README.md status table without touching custom prompts
python3 scripts/plan_verification_tests.py \
  --output-dir WORKSPACE/verification-tests \
  --refresh-status

# 2. Scaffold adjudications.json (every finding starts analyst_approved=false)
python3 scripts/apply_verification_results.py \
  --manifest WORKSPACE/verification-tests/verification-manifest.json \
  --init-adjudications WORKSPACE/verification-tests/adjudications.json
```

Inspect each completed script and result file, then edit `WORKSPACE/verification-tests/adjudications.json` to set:
- `"analyst_approved": true`
- `"reviewer": "<your-name-or-handle>"`
- `"evidence_status"`: `CONFIRMED` | `SUSPECTED` | `NON LIQUET` | `REFUTED`
- `"verification"`: `DYNAMIC_REPRODUCED` | `STATIC_PROVEN` | `TEST_GENERATED` | `NOT_VERIFIED`
- `"summary"`: concise factual basis for the disposition

Then emit the schema-v1 change file and apply it with `forensic-code-auditor`:

```bash
set -e
# 3. Emit reconcile_report.py-compatible change file with SHA-256 proof entries
python3 scripts/apply_verification_results.py \
  --report WORKSPACE/report.json \
  --manifest WORKSPACE/verification-tests/verification-manifest.json \
  --adjudications WORKSPACE/verification-tests/adjudications.json \
  --output WORKSPACE/verification-tests/reconcile-changes.json \
  --refresh-readme

# 4. Apply idempotently with forensic-code-auditor's reconcile_report.py
python3 ../forensic-code-auditor/scripts/reconcile_report.py \
  WORKSPACE/report.json \
  WORKSPACE/verification-tests/reconcile-changes.json \
  --output WORKSPACE/report.reconciled.json

# 5. Validate schema-v2 compliance before replacing report.json
uv run --python 3.12 --with jsonschema==4.25.1 python \
  ../forensic-code-auditor/scripts/validate_report.py \
  WORKSPACE/report.reconciled.json --evidence-root WORKSPACE

diff -u WORKSPACE/report.json WORKSPACE/report.reconciled.json || test $? -eq 1
```

Review the validated candidate and preserve the original revision. Adopt the candidate only after confirming the requested changes. Stop on any error and discard stale candidates.

## 3. Regenerate Single-Workspace HTML Assessment

After `WORKSPACE/report.json` is updated, rebuild the remediation priority block and HTML report using `forensic-code-auditor`:

```bash
FCA="../forensic-code-auditor/scripts"

# Recompute deterministic remediation priority and precautionary escalation
python3 "$FCA/remediation_policy.py" \
  WORKSPACE/report.json \
  --output WORKSPACE/remediation-assessment.json

# Re-render assessment.html from report.json + updated assessment.json
python3 "$FCA/render_assessment.py" \
  WORKSPACE/report.json \
  --presentation WORKSPACE/assessment.json \
  --output WORKSPACE/assessment.html

# Validate parity between report.json, assessment.json, and assessment.html
uv run --python 3.12 --with jsonschema==4.25.1 python \
  "$FCA/validate_assessment.py" \
  WORKSPACE/report.json \
  --presentation WORKSPACE/assessment.json \
  --html WORKSPACE/assessment.html
```

## 4. Refresh a Consolidated Multi-Round HTML Rollup

If this workspace feeds into a program-wide consolidated report across multiple dated or component audits, re-run `forensic-code-auditor/scripts/aggregate_audits.py` so the consolidated `report.json`, `assessment.json`, `assessment.html`, and `EXECUTIVE-ROLLUP.md` pick up the newly verified findings:

```bash
python3 ../forensic-code-auditor/scripts/aggregate_audits.py \
  --workspaces WORKSPACE_1 WORKSPACE_2 WORKSPACE_3 \
  --output-dir ../security-audits/program-rollup-YYYY-MM-DD \
  --title "Program-Wide Security Assessment Rollup"
```

See `forensic-code-auditor/references/aggregating-multi-round-audits.md` and `forensic-code-auditor/references/assessment-workflow.md` for full presentation options and `--design-assets` flags.
