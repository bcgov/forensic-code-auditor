# Audit and verification contract

## Responsibility checklist

- [ ] **Auditor** records intake, classification, scope and independent policy sources. Complete Step 0 and the seven steps, recording unresolved work, paths and assurance separately from severity.
- [ ] **Auditor** validates the original schema-v2 report with its workspace artifacts. Record whether independent review was requested, declined or unavailable. The core audit requires no model, GPU or cloud account.
- [ ] **Verifier** plans from that report and records observations separately. Return every additional lead to the auditor’s ledger with disposition and deciding path and line. A result file indicates availability only.
- [ ] **Analyst** reviews evidence, limitations and any supporting scripts. Record the reviewer, rationale and explicit decision for each finding. Retain uncertainty when evidence is insufficient.
- [ ] **Verifier** emits a proposed change file only for approved entries. Preserve the reviewed artifacts and adjudication file together.
- [ ] **Auditor** applies changes to a separate candidate on user request. Validate against the original evidence root and review the diff before adoption. Regenerate and validate assessment JSON, HTML and affected rollups. Repeat the checklist and workflow gates before delivery.

## Handoff

[Workflow](audit-verification-workflow.mmd) · [Sequence and trust boundaries](audit-verification-sequence.mmd) · [Independent task, review and reporting states](verification-task-lifecycle.mmd)

The [result and tracker guide](../../verifying-audit-findings/references/result-contract.md) covers authoring and recovery. The workspace report owns the finding disposition. A tracker refresh can report a change only when the on-disk evidence supports it. Run the assessment validator separately for delivery.

## Files and revision rules

| File | Producer | Consumer and checks |
|---|---|---|
| report.json | Auditor | Planner snapshots the exact bytes using SHA-256 |
| verification-tests/verification-manifest.json | Planner | One unique finding ID and result filename per entry. Includes report_sha256 |
| verification-tests/results/*-result.json | Verifier | If present, this file supplies the single proof digest. Verify the referenced raw files too |
| verification-tests/results/*-result.md | Verifier | Rendered view when JSON exists. Otherwise the original Markdown is canonical |
| verification-tests/task-tracker.json | Refresh command | Derived status, with optional owner, notes and manual IN_PROGRESS |
| verification-tests/adjudications.json | Analyst | Version 1 binds manifest_sha256 and each approved result_sha256. Approval requires JSON true, reviewer and summary |
| reconcile-changes.json | Verifier | Version 1 carries base_report_sha256 and replacement findings. Added proof contains only path and sha256 |
| report.reconciled.json | Auditor | File reconciliation validates the complete candidate before writing. In-memory apply_changes only merges data |

For older plans without digests, preserve historical files and generate a fresh plan and adjudication template. Initialize after results are available. Any byte change to a reviewed input requires renewed review. Replaying the same change against the same original yields the same candidate. A revised report requires a new plan. Digests detect changes and do not authenticate reviewer identity.

[Report schema](../assets/templates/report.schema.json) governs findings. Attempt labels such as INCONCLUSIVE and CANDIDATE_BLOCKED stay in the result. Preserve the previous finding unless the analyst justifies a change. Use SUSPECTED or NON LIQUET with unresolved evidence for uncertainty. CONFIRMED and REFUTED require established paths and sufficient proof. REFUTED also requires the auditor’s refutation evidence. DYNAMIC_REPRODUCED requires a valid run or observation record. The auditor must supply missing records in a separately reviewed revision before replanning. A Markdown result alone cannot satisfy these requirements.

## Optional companions

```mermaid
flowchart LR
    A[forensic-code-auditor] -->|Report| B[verifying-audit-findings]
    B -->|Analyst approved proposal| A
    C[comparing-audit-models] -->|Synthetic evaluation only| B
    A -->|Established findings| D[configuring-security-pipelines]
```

Cloud eligibility requires explicit public, synthetic or sanitized classification and separate authorization. Never send internal bcgov or proprietary code to personal Colab. Keep private evidence in the authorized workspace. See the [reconciliation runbook](../../verifying-audit-findings/references/updating-audit-reports.md).
