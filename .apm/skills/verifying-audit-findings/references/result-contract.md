# Verification results and task tracking

## Choose one source per finding

Keep using a nonempty `results/<id>-result.md` in a Markdown-only workspace. No conversion is required. For a structured result, use the same filename stem with `.json` and the exact manifest finding ID. Save any existing handwritten notes separately first. The JSON becomes authoritative as soon as it exists. A refresh replaces the Markdown view. Invalid JSON blocks review and never falls back to Markdown.

Start from the [result example](../assets/templates/verification-result.example.json) and [schema](../assets/templates/verification-result.schema.json). Run from the verifier skill directory with the workspace paths substituted.

```sh
python3 scripts/verification_result.py WORKSPACE/verification-tests/results/F-001-result.json
python3 scripts/plan_verification_tests.py --output-dir WORKSPACE/verification-tests --refresh-status
```

The standard-library renderer fills omitted raw artifact hashes from workspace-relative files. For a nonstandard layout pass `--workspace WORKSPACE`. An existing mismatched hash stops rendering. Preserve the old evidence before drafting a new revision. Rendering a finalized record preserves its exact bytes.

- `model_provenance` is optional and restricted to TEST_GENERATED. It cannot grant approval.
- `attempt_outcome` describes one attempt. A failed candidate leaves the broader finding open. Only the analyst sets the disposition.
- `deterministic_checks` lists the check name, boolean `is_negative_control` and PASS, FAIL or NOT_RUN. PASS means the check met its stated expectation. State the expected behavior in its name.
- `raw_artifacts` contains path and SHA-256 pairs. Use immutable, independent workspace files. Exclude generated views, trackers and the result itself.
- Optional `cleanup_verified` records pre_sha256, post_sha256 and nonnegative diff_bytes. Report successful cleanup only for matching hashes and zero differences. Record discrepancies in caveats.

## Review and refresh

Follow the [review procedure](updating-audit-reports.md). The draft captures the result summary, check counts and raw references as context. The analyst supplies a separate rationale. No result or tracker value grants approval. The decision and proof both reference the same JSON bytes or, for Markdown-only workspaces, the original Markdown bytes.

Refresh after every change, including after adopting a report. The [tracker schema](../assets/templates/task-tracker.schema.json) and [example](../assets/templates/task-tracker.example.json) describe the generated file. Only owner, notes and manual IN_PROGRESS while awaiting a result survive refresh. The default files are `adjudications.json` and `reconcile-changes.json` beside the immutable manifest. Archive old revisions outside these active names.

| Column | Derivation |
|---|---|
| status | PENDING or manual IN_PROGRESS until a result exists. COMPLETED means available for review. Invalid evidence is BLOCKED |
| review_state | AWAITING_REVIEW by default. Explicit analyst_approved true with reviewer and rationale gives APPROVED. Use analyst_rejected true with analyst_approved false for REJECTED. Changed inputs give STALE |
| evidence_status | Current report finding, independent of the proposed disposition |
| reporting_state | NOT_APPLIED until an approved proof and disposition match the current proposal (PROPOSED) or canonical report (RECONCILED) |

A separate candidate does not change the canonical report. RECONCILED does not certify assessment delivery. Run the auditor’s [assessment checks](../../forensic-code-auditor/references/assessment-workflow.md). For a stale result, preserve the earlier record, rerun validation, initialize a fresh decision and request new review. Regenerate the plan if the base report changed before adoption.
