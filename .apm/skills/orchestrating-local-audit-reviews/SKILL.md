---
name: orchestrating-local-audit-reviews
description: >-
  Coordinates defensive source audits with parallel read-only reviewers, selective
  local-model evidence review, analyst adjudication, and controlled model
  comparisons. Use when auditing a repository with the forensic-code-auditor
  skill and a local inference endpoint, or when improving that review workflow.
---

# Orchestrating Local Audit Reviews

## Contents

[Constraints](#constraints) · [Quick start](#quick-start) · [Workflow](#workflow) · [Verification](#verification)

## Constraints

Apply the same task boundaries to all reviewers. Use read-only reviews and the
approved data classification, regardless of which model is serving the request.

## Quick start

Use a staged workflow with a discovery gate, parallel first-pass reviews, an evidence
join, a selective local-model review, and analyst adjudication. Apply the operating
patterns of `orchestrating-agent-work` without requiring its runner or package.

## Workflow

### Intake and discovery
1. Load `forensic-code-auditor` and use its intake and discovery contract. Pin the target
   revision, classify the source, and record the scope, authority, output location,
   reviewer budget, and approved model endpoints. Keep the audit workspace outside
   tracked source and record excluded or unreached surfaces.
2. Inventory entry points and protected operations before assigning work. For agent
   plugins, include skill ingestion, hooks, helper execution, delegation, persistent
   state, updates, and publishing. Partition by operation or trust boundary so each
   reviewer can trace a complete path.

### First-pass review
3. Use authorized internal read-only subagents for independent partitions. Allow
   concurrent review after discovery. Give each reviewer the revision, file scope,
   required invariant and evidence format. Use the host's existing reviewer defaults
   unless the requester selects another available model or effort. When delegation is
   unavailable, review the partitions directly and record the reduced independence.
4. Join on the operation and invariant. Record every lead, its source, disposition,
   and deciding path and line. Preserve contradictory evidence and coverage gaps.
   Use `forensic-code-auditor` to distinguish source facts, policy, severity, and
   verification status.

### Selective local review and reporting
5. Reserve local inference for unresolved evidence disputes, proposed-fix review,
   or classification-approved inputs that must remain on the workstation. Apply
   the same task boundaries to all reviewers. Send only the deciding excerpt or
   a synthetic summary. No tool access, command execution, exploit development,
   or exploit reproduction in the reviewer task.
6. Use `verifying-audit-findings` with `--review-input` for scoped JSON. Preserve
   observations, contradictions, and missing evidence as distinct fields. Record
   endpoint, model, revision, runtime, settings, exact input, and response. Treat
   model output as `TEST_GENERATED`. Adjudicate independently and record whether
   the missing evidence concerns inventory, active deployment, or request-path coverage.
7. Follow the parent skills' adjudication, report validation, and reconciliation
   gates. Derive remediation from the adjudicated evidence. Track patch ownership
   and add ordinary regression checks where the approved scope includes remediation.

### Comparison and retrospective
8. Keep live audit judgments and benchmark scores distinct. Use
   `comparing-audit-models` for synthetic comparisons. Use the same fixtures,
   prompts, output limits, and adjudication rubric for each configuration. Record
   model revision, runtime, settings, unsupported claims, misses, abstentions,
   and latency. Report unrun configurations and runtime differences. A successful
   request establishes transport, while correctness requires judged evidence.
9. Record which handoffs caused rework and update the owning skill with the smallest
   reusable change. Keep private source, findings, runtime details, and raw responses
   out of tracked skill files. Completion requires a coverage statement, evidence
   dispositions, and a recorded outcome for each planned review and comparison.

## Verification

Check the coverage ledger, adjudicated evidence and report validation receipts.
Use the [behavior scenarios](evals/scenarios.json) to check the handoff and scoring rules.
