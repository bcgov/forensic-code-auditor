# Audit intake and output protocol

Ask before auditing, record the answers, and keep every result where the requester chose. Results
can contain unpatched vulnerabilities: where they are stored and who sees them is the requester's
decision, not the agent's.

## Contents

- [1. Intake interview (ask, do not assume)](#1-intake-interview-ask-do-not-assume)
- [2. Standard workspace layout](#2-standard-workspace-layout)
- [3. Deliverables and the commands that produce them](#3-deliverables-and-the-commands-that-produce-them)
- [4. Model-assisted verification (optional GPU)](#4-model-assisted-verification-optional-gpu)
- [5. Disposition: what happens to results](#5-disposition-what-happens-to-results)

## 1. Intake interview (ask, do not assume)

Ask these questions in one short round (offer the default in brackets). Record the answers in
`WORKSPACE/intake.json` from [audit-intake.example.json](../assets/templates/audit-intake.example.json)
before running any tool. Do not start scanning, cloud inference or publishing until they are answered.

1. **Target and snapshot**: repository/path and commit to audit. [current `HEAD`, recorded in `snapshot.json`]
2. **Mode**: full audit, focused operation, incremental revalidation of a prior run, or challenge review.
   If a prior run exists for the same target, propose revalidation and name it. [revalidation when prior evidence exists]
3. **Results location**: where the workspace lives. It must be git-ignored or outside any repository
   that will be pushed. [`temp/audits/<target>-<YYYY-MM-DD>/` in the consuming project]
4. **Classification**: `public` / `synthetic` / `sanitized` / `internal` / `confidential`. Verify
   `public` from the source of truth (e.g. `gh repo view OWNER/REPO --json visibility`). This gates
   cloud model use (section 4). [`internal` when unknown]
5. **Deliverables**: any of schema-v2 `report.json` (always), HTML assessment, maintainer/GHAS
   Markdown report, SARIF, draft issues. [report.json + HTML assessment]
6. **Disposition**: keep local only, private vulnerability report, draft issues for review, SARIF
   upload, share the HTML with named people. [keep local only]
7. **Budget for optional model verification**: none, local GPU, or Colab tier and CCU ceiling. [none]

If the requester asks to proceed without answers, use the bracketed defaults and say so in the report
methodology. Never default to a public or shared location.

## 2. Standard workspace layout

```
WORKSPACE/                      # e.g. temp/audits/crow-2026-12-05/
  intake.json                   # answers to section 1
  snapshot.json                 # repository, commit, file digests
  source/                       # read-only copy of audited files (or a pinned checkout path)
  operations.json               # discovery / inventory
  logs/                         # every tool run: command, version, exit code, stdout/stderr
  runs/  repros/                # run_repro.py records and reviewed local reproductions
  model-verification/           # optional section 4 payloads, replies and local verdicts
  reconciliation.json           # revalidation only: prior -> current mapping
  report.json                   # canonical schema-v2 evidence report
  assessment.json               # presentation (methodology, risk_summaries, threat_vectors, ...)
  assessment.html               # rendered offline assessment
  maintainer-report.md          # optional GHAS/maintainer Markdown
  report.sarif                  # optional
  issues/                       # optional draft issues from issue-draft.template.md
```

Prior workspaces are read-only evidence. Start a new dated workspace for each round and link the prior
one from `intake.json`; never overwrite earlier artifacts to make hashes match.

## 3. Deliverables and the commands that produce them

| Deliverable | Produce | Check |
|---|---|---|
| `report.json` (always) | contract workflow | `validate_report.py WORKSPACE/report.json --evidence-root WORKSPACE` |
| `assessment.html` | `save_assessment_json.py`, `render_assessment.py report.json assessment.html --presentation assessment.json` | `validate_assessment.py report.json --presentation assessment.json --html assessment.html` |
| Maintainer / GHAS report | [GHAS reporting](ghas-security-reporting.md) | counts reconcile with `report.json` |
| `report.sarif` | from confirmed findings only | counts reconcile; refuted findings excluded |
| Draft issues | [issue-draft.template.md](../assets/templates/issue-draft.template.md), one per root cause | each cites a finding ID |

The HTML assessment is the default reader-facing output ([assessment publishing](assessment-html.md)).
Every deliverable must agree with `report.json` on counts, severities and statuses.

## 4. Model-assisted verification (optional GPU)

An abliterated coding model can propose reachability traces and counterexamples for candidate
findings via the companion `adversarial-poc-verifier` skill (local GPU, or Colab through
`colab-gpu-offload`). Rules:

- **Gate**: cloud backends only for `public`, `synthetic` or `sanitized` targets (intake question 4).
  Send minimal slices, never whole repositories, credentials or configuration.
- **Evidence level**: a model reply is a candidate, never proof. Record it under
  `model-verification/` and treat it as `TEST_GENERATED` / `NOT_VERIFIED` until the counterexample is
  reproduced locally (`DYNAMIC_REPRODUCED`) or a sufficient static proof is written (`STATIC_PROVEN`).
  A model "unreachable" answer does not REFUTE anything; a refutation needs the defense evidence.
- **Known failure**: verified false positives occur (a 7B abliterated model called a guarded path
  reachable); always run the local discriminator.
- **Methodology**: name the model, backend, payloads sent and how replies were adjudicated.

## 5. Disposition: what happens to results

Confirm the disposition (intake question 6) again before any outward step. Private vulnerability
reports, issue creation, SARIF upload and sharing HTML are outward-facing and need explicit approval
at that time. Do not commit workspaces, payloads or unpatched findings to a pushed branch. Retain the
workspace until the requester says otherwise.
