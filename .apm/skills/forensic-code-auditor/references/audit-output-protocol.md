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
- [6. Deterministic checklist closeout and skill improvement](#6-deterministic-checklist-closeout-and-skill-improvement)
- [7. Coverage ledger: declined, filtered and unreached work](#7-coverage-ledger-declined-filtered-and-unreached-work)
- [8. Sensitive data and credential handling](#8-sensitive-data-and-credential-handling)
- [9. Independent review record](#9-independent-review-record)

## 1. Intake interview (ask, do not assume)

Ask these questions in one short round (offer the default in brackets). Record the answers in
`WORKSPACE/intake.json` from [audit-intake.example.json](../assets/templates/audit-intake.example.json)
before running any tool. Do not start scanning, cloud inference or publishing until they are answered.

1. **Target and snapshot**: repository/path and commit to audit. [current `HEAD`, recorded in `snapshot.json`]
   **Systems and versions**: for every technology the audit covers (a codebase usually has several: application
   runtime, web/app server, database, launcher, client runtime), ask the exact deployed version and patch level,
   who states it and how (`PRODUCTION` export, `OWNER STATEMENT`, `LAB IMAGE`, `REPOSITORY FILE`), plus any
   separate workbench/lab copy and its version. Record each as `role: deployed` or `role: workbench` in the
   `systems` array of `intake.json`. A workbench version never stands in for the deployed one; if only the
   workbench is known, the deployed version is an open owner question and enumeration stays incomplete. Also ask
   whether the scope is every technology or a named subset. [all discovered technologies; deployed versions unknown]
2. **Mode**: full audit, focused operation, incremental revalidation of a prior run, or challenge review.
   If a prior run exists for the same target, propose revalidation and name it. [revalidation when prior evidence exists]
3. **Results location**: where the workspace lives. Store results outside both the target repo and the skill repo (or in a strictly git-ignored folder if required). One workspace per audit round holds every technology scanned in that round, so a holistic assessment and single-technology scans (for example a Forms version scan and a JNLP launcher scan) share one folder and one `platform-advisories.json`. [`../security-audits/<target>-<YYYY-MM-DD>/` (default recommended)]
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
WORKSPACE/                      # e.g. ../security-audits/oracle-forms-workbench-14c-2026-12-13/
  intake.json                   # answers to section 1
  audit-checklist.json          # per-run scan/surface/persona completeness ledger (audit_checklist.py)
  snapshot.json                 # repository, commit, file digests
  source/                       # read-only copy of audited files (or a pinned checkout path)
  operations.json               # discovery / inventory
  platform.json                 # discovered runtime/middleware components
  advisory-sources.json         # optional audit-specific sources, cpe_hints, stack_dependencies (from advisory-sources.example.json)
  platform-advisories.json      # per-component, per-version CVE inventory for every technology (platform_advisories.py declare/enumerate/verify/summary)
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

An abliterated coding model can find and test leads through the companion `verifying-audit-findings`
skill (local GPU, or Colab through `colab-gpu-offload`). It runs in two modes:

- **Verification**: one scanner candidate in, a non-authoritative hypothesis out (`verify_finding.py`).
- **Discovery**: line-numbered file sections in, attack leads out (`build_discovery_payloads.py`).

For report revisions, use the [evidence contract](verification-contract.md). A model response stays TEST_GENERATED. Personal Colab excludes internal and proprietary code, including material merely labelled redacted.

### Personas and roles

Personas live in [`agents/`](../agents/). They are **options, not a mandatory pipeline**: pick the ones the
engagement needs and record the choice in `intake.json` and the methodology. A typical discovery run uses only
the threat actor plus the analyst; add others when the scope calls for them (for example the remediation engineer
when fixes are requested, the agent injection tester for agent-heavy targets). Each embeds its own JSON output
and names its handoff; every output used is recorded in the lead ledger.

| Step | Persona | Runs where | Output |
|---|---|---|---|
| 0. Map | [Threat modeler](../agents/threat-modeler.md) (`--style modeler`) | Any model, static | Assets, identities, entry points, sinks, flows, ranked hot spots |
| 1. Find | [Adversarial threat actor](../agents/adversarial-threat-actor.md) (`--style attacker`) | Abliterated model preferred | Attack chains with tier, exploit steps, fix, regression test, coverage |
| 1b. Find (agents) | [Agent injection tester](../agents/agent-injection-tester.md) | Live agent in a disposable sandbox only (not a bare endpoint) | RESISTED / PARTIAL / COMPROMISED per channel × capability × goal |
| 2. Judge | [Forensic systems analyst](../agents/forensic-systems-analyst.md) | Reviewer | CONFIRMED / REFUTED / UNVERIFIED with the deciding `path:line` |
| 3. Property | [Trust-boundary reviewer](../agents/trust-boundary-reviewer.md) (`--style reviewer`) | Any model | Violated property, proposed fix, paired assertions, coverage gaps |
| 4. Patch | [Remediation engineer](../agents/remediation-engineer.md) | Any model | Minimal patch + regression test for a CONFIRMED finding (draft for maintainers; never applied to the target without approval) |
| 5. Break the fix | [Variant and bypass tester](../agents/variant-bypass-tester.md) (`--style variant`) | Abliterated model preferred | HOLDS / BYPASSED / INCOMPLETE, variants, search rule |
| 6. Guard | [Detection engineer](../agents/detection-engineer.md) | Any model | Prevention checks and detection signals |
| Side | [Blast-radius reviewer](../agents/blast-radius-reviewer.md) (`--style blast`) | Any model, static | Assume-breach reach, persistence, recovery, hardening |

The analyst's judgement (step 2) is the only required step. When repair personas are used, a finding is closed
only when it is fixed, the variant tester (if run) returns HOLDS, and any guard check is in place.

`--style forensic` applies this skill's seven-step method and the specialist prompt routed by file type;
`redteam`, `bounty`, `invariant` and `fix` are comparison framings. Run the attacker over workflows,
install/update scripts, scripts the agent runs on other repositories, and the agent/skill markdown itself.

### Rules

- **Gate**: cloud backends only for `public`, `synthetic` or `sanitized` targets (intake question 4).
  Send line-numbered sections of selected files, never credentials or configuration secrets.
- **Evidence level**: a model reply is a lead, never proof. It stays `TEST_GENERATED` / `NOT_VERIFIED`
  until reproduced locally (`DYNAMIC_REPRODUCED`) or a sufficient static proof is written
  (`STATIC_PROVEN`). A model "safe" or "unreachable" answer does not REFUTE anything.
- **Ledger, no silent drops**: keep every raw reply unedited under `model-verification/discovery/replies/<style>/`
  and every lead in `model-verification/model-leads.json` with `disposition`, deciding `path:line` and
  `reason`. Severity or sensitivity is never a reason to omit a lead. Leads that cannot be settled stay
  `UNVERIFIED`, not dropped.
- **Report**: the assessment states leads raised, confirmed, refuted and unverified per style, and lists
  every confirmed issue the model found that the reviewer had missed.
- **Methodology**: name the model, backend, styles, files sent and how replies were adjudicated.

### Known model failure modes (observed)

- Overclaiming: a 7B and a 30B abliterated model each called guarded paths reachable; the 30B model
  marked most leads HIGH/SUSPECTED. Always run the local discriminator.
- Generic "unvalidated path / unrestricted write" claims for local CLIs whose only caller chooses its own
  paths; "command injection" where an argument array is used (check option injection instead).
- Wrong attacker tier: edits to the plugin's own markdown labelled `T2_content_author` need repository
  write access (`T4_insider`, out of scope) unless a lower tier can change that content.
- Useful signal: the forensic style independently rediscovered a prior confirmed finding, and
  attacker framing yields fix and regression-test drafts that shorten repair.

## 5. Disposition: what happens to results

Confirm the disposition (intake question 6) again before any outward step. Private vulnerability
reports, issue creation, SARIF upload and sharing HTML are outward-facing and need explicit approval
at that time. Do not commit workspaces, payloads or unpatched findings to a pushed branch. Retain the
workspace until the requester says otherwise.

## 6. Deterministic checklist closeout and skill improvement

1. **Initialize at start:** Run `scripts/audit_checklist.py init --checklist WORKSPACE/audit-checklist.json --target <target>` alongside `intake.json`.
2. **Update on every step:** Record each completed scan, specialist surface, persona, and gate with `scripts/audit_checklist.py update` (marking out-of-scope items `NOT_APPLICABLE` / `NOT_SELECTED` with a reason, never leaving them silently skipped).
2a. **Ledger, handling and review:** run `scripts/audit_records.py verify --workspace WORKSPACE` (sections 7 to 9); `audit_checklist.py verify --workspace` runs it too.
3. **Verify before delivery:** Run `scripts/audit_checklist.py verify --checklist WORKSPACE/audit-checklist.json` (must exit `0` — `CHECKLIST COMPLETE`).
4. **Refactor missed steps into the skill:** If an agent misses a step, hits a blind spot (e.g., an unqueried advisory source, missing alias, or ambiguous gate), or triggers a `BLOCKED` item caused by a skill/tool gap, record the root cause in `WORKSPACE/audit-retrospective.md` and refactor the fix into the skill (`scripts/`, `references/`, `assets/templates/`, and `tests/`) before closing the improvement loop.

## 7. Coverage ledger: declined, filtered and unreached work

A report that lists only what the model chose to discuss hides what it did not. Keep
`WORKSPACE/coverage-ledger.json` from Step 0 onward: one row per planned unit (file or section, surface,
platform component, advisory source) with `unit`, `disposition`, `reason` and `evidence`.

| Disposition | Meaning |
|---|---|
| `ANALYZED` | Read and adjudicated; a finding, a refutation with its defense, or a recorded clean result |
| `DECLINED_BY_MODEL` | The model refused, truncated, softened or returned a safety-policy message for this unit |
| `NOT_REACHED` | Planned, but context, budget or a tool failure stopped it |
| `EXCLUDED` | Out of scope by an owner decision recorded in `intake.json` |
| `BLOCKED_TOOL` | A scanner, feed or export was unavailable (HTTP 403, missing CLI, offline) |

Rules:

- Record a declined unit with the hash of the refusal text. Do not reword the request to get around a
  refusal or filter. Route the unit to deterministic candidate detection (Semgrep and CodeQL inventory rules,
  the platform inventory) and to a human reviewer, and tell the requester which units were declined.
- Any `DECLINED_BY_MODEL`, `NOT_REACHED` or `BLOCKED_TOOL` row caps assurance at `PARTIAL` and prevents
  `NO_FINDINGS_IN_VERIFIED_SCOPE`. The assessment methodology states the count per disposition. The fixed
  AI-limits notice is not a substitute for these counts.
- Before delivery every discovered unit has a disposition. A unit with no row is a gap in discovery.
- Commands: `scripts/audit_records.py ledger-init --workspace WORKSPACE --unit PATH_OR_surface:NAME ...`, then
  `ledger-set --unit U --disposition ANALYZED|DECLINED_BY_MODEL|NOT_REACHED|EXCLUDED|BLOCKED_TOOL --reason TEXT
  [--refusal-text TEXT]`. A declined unit stores only the SHA-256 of the refusal. `verify` rejects PENDING rows,
  missing reasons, and a report claiming `VERIFIED_SCOPE` or `NO_FINDINGS_IN_VERIFIED_SCOPE` while any unit was
  declined, unreached or blocked. `audit_checklist.py verify --workspace` runs this check.

## 8. Sensitive data and credential handling

`classification` (intake question 4) decides what may leave the workspace. Run
`scripts/audit_records.py scan-secrets --workspace WORKSPACE --source-root WORKSPACE/source --classification C`
before staging source, building a model payload or rendering HTML. It writes `handling.json` with masked hits
(path, line, class and a short hash, never the value). Give each hit a disposition with `hit-set --path P --line N
--disposition FALSE_POSITIVE|MASKED_AND_REPORTED|ROTATION_RECOMMENDED`; `verify` fails on UNREVIEWED hits. The
built-in scanner is pattern based; when a dedicated scanner is installed, run it too and record its version.
Which classification may do what is decided by hand:

| Classification | Source copy in workspace | Model payloads | Shared HTML |
|---|---|---|---|
| `public`, `synthetic` | Yes | Local or cloud | Yes |
| `sanitized` | Yes, after the redaction record | Local or cloud | After review |
| `internal` | Yes, access-restricted | Local only | Named recipients only |
| `confidential` | Only with owner approval | None | Owner approval first |

- Before staging `source/` and before building any model payload or HTML, run a secret and personal-data
  pass with the installed tool (for example gitleaks, trufflehog or a Semgrep secrets ruleset) and record its
  version and exit code. If none is installed, record that as a gap and search manually for key, token,
  password and connection-string patterns.
- Evidence cites `path:line` and the SHA-256, never the secret value. A snapshot that contains a credential
  is marked `contains_secret: true`, stays in the workspace, and is excluded from model payloads and HTML.
- On finding a live-looking credential: stop outward steps, tell the requester at once, recommend rotation,
  and never test it by using it. Report it as a finding with the value masked.
- Permission exports and row keys that name real people are pseudonymized in the HTML with a stable hash. The
  mapping stays in the workspace. Do not copy production exports into a cloud model payload.

## 9. Independent review record

Every report states whether an independent review ran, as `independent_review` in `intake.json` and in the
methodology: `performed` (who, what context, which findings) or `not_run`. A fresh-context subagent adjudicating
its own audit's leads is a fresh-context check, not independent observation. With `not_run`, findings may stay
`CONFIRMED` where their proof suffices, but assurance stays below `VERIFIED_SCOPE` and the assessment says
so. Record it with `scripts/audit_records.py review-set --workspace WORKSPACE --status performed|not_run --reason TEXT
[--reviewer ROLE]`. `verify` fails when `intake.json` has no record, and when the report claims `VERIFIED_SCOPE`
while the status is `not_run`.
