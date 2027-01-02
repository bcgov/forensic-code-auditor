# Forensic Code Auditor architecture

## Standalone package

`forensic-code-auditor` is an independent APM package with no package or MCP dependencies.
Crow, Raven and other scanners may be installed separately as development tools or audited as targets.
Their presence does not change this architecture or confer authority on their scan results.
Local checkouts live in ignored `repos/`; temporary scratch state lives in ignored `temp/`, and
audit workspaces/findings default to an external directory (`../security-audits/<target>-<YYYY-MM-DD>/`)
outside both the target and skill repositories.

The [APM manifest](apm.yml) lists five skills under `.apm/skills/` and two reviewers under `.apm/agents/`.
Edit the authored source. APM generates harness-specific copies. The [skill directory](README.md#choose-a-skill)
links to each entry point.

| Skill | Responsibility and boundary |
|---|---|
| `forensic-code-auditor` | Owns the canonical report, policy evidence, assurance and assessment. |
| `verifying-audit-findings` | Owns the plan, observations, derived tracker and proposed revisions. The analyst decides each disposition. |
| `comparing-audit-models` | Reuses verifier scripts for synthetic comparisons. Results stay outside audit evidence. |
| `configuring-security-pipelines` | Maintains preventive checks. A passing pipeline cannot establish a finding disposition. |
| `setting-up-cyber-verification` | Handles optional Defense Access configuration. The core audit and reconciliation path require no API key. |

## Analytical flow

```mermaid
flowchart TD
    D[Mandatory surface discovery] --> O[Rank protected operations]
    O --> T[Trace callers backward and interfaces forward]
    T --> P[Independent invariant and policy provenance]
    P --> F[Step 1 facts through Step 6 failure mapping]
    F --> V[Step 7 discriminating proof]
    V --> R[Evidence and verification classification]
    R --> C[Coverage and assurance contract]
    C --> J[Validate report JSON]
```

The original Step 0 plus seven-step method is preserved: observed facts; hard boundaries;
competing reconstructions; degradation; trust dynamics; failure mapping; discriminating proof.
Discovery precedes conditional specialist routing so the auditor need not recognize a defect before
loading the procedure that could discover it.

Focused operation review, incremental revalidation and independent challenge review preserve the same
method and evidence bar. Revalidation retains prior attempts and checks current source/policy/runtime
dependencies; challenge review examines both claims and coverage. Additional agents require user
authorization. New procedures are manual references, not an automatic orchestration engine.

## Core auditor components

| Component | Responsibility |
|---|---|
| `SKILL.md` | Trigger, discovery gate, progressive disclosure and concise workflow |
| `references/instructions.md` | Canonical doctrine, evidence/assurance meanings and operation completion |
| `agents/forensic-systems-analyst.md` | Analyst role, operation-centric execution discipline, and adjudication of persona/model leads (the only required role) |
| `agents/*.md` (other personas) | Optional roles chosen per engagement: threat modeler, adversarial threat actor, trust-boundary reviewer, agent injection tester, remediation engineer, variant/bypass tester, detection engineer, blast-radius reviewer. Each embeds its JSON output and handoff |
| `references/` | Execution contract (`instructions.md`), testing protocol (`testing.md`), W0–W5 execution DAG (`audit-workflow-dag.mmd`), simulation guides, authorization-data reconstruction, infrastructure/advisory trust, taxonomy and specialist prompts |
| `assets/templates/` | Report/presentation schemas, audit checklist, advisory sources/inventories, operation coverage, permission matrix, assurance skeleton, audit intake and issue-draft templates |
| `scripts/` | Report/assessment validators, checklist ledger (`audit_checklist.py`), platform/advisory scanners (`inventory_platform.py`, `platform_advisories.py`), deterministic W0–W5 DAG simulator (`simulate_audit_workflow.py`), local demo and rule harnesses |
| `tests/` | Vulnerable/protected synthetic models and negative report-contract cases |
| `evals/` | Preserved routing and behavior tasks; these are not automatically executed LLM evaluations |

## Report revision lifecycle

1. The auditor validates schema-v2 `report.json`. The verifier freezes the original report digest in `verification-manifest.json`.
2. The verifier validates structured results and their raw evidence. Each decision binds one result digest. JSON takes precedence over the rendered Markdown view. Existing Markdown-only results retain their original digest.
3. The analyst reviews the evidence and records explicit approval with a rationale. Changed evidence makes the decision stale. `task-tracker.json` and the README derive status from disk and cannot grant approval.
4. The verifier emits `reconcile-changes.json`. The auditor validates the candidate and its artifacts before writing a separate file. After adoption, refresh the tracker, rebuild the presentation and HTML, and validate delivery.

See the [responsibility checklist](.apm/skills/forensic-code-auditor/references/verification-contract.md),
[workflow](.apm/skills/forensic-code-auditor/references/audit-verification-workflow.mmd),
[sequence](.apm/skills/forensic-code-auditor/references/audit-verification-sequence.mmd) and
[task lifecycle](.apm/skills/forensic-code-auditor/references/verification-task-lifecycle.mmd).

## Model-assisted verification and discovery

The companion `verifying-audit-findings` skill runs an abliterated model locally or on Colab (`colab-gpu-offload`) in two modes:
**verification** (one scanner candidate to a reachability hypothesis, `verify_finding.py`) and **discovery** (line-numbered file
sections to attack leads, `build_discovery_payloads.py --style attacker|reviewer|modeler|variant|blast|forensic`). Persona
styles load their system prompt from `forensic-code-auditor/agents/`, so each persona has one source. A classification gate
blocks anything but public, synthetic or sanitized input. Model output is a lead (`TEST_GENERATED`), never proof: the analyst
records every lead in `model-verification/model-leads.json` as CONFIRMED, REFUTED, UNVERIFIED or OUT_OF_SCOPE with the
deciding `path:line`, and no lead is dropped silently. See [output protocol §4](.apm/skills/forensic-code-auditor/references/audit-output-protocol.md#4-model-assisted-verification-optional-gpu).

```mermaid
flowchart LR
    M[Threat modeler] -.optional.-> A[Threat actor / model discovery]
    A --> J[Forensic systems analyst: ledger]
    J --> R[Remediation engineer]
    R --> V[Variant and bypass tester]
    V --> D[Detection engineer]
    J -.optional.-> B[Blast-radius reviewer]
```

## Local model lanes

`launch_local_session.py` runs one of two loopback servers, never both: `llama-server` for GGUF (port 8090, API key) or
`mlx_lm.server` for MLX (port 8091, no key). It refuses to start one while the other listens on its default port. Model
choices come from the user's `~/.config/local-audit-model/.env`, never from the current or audited folder.

```mermaid
flowchart LR
    E[.env or --model-path] --> L[launch_local_session.py]
    L --> G[llama-server: GGUF]
    L --> M[mlx_lm.server: MLX]
    G --> C[Codex, chat, review]
    M --> R[chat, review]
    M --> T[chat with read-only tools]
    T --> W[one selected folder]
```

Packet review sends only the scoped input and cited lines. MLX `--read-only-tools` adds four tools (list, read, search,
file information) confined to one folder, with the limits enforced in Python. Codex has its own sandbox and approvals.
Neither lane gives a model authority over a finding.

## Choosing a local model

`comparing-audit-models` helps pick which local model produces leads. It keeps a dated list with approved revisions and
hashes, and runs one model at a time on an authenticated loopback `llama-server` against synthetic code. It reuses the
verifier's `build_discovery_payloads.py` and `verify_finding.py`, so it must be installed beside
`verifying-audit-findings`. It is a smoke test that can rule a model out; its results give no model any authority and
stay in ignored `temp/`.

```mermaid
flowchart LR
    L[Model list: revision and SHA-256] --> C[comparing-audit-models]
    C --> D[Discovery: planted flaws]
    C --> V[Verification: vulnerable and safe pairs]
    D --> H[Owner picks a model]
    V --> H
    H --> P[verifying-audit-findings]
    P --> J[Analyst adjudicates]
```

Reference and analyst Markdown filenames use kebab-case. Python module filenames retain underscores.
Specialist references extend operation tracing to derived data/deletion/restore, resource budgets and
cancellation, message/stream identity and local IPC/helpers. `SKILL.md` links directly to each procedure;
the execution contract remains authoritative. Supplemental artifacts use existing dossier references,
with no schema-v2 enum or field changes. Manual cross-run mappings and reviewer independence require
analyst review; report validation does not certify them.

## Authorization reconstruction

For each selected sink, trace Forms/menu, triggers, procedures, direct grants, APIs, jobs, queues,
schedulers and tools. Record originating, authenticated, delegated and DB connection identities,
session/tenant state, policy source/version, actual checks and durable effects. List unavailable edges.

For data-driven access, reconstruct navigation hierarchy and effective grants with the actual evaluator's
precedence, inheritance, exceptions, wildcard/NULL, scope and effective dates. Compare independently
intended policy with configuration and runtime decisions. A correct Level 2 evaluator consuming an
incorrect row is an authorization-data integrity failure. Missing independent policy yields `NON LIQUET`.

Each operation records nine completion items: invariant, entry points, policy provenance, execution
trace, competing defenses, hypothesis, discriminating proof, classification and coverage. Every item
has evidence or explicitly states the missing evidence. Unknown branches remain visible.

## Evidence and assurance

Evidence (`CONFIRMED`, `SUSPECTED`, `NON LIQUET`, `REFUTED`) is independent of verification
(`STATIC_PROVEN`, `DYNAMIC_REPRODUCED`, `TEST_GENERATED`, `NOT_VERIFIED`) and severity.
Assurance (`VERIFIED_SCOPE`, `PARTIAL`, `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED`) measures coverage.
Schema v2 verifies evidence files/hashes/locators, execution records, required discovery categories and candidate accounting. It retains the v1 validator for legacy structural checks. It rejects unqualified `SECURE`/`PASS`, missing operation items, unexecuted dynamic
proof and unsupported assurance. It validates artifact availability/integrity and declared coverage, not semantic truth or honest initial discovery.

## Detection and test boundaries

The Semgrep catalog contains 31 candidate/inventory rule IDs in 25 rule files with paired positive/negative
fixtures. Inventory hits feed a bounded operation graph; its limitations remain part of coverage. Two CodeQL packs now contain three queries: the original Python tenant and JavaScript FSM
queries plus a Python scope-provenance/raw/bulk inventory query. Original scanner identifiers stay stable.
The revised queries compile and pass five pinned qltests (including extraction counts) with CodeQL 2.23.3.

Synthetic tests demonstrate sequential committed authorization effects, report gates, forced local
revocation timing, tenant context reuse, replay and approval binding. SQLite is used only for local
committed-state assertions; it proves no Oracle/PG lock semantics. Oracle Forms extraction, real DB
concurrency and a matched-model before/after skill comparison remain separate verification tasks.

All reproductions require explicitly authorized disposable local resources and synthetic data.
Rollback alone cannot isolate autonomous commits or external effects. See
[testing.md](.apm/skills/forensic-code-auditor/references/testing.md) for commands and limitations.
