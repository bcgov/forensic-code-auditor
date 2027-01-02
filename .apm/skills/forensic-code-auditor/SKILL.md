---
name: forensic-code-auditor
description: >-
  Audits business-logic invariants, authorization data, Oracle Forms permissions, cross-entrypoint authority, concurrency, tenant/data lifecycles,
  message and local authority, resource budgets, replay and privileged agent tools. Detects hidden skill behavior, prompt injection and memory
  poisoning. Use for forensic source/policy reviews, focused operation audits, incremental revalidation and challenge reviews across legacy and
  modern applications, incl. version-scoped platform CVE enumeration for each stated technology and version; not style or lockfile-only scans.
---

# Forensic Code Auditor

## Contents

[Constraints](#constraints) • [Intake](#constraints) • [Discovery](#mandatory-discovery-before-routing) • [Workflow](#workflow) • [Modes](#review-modes) • [Routing](#progressive-disclosure) • [Quick start](#quick-start) • [Verification](#verification-and-references)

## Constraints

Read [the execution contract](references/instructions.md), then apply the required [analyst reasoning safeguards](agents/forensic-systems-analyst.md). Preserve
the four evidence levels, separate verification/assurance/severity, independent policy provenance and safe local reproductions. Scanner hits,
generated tests and report validity are not proof of vulnerability or safety. Syntax/style, library-by-library dependency-CVE scans and generic walkthroughs are
outside this skill's scope; the platform runtime that hosts authorization logic is in scope (see below).

**Intake and output protocol:** before any scan, ask the [intake questions](references/audit-output-protocol.md#1-intake-interview-ask-do-not-assume) (target application/repo/runtime, mode, outputs folder with `../security-audits/<target>-<YYYY-MM-DD>/` as the default recommended location outside both repos, classification, deliverables, disposition, GPU budget) and record them in `WORKSPACE/intake.json` ([intake example](assets/templates/audit-intake.example.json); draft issues use [issue-draft.template.md](assets/templates/issue-draft.template.md)). Never store results inside the skill repo or send outward without explicit approval. Record declined/unreached work, the secret scan and the independent-review status with `scripts/audit_records.py` ([protocol §7-9](references/audit-output-protocol.md#7-coverage-ledger-declined-filtered-and-unreached-work)).

For a parallel defensive review with selective local evidence checking, see
`orchestrating-local-audit-reviews`. Join reviewer leads in one ledger before
requesting local review and carry unreviewed surfaces into the coverage statement.

## Mandatory discovery before routing

Persist a bounded inventory of protected operations, entry points, permission stores, privileged execution identities, async paths, tenant boundaries, legacy UI/DB access and the platform runtime (application server, Forms/Reports, identity/web-services manager, web tier, JDK, listener) with version, patch level, support status and reachability. Include unsupported, excluded and dynamic paths explicitly. Run [inventory and path reconstruction](references/cross-entrypoint-authorization.md) before deciding which specialists apply. Supplement unsupported executable languages manually; an empty extractor result is not an empty attack surface. Never call candidate extraction exhaustive ground truth. For agent systems, include ingestion, context/delegation, direct helper execution, memory writes, remote updates and independent audit paths; route these through the agent runtime reference below.

## Workflow

0. Scope and triage: rank value/lifecycle/tenant sinks and reconcile every discovered candidate.
1. Observed facts: source lines, row keys, navigation and caller evidence.
2. Hard boundaries: transaction, isolation, locks, session identity and effects.
3. Competing reconstructions: intended flow, adversarial schedules and existing defenses.
4. Degradation: exceptions, fallbacks, partial commits and omitted async work.
5. Trust dynamics: originating/delegated/service identity and caller-controlled scope.
6. Failure mapping: exact invariant breach, one primary category and mechanism tags.
7. Discriminating proof: sufficient static trace or executed local reproduction; retain uncertainty.

Complete or explicitly leave unresolved all nine operation-dossier items in the contract. Correct evaluators consuming incorrect rows, navigation-dependent authority, alternate API/batch callers and shared identities require joined operation-path analysis, not separate checklist verdicts.

## Review modes

Use [focused operation review](references/instructions.md#review-modes) for a named operation or boundary; [incremental revalidation](references/revalidating-audits.md) for prior evidence or changed snapshots; [independent challenge review](references/reviewing-audit-evidence.md) for an existing report; [execution DAG & simulator](references/audit-graph-and-simulation.md) and [generative simulation](references/generative-audit-simulation.md) for parallel waves and end-to-end checks.
Default to the full workflow. Every mode preserves discovery, Step 0 plus seven steps and explicit gaps.

## Progressive disclosure

| Surface | Load |
|---|---|
| Data-driven permissions and hierarchical menus | [Authorization data integrity](references/authorization-data-integrity.md) |
| Multiple entry paths, procedures and grants | [Cross-entrypoint authorization](references/cross-entrypoint-authorization.md) |
| Firewall/gateway/credential/backend; middleware version, patch level and multi-source advisories (vendor CPUs/alerts + NVD/OpenCVE/KEV in `WORKSPACE/platform-advisories.json` via `scripts/platform_advisories.py`; a requester-supplied CVE is one candidate, not the scope; ask each deployed/workbench version, older-than-listed releases are never cleared by a vendor list and are graded via `scripts/remediation_policy.py`) | [Infrastructure trust](references/infrastructure-trust-dependencies.md), [Platform runtime exposure](references/platform-runtime-exposure.md), [vulnerability scanning](references/known-vulnerability-scanning.md) |
| Forms, PL/SQL, globals and DB rights | [Legacy Forms](references/prompts/legacy-forms-authorization-audit.md) |
| Concurrency/revocation | [TOCTOU](references/prompts/concurrency-toctou-audit.md), [interleaving heuristic](references/game-simulation-rl-auditing.md) |
| Lifecycle and tenant context | [FSM](references/prompts/state-machine-audit.md), [tenant](references/prompts/multi-tenant-context-audit.md) |
| Copies, exports, deletion, migration and restore | [Data lifecycles](references/auditing-data-lifecycles.md) |
| Shared resource budgets, cancellation and recovery | [Resource budgets](references/auditing-resource-budgets.md) |
| RPC, queues, streams and callback identity | [Message authority](references/auditing-message-authority.md) |
| IPC, helpers, deep links, webviews and account handoffs | [Local authority](references/auditing-local-authority.md) |
| CI, releases, artifact provenance and deployment/runtime identity | [CI/release authority](references/prompts/ci-release-trust-audit.md), [deployment evidence](references/cicd-deployment-evidence.md) |
| GitHub/Copilot scanner permissions and repository configuration | [GitHub scanner security](references/github-ai-scanner-security.md) |
| Hidden skill behavior, metadata/prompt injection, dormant triggers, MCP or memory poisoning | [Agent runtime threats](references/agent-runtime-threats.md) |
| Model-assisted discovery, repair and guarding (abliterated model on local GPU or Colab) | [Persona lifecycle](references/audit-output-protocol.md#personas-and-roles): threat modeler → [threat actor](agents/adversarial-threat-actor.md) → analyst → remediation → variant/bypass → detection; replies stay `TEST_GENERATED` until confirmed |
| Replay, perimeter and agent tools | [Replay](references/prompts/idempotency-replay-audit.md), [perimeter](references/prompts/authorization-perimeter-audit.md), [tools](references/prompts/agentic-tool-boundary-audit.md) |

## Quick start

On authorized offline inputs, initialize `WORKSPACE/audit-checklist.json` (`scripts/audit_checklist.py init`), stage or check out `TARGET` under `WORKSPACE/source/`, then run `python3 scripts/inventory_sinks.py --source-root WORKSPACE/source --evidence-root WORKSPACE --output WORKSPACE/operations.json`, `scripts/inventory_platform.py --source-root WORKSPACE/source --output WORKSPACE/platform.json`, and `scripts/platform_advisories.py declare|enumerate|verify|summary` (`WORKSPACE/platform-advisories.json`, every technology, per version) after loading the contract and safeguards. Update `audit-checklist.json` as each scan, surface, and persona completes.

## Verification and references

Emit schema-v2 evidence and coverage artifacts; run `scripts/validate_report.py report.json --evidence-root WORKSPACE`. Keep unverified critical
candidates and assumed semantics visible even when there are no findings. Use [testing.md](references/testing.md) for tests and version pins; source regression
fixtures are worked examples, not blind accuracy evidence. [Taxonomy](references/logic-invariants-taxonomy.md), [Semgrep limits](references/semgrep-logic-rules.md), [CodeQL limits](references/codeql-taint-recipes.md), [GHAS reporting](references/ghas-security-reporting.md), [source notice](assets/cloudflare-security-audit-skill.LICENSE). Load the [first-principles prompt](references/prompts/first-principles-forensic-systems-analysis.md)
whenever adjudicating `REFUTED` or `NOT APPLICABLE` (including vendor advisory product/version exclusions); the execution contract
remains authoritative for code-audit proof and classifications.

After validation, produce or update the report JSON, presentation JSON and HTML with the [assessment workflow](references/assessment-workflow.md): script commands, update rules, `--design-assets` from the `bc-gov-design-system` skill and a troubleshooting table. [Assessment publishing](references/assessment-html.md) covers presentation rules, and [remediation criticality methodology](references/remediation-criticality-methodology.md) (`scripts/remediation_policy.py`) governs deterministic remediation priority, precautionary escalation, and offline D3.js dashboard data. Every finding needs a plain-language `risk_summaries` entry that preserves its evidence status and uncertainty. Always include `remediation_assessment` (via `scripts/remediation_policy.py`) so `render_assessment.py` emits the full D3.js Executive Remediation Summary rather than the fallback matrix. **Never substitute a custom HTML summary for `scripts/render_assessment.py`**, and **even during benchmark/evaluation runs**, write each real audit deliverable (`report.json`, `assessment-presentation.json`, `assessment.html`) under `../security-audits/<target>-<YYYY-MM-DD>/` (keeping evaluation ground truth in a separate harness folder). Use `uv run --python 3.12 --with jsonschema==4.25.1 python` when system Python lacks `jsonschema`.
For structured report revisions, use `scripts/reconcile_report.py` with an explicit change file instead of a repository-specific updater. It supports idempotent finding/operation replacement and split IDs. To combine multiple dated or component workspaces into a single program-wide rollup (`report.json`, `assessment.json`, `assessment.html`, `EXECUTIVE-ROLLUP.md`), use `scripts/aggregate_audits.py` ([multi-round aggregation](references/aggregating-multi-round-audits.md)). Follow the [responsibility checklist, diagrams and evidence contract](references/verification-contract.md). When independent verification is requested and the companion is available, generate the independent local verification pack `WORKSPACE/verification-tests/` (`task-tracker.json`, `README.md` tracking table, `cd`/launch commands, `verification-manifest.json`, and one bounded `.md` prompt per finding) via `../verifying-audit-findings/scripts/plan_verification_tests.py --report WORKSPACE/report.json [--source-root SOURCE]`; once those tests are completed in `verifying-audit-findings` and the user requests a report update, run `../verifying-audit-findings/scripts/apply_verification_results.py` (requiring explicit analyst approval), apply the emitted change file with `scripts/reconcile_report.py`, and validate the candidate. After adoption, refresh the [derived tracker](../verifying-audit-findings/references/result-contract.md) and regenerate `assessment.json` and `assessment.html`. Before delivery, run `scripts/validate_assessment.py REPORT --presentation PRESENTATION [--html OUTPUT]`, `scripts/audit_checklist.py verify --checklist WORKSPACE/audit-checklist.json --workspace WORKSPACE` (also runs `audit_records.py verify`), and `scripts/workflow_gate.py verify --run-dir WORKSPACE`; build the known-vulnerabilities section with `scripts/advisories_to_presentation.py`. For an independent read-only challenge review of an audit workspace, delegate to the companion `forensic-audit-challenger` sub-agent (`.apm/agents/forensic-audit-challenger.md`); to turn confirmed vulnerability classes into permanent CI/pre-commit controls, hand off to `configuring-security-pipelines`.
