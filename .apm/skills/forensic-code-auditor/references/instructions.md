# Forensic audit execution contract

## Contents

- [Verdict contract](#verdict-contract)
- [Conflicting evidence and revision](#conflicting-evidence-and-revision)
- [Phases and the seven-step method](#phases-and-the-seven-step-method)
- [Review modes](#review-modes)
- [Routing](#routing)
- [Structured reports and evidence](#structured-reports-and-evidence)
- [Safety and limits](#safety-and-limits)

## Verdict contract

**Evidence:** `CONFIRMED` | `SUSPECTED` | `NON LIQUET` | `REFUTED`

**Verification:** `STATIC_PROVEN` | `DYNAMIC_REPRODUCED` | `TEST_GENERATED` | `NOT_VERIFIED`

**Severity:** `CRITICAL` | `HIGH` | `MEDIUM` | `LOW`

**Assurance:** `VERIFIED_SCOPE` | `PARTIAL` | `INSUFFICIENT_EVIDENCE` | `NOT_ASSESSED`

**Conclusion:** `FINDINGS_REPORTED` | `NO_FINDINGS_IN_VERIFIED_SCOPE` | `INCONCLUSIVE` | `NOT_ASSESSED`

CONFIRMED requires sufficient, reachable static proof or an actually executed reproduction with
verified durable observations. REFUTED requires evidence that the relevant defense defeats the
hypothesis. Generated tests alone establish neither. SUSPECTED names the established mechanism and
unverified prerequisites; NON LIQUET supplies competing models and the exact evidence needed.
No point rewards or uncertainty caps apply. Quantity of confirmed findings is not a success metric.

Do not flag the absence of a preferred implementation when a verified alternative enforces the sourced property.

A vendor advisory lists evaluated (supported) releases. A deployed release earlier than every listed release in
its product line is never cleared by omission from the list; grade applicability using the 5-level evidence rubric
in [remediation criticality methodology](remediation-criticality-methodology.md) (`CONFIRMED_APPLICABLE`,
`INFERRED_APPLICABLE`, `POTENTIALLY_APPLICABLE`, `APPLICABILITY_UNRESOLVED`, or `VERIFIED_NOT_APPLICABLE` only
when affirmative lineage evidence proves the vulnerable feature was introduced in a later release). Declined,
unreached or blocked work and a missing independent review cap assurance below `VERIFIED_SCOPE`
([protocol sections 7 to 9](audit-output-protocol.md#7-coverage-ledger-declined-filtered-and-unreached-work)).

Source an invariant from a business requirement, schema constraint, authoritative API contract or
documented platform security boundary (`platform_spec`). For intended authorization policy, code,
current permission rows and tests are corroboration rather than independent authority. Owner-approved
policy, regulation, requirements, contracts or platform boundary specs must support CONFIRMED/SUSPECTED
authorization-policy claims. Missing/conflicting policy yields NON LIQUET; an unusual row or peer
anomaly is an owner question, not an invented violation.

| Impact / reachability | High | Medium | Low |
|---|---|---|---|
| High impact | CRITICAL | HIGH | MEDIUM |
| Medium impact | HIGH | MEDIUM | LOW |
| Low impact | MEDIUM | LOW | LOW |

Keep severity separate from certainty and coverage. Calculate severity from justified impact and
reachability, not confidence. A reviewed scope may contain vulnerabilities. An unresolved finding,
deferred candidate, unsupported source, assumed semantics or inaccessible critical boundary prevents
an unqualified verified/clean conclusion. Never claim the whole system is SECURE/PASS.

Treat software as state machines bounded by resource, informational and runtime constraints. Vendor
certifications, tradition, common patterns and clean scanner output do not prove safety. Official
platform specifications may establish mechanics, but verify that the target actually uses them.

## Conflicting evidence and revision

Apply the [analyst safeguards](../agents/forensic-systems-analyst.md) throughout the audit. In each
operation dossier, distinguish observations, deductions and assumptions. Record the strongest
evidence for the failure hypothesis and the strongest relevant defense or counterexample, with
their source/version and applicability. Repeated claims derived from one source are not independent
corroboration. A scanner miss, missing log or unsuccessful search counts against a hypothesis only
when the method could reliably have detected the predicted evidence.

When evidence conflicts, identify the exact disputed premise or path and a discriminating check.
Do not discard contradictory evidence because it challenges the user, a vendor, common practice or
an earlier answer. Conversely, disagreement alone does not make alternatives equally supported.
Update the dossier's classification and rationale when evidence changes; retain what changed and
why, and reconcile the final report. Current advisories and platform claims require dated primary
sources applicable to the target snapshot; inability to verify is an explicit limit, not a refutation.

Bound uncertainty to the unresolved claim. Preserve established facts and rank competing models
when evidence supports a ranking; otherwise explain what prevents it. Do not invent probabilities
or relax policy/proof requirements to avoid NON LIQUET. A recommendation to withhold reliance on an
unverified control is a precautionary action, not proof of a flaw or of an alternative's correctness.

## Phases and the seven-step method

The original Step 0 plus seven steps remain mandatory; phases group their artifacts rather than
replace the reasoning procedure.

| Phase | Steps | Required output and exit criterion |
|---|---|---|
| 0: Discovery | Step 0: Scope and triage | Persist candidate inventory and source snapshot before conditional routing; list unsupported/dynamic/excluded paths. Rank value movement, lifecycle mutation, tenant access, then reads. |
| 1: Reconstruction | Step 1: Observed facts; Step 2: Hard boundary conditions | Exact source/row references, callers, identities, transactions, isolation, locks and effects. Missing exports remain explicit. |
| 2: Alternatives | Step 3: Competing reconstructions; Step 4: Degradation and obfuscation correction | Intended/adversarial paths, verified defenses, exception/fallback behavior and discriminating hypotheses. |
| 3: Authority and failure | Step 5: Incentive and trust dynamics; Step 6: Failure point mapping | Caller-controlled inputs, delegated scope, exact failure point and primary category with mechanism tags. No duplicate findings for one compound chain. |
| 4: Proof and reporting | Step 7: Discriminating tests and proof | Static trace or run record, durable-state/effect assertions, artifact validation and reconciled coverage of every discovered candidate. |

For each selected protected operation complete or mark unresolved all nine dossier items:
invariant, entry points, policy provenance, execution trace, competing defenses, failure hypothesis,
discriminating proof, classification and coverage. Unresolved items identify the needed evidence;
a deferred operation identifies its reason and caps assurance. Do not let an unreviewed candidate
disappear when context is compressed or analysis is delegated.

## Review modes

The default is a full audit of the declared scope. Focused operation review limits that scope to a
named operation, boundary or source change; discover its callers, defenses and effects before routing.
Record discovered exclusions/deferred operations and missing dependencies explicitly. A focused pass
does not establish whole-system coverage. Do not omit unresolved items to obtain VERIFIED_SCOPE.

For prior reports or changed snapshots, use [incremental revalidation](revalidating-audits.md).
For a second pass over claims and coverage, use [independent challenge review](reviewing-audit-evidence.md).
Modes change scope or review purpose, never the evidence bar, nine-item dossier or Step 0 plus seven
steps. Additional agents still require user authorization. Record reviewer independence separately
from evidence status, verification, severity and assurance.

Bound work by the user-authorized scope and resources. Reserve time for proof, candidate accounting
and reporting before expanding discovery. If a limit is reached, preserve evidence and reasons for
unresolved/deferred items, reconcile the partial report and cap assurance. A budget stop is neither
a refutation nor evidence that the unreviewed paths are safe. Do not invent quantitative coverage.

## Routing

Run lightweight discovery first. Candidate extraction is bounded and is never an exhaustive denominator
for languages/features it cannot resolve. Unknown surfaces must survive into the report. For developer
tooling, inventory installation, configuration, hooks, credentialed execution and release writes as
protected operations; prioritize transitions into stronger authority. Route CI/release paths through
the [CI/release authority prompt](prompts/ci-release-trust-audit.md).

| Discovered surface | Reference | Tool | Artifact |
|---|---|---|---|
| State-changing procedures/routes and alternate callers | [Cross-entrypoint authorization](cross-entrypoint-authorization.md) | `inventory_sinks.py`, `build_operation_graph.py` | `operations.json` |
| Permission stores, wrong effective rows or obscure menu branches | [Authorization data integrity](authorization-data-integrity.md) | `authz_effective.py` | `matrix.csv`, `coverage.json`, `diff.json`, `owner_questions.json` |
| Legacy Forms/database authority | [Forms/PLSQL](prompts/legacy-forms-authorization-audit.md) | Inventory rules plus authorized exports | Navigation/caller graph and unknown bindings |
| Firewall/gateway/shared account dependencies | [Infrastructure trust](infrastructure-trust-dependencies.md) | Configured control graph when supplied | Trust edges, compromise assumptions and scoped effects |
| Middleware/runtime versions, patch level and vendor advisories, per technology and per stated version | [Platform runtime exposure](platform-runtime-exposure.md) | `inventory_platform.py`, `platform_advisories.py declare\|enumerate\|verify\|summary`, `advisories_to_presentation.py` | `platform.json`, `platform-advisories.json` with a version verdict per advisory, owner questions |
| Concurrency/revocation | [TOCTOU](prompts/concurrency-toctou-audit.md) | Reviewed local reproduction with a post-check hook | Interleaving trace and durable ledger |
| GitHub/Copilot scanner containment and repository settings | [GitHub scanner security](github-ai-scanner-security.md) | `collect_github_security.py` (authorized GETs only) | Private snapshots, endpoint status and collection gaps |
| Agent ingestion, hidden helpers, delegation, mutable assets and memory | [Agent runtime threats](agent-runtime-threats.md) | Manual source/context/authority tracing; authorized independent observation | Input-to-effect chain, trigger/defense evidence and telemetry gaps |
| Derived stores, exports, deletion, migration and restore | [Data lifecycles](auditing-data-lifecycles.md) | Manual copy/reader/lifecycle tracing | Copy graph, current policy and stale-state evidence |
| Shared cost, quotas, cancellation and recovery | [Resource budgets](auditing-resource-budgets.md) | Static cost/bound analysis; authorized bounded local counters | Input/resource/bound table and recovery trace |
| RPC, queues, streams and callbacks | [Message authority](auditing-message-authority.md) | Manual producer/consumer and interpretation tracing | Peer/application identity, delivery semantics and effects |
| Local IPC, helpers, deep links and webviews | [Local authority](auditing-local-authority.md) | Manual peer/packaging/final-object tracing | Peer/operation matrix and unavailable OS controls |
| Workflow/tenant/replay/tool boundaries | Relevant [inspection prompt](prompts/) | Candidate rules and discriminating tests | Operation dossier and effect evidence |

Classify with the existing [taxonomy](logic-invariants-taxonomy.md). Semgrep and CodeQL
outputs remain candidates, including protected code requiring defense review. Preserve tool versions,
exit codes and outputs; a failed scanner is not a zero-hit scan.

## Structured reports and evidence

Schema v2 is canonical: [report.schema.json](../assets/templates/report.schema.json). Markdown finding sections
are a readable rendering of the same report: use identical enum casing. Reconcile counts and
refuted/unresolved dispositions across the Markdown, JSON and any SARIF. For maintainer delivery,
include the evidence needed to reproduce and fix each finding without local issue files; follow
the [GHAS completion checks](ghas-security-reporting.md) for submission metadata. NON LIQUET is a finding with
`obstruction_mechanism`, `candidate_models`, `telemetry_spec` and unresolved prerequisites; relevant
obstructions include MISSING-POLICY and MISSING-EXPORT. Hypothetical severity describes conditional
impact and does not establish a vulnerability. Source and artifact references are structured objects
with relative path, SHA-256 and optional line range or CSV/JSON row key.

Run from the skill directory, keeping output in the git-ignored workspace recorded at intake ([output protocol](audit-output-protocol.md)), for example `temp/audits/<target>-<date>/`:

```bash
python3 scripts/build_operation_graph.py --source-root TARGET --evidence-root WORKSPACE --manual-operations WORKSPACE/manual-ops.json --output WORKSPACE/operations.json
python3 scripts/authz_effective.py --config WORKSPACE/configuration.json --policy WORKSPACE/policy.json --output WORKSPACE
python3 scripts/run_repro.py --evidence-root WORKSPACE --environment isolated-local-synthetic --runtime isolated-local-postgres -- python3 reproduce.py
python3 scripts/validate_report.py WORKSPACE/report.json --evidence-root WORKSPACE
```

Only use explicitly sourced evaluator adapters. NULL/wildcard meanings, inheritance, defaults,
conflict precedence and acceptance-time vs execution-time authority are application-specific. A
modeled grant is not runtime-enforced behavior. Differential checks can compare a reviewed local
evaluator, but do not execute imported SQL or untrusted application code to load policy exports.

The recorder resolves a bare interpreter such as `python3` through PATH, queries its actual Python
version, snapshots the pre-execution script bytes, scrubs ambient CI/cloud credentials from the
child environment and flags post-run script mutation. Explicit relative interpreter and script paths
are relative to the evidence root. Review the selected interpreter and script before execution;
name/path resolution does not establish trust.

V2 checks reference existence/integrity, source locations, declared categories, discovered candidate
accounting, per-file extraction status (`file_status`), scanner `files_analyzed`/`inputs_digest`
consistency and proof metadata. It cannot certify policy authority, truth of static reasoning, honest
initial discovery, or evidence authenticity against an author who can replace all artifacts/hashes.
A valid run record binds reviewed code and captured observations; inspect the assertions themselves.
Legacy `validate_report_v1.py` remains available for schema-v1 compatibility and is structural only.

Attach lifecycle, resource, message, local-authority, revalidation and challenge-review artifacts
through the existing dossier evidence/coverage references; do not add undeclared schema-v2 fields.
These manual procedures are not automatically checked for semantic completeness by the validator.

## Safety and limits

All behavioral tests require explicitly authorized local, disposable resources with synthetic data.
Never probe production, shared staging, real enterprise databases or gateways; never guess passwords
or disclose credentials. Authorized sanitized configuration exports may be inspected offline.
Rollback alone is not isolation: autonomous commits and external effects can survive it.

`run_repro.py` is a recorder for reviewed local Python tests, not a network/process sandbox. Its
argument filters and opt-in label do not stop network calls made by executed code. Use independently
enforced isolation for untrusted code; otherwise remain static/NOT VERIFIED. Bound waits and capture
errors. Concurrent starts alone do not force the relevant interleaving. SQLite is suitable for
sequential committed-state models, not Oracle/PostgreSQL lock-equivalence claims.

On missing context, continue useful read-only work and record uncertainty rather than silently
assuming a defense or a flaw. Local fixture tests, candidate-rule accuracy, validator integrity and
blind agent discovery are different measurements. Model runs require separate authorization and
matched tool/context/time budgets. [testing.md](testing.md) records actual gates and remaining limits.
