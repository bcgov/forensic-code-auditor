# Forensic Code Auditor

`forensic-code-auditor` is the core skill in a standalone APM package for auditing business logic, state transitions,
authorization data, concurrency, tenant isolation and distributed side effects. It supports modern
applications and legacy Oracle Forms/PL/SQL, Java, .NET and PHP systems.

The auditor starts with state-changing operations, traces their callers and policy sources, and
separates confirmed findings from unresolved evidence. The hardening adds an offline effective-authority engine, bounded operation graph, artifact-aware schema-v2 validator and actual reproduction records. Correct authorization code can still consume
an incorrect permission row; the workflow compares independently intended, configured and enforced access.
Semgrep and CodeQL supply candidates for investigation, never proof of security.

Install with APM using [INSTALL.md](INSTALL.md). The package has **no Crow, Raven, or MCP dependencies**.
Those tools can be installed separately without becoming part of this package.

## Choose a skill

The [package manifest](apm.yml) lists five skills. Start with the one that matches your task.

| Skill | When to use it |
|---|---|
| [`forensic-code-auditor`](.apm/skills/forensic-code-auditor/SKILL.md) | Audit an application, establish policy and evidence, or validate a report and its assessment. |
| [`verifying-audit-findings`](.apm/skills/verifying-audit-findings/SKILL.md) | Plan review of an existing report, record results, track decisions and propose analyst-approved changes. |
| [`comparing-audit-models`](.apm/skills/comparing-audit-models/SKILL.md) | Compare local models on synthetic fixtures. |
| [`configuring-security-pipelines`](.apm/skills/configuring-security-pipelines/SKILL.md) | Turn reviewed findings into preventive checks and configure repository controls. |
| [`setting-up-cyber-verification`](.apm/skills/setting-up-cyber-verification/SKILL.md) | Configure optional, separately billed Defense Access tooling. |

For a saved report, follow the [audit handoff](.apm/skills/forensic-code-auditor/references/verification-contract.md)
and [result and tracker guide](.apm/skills/verifying-audit-findings/references/result-contract.md).
The review workflow runs without a GPU or cloud account. JSON results supply the evidence digest when present.
Markdown-only workspaces remain supported. Refresh the tracker after adoption and validate the updated assessment.
Optional [persona and model leads](.apm/skills/forensic-code-auditor/references/audit-output-protocol.md#personas-and-roles)
require analyst review.

- [Architecture and evidence contracts](ARCHITECTURE.md)
- [Remediation criticality methodology](.apm/skills/forensic-code-auditor/references/remediation-criticality-methodology.md)
- [Testing, benchmark protocol and limitations](.apm/skills/forensic-code-auditor/references/testing.md)
- [GHAS and security reporting guidance](.apm/skills/forensic-code-auditor/references/ghas-security-reporting.md)
- [Contributor instructions](AGENTS.md)

## Choosing a local audit model (draft)

The `comparing-audit-models` skill lists candidate abliterated, security-tuned and original models, checks their hashes,
runs the same synthetic discovery and verification tests on each, and frees the disk space afterwards. It needs
`llama.cpp` and `lsof`. It scores GGUF models only; MLX models can be run but not yet scored. No listed model has been compared yet. Start with
[its instructions](.apm/skills/comparing-audit-models/SKILL.md).

## Running local models: GGUF or MLX

`verifying-audit-findings` runs a local model on loopback in either of two formats, one at a time on a 48 GB machine.

| | GGUF | MLX (Apple Silicon) |
|---|---|---|
| Server | `llama-server`, port 8090, API key | `mlx_lm.server`, port 8091, no key |
| Server, chat, packet review | yes | yes |
| Codex agent session | yes | no: Codex needs the Responses API |
| Chat that reads one folder, read-only | no | yes |

Set your models once in `~/.config/local-audit-model/.env` (template:
[`.env.example`](.apm/skills/verifying-audit-findings/assets/.env.example)), then pick one with `--backend`:

```bash
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py --mode chat --backend mlx
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py --mode chat --backend gguf
```

Setup, dependencies and limits: [Running a local model](.apm/skills/verifying-audit-findings/references/running-a-local-model.md).
A model sees private code only after it meets the
[admission criteria](.apm/skills/comparing-audit-models/references/admission-criteria.md). Model output is a lead, not proof.

## Executive summary

A traditional network vulnerability scan probes live servers from the outside. The
`bcgov/forensic-code-auditor` takes a different approach. It is an evidence-backed security audit
framework driven by generative AI, and it reads the source code itself: Oracle Forms screens,
PL/SQL database logic, application code, and CI/CD pipelines.

Automated scanners often raise false alarms. To limit them, the auditor uses several independent
code-inspection techniques to trace how data and permissions move through a system. Each issue
must then pass repeatable checks before it can be reported as a confirmed finding. When the
evidence is incomplete, the issue is reported as unresolved and the report says what evidence is
still needed.

It focuses on three areas of risk:

- **Access and permission gaps:** people or systems that can see or change things they should not.
- **Data and transaction errors:** updates that can be lost, duplicated, partly applied or run out of order.
- **Build and system weaknesses:** pipelines, gateways and dependencies that trust input they should not.

## Offline D3.js Assessment Dashboard & Deterministic Remediation Policy

Assessments render into a **100% self-contained offline HTML dashboard** powered by locally vendored **D3.js v7.9.0** (`assets/vendor/d3/d3.v7.9.0.min.js`, zero external CDN or network requests) and driven exclusively by the deterministic 13-dimension policy engine (`scripts/remediation_policy.py`):

- **Epistemic honesty without operational complacency:** separates vulnerability existence, published CVSS score, exploit maturity, threat activity (CISA KEV), applicability basis, installed patch verification vs. vendor patch availability, lifecycle status, audit assurance, and derived remediation urgency. Missing host verification keeps audit assurance `PARTIAL` without downgrading published CVSS severity or postponing containment.
- **Typed evidence-based closure:** closing a critical finding as `VERIFIED_REMEDIATED` or `VERIFIED_NOT_APPLICABLE` requires fresh, affirmative, asset- and CVE-matched typed evidence (`_validate_closure_evidence()`).
- **Single source of truth & B.C. Design System UX:** `remediation_policy.py` exports `policy_metadata` directly into canonical JSON; the dashboard uses sticky top-level view tabs, a 1:1 `On This Page` rail, and expandable/collapsible `<details class="bc-accordion">` sections.

*(All screenshots below are rendered from a 100% synthetic demo fixture—no real or confidential deployment data.)*

### Executive Overview & Remediation Summary
![Executive Overview and Remediation Summary](docs/images/dashboard-overview.png)

### Remediation Priority Matrix & CVSS 0–10 Distribution
![Remediation Priority Matrix and CVSS Distribution](docs/images/dashboard-matrix-scatter.png)

### Findings Explorer with CVSS & Urgency Pills
![Findings Explorer with CVSS and Urgency Pills](docs/images/dashboard-findings.png)

## Audit and scan methodology

All paths below are relative to `.apm/skills/forensic-code-auditor/`.

### Target surface: what is scanned

- **Application source code:** Java, .NET (C#), PHP, Python/Django and TypeScript/JavaScript (`references/rules/semgrep/*.yaml`).
- **Oracle Forms and PL/SQL database logic:** Forms XML triggers, `SET_ITEM_PROPERTY` and global security attributes, as well as PL/SQL `AUTHID`, `GRANT EXECUTE` and role grants, `DBMS_SESSION` context, OWA CGI identity, scheduler jobs, `UTL_*` external effects and ORDS handlers (`references/rules/semgrep/inventory/`).
- **CI/CD and gateway configuration:** privileged workflow triggers and gateway route upstreams (`inventory/ci-workflow-privileged-trigger.yaml`, `inventory/gateway-route-upstream.yaml`, `references/cicd-deployment-evidence.md`).
- **GHAS/CodeQL baselines:** existing code-scanning and security alerts collected by `scripts/collect_github_security.py` (`references/ghas-security-reporting.md`).

### Analytical pipeline: how it scans

1. **Semgrep pattern and inventory matching:** deterministic rules find candidates such as
   fail-open authorization handlers, ambient header identity trust, check-then-act races, lost
   updates, floating mutations, autonomous transactions and unscoped object lookups. The
   `inventory/` rules list sinks and entry points. Each rule ships with a fixture.
2. **CodeQL interprocedural taint analysis:** queries in `references/rules/codeql/`, including
   `javascript/UnguardedStateTransition.ql` and `python/UnscopedTenantLookup.ql` /
   `TenantScopeReview.ql`, trace data flow across function boundaries.
3. **Operation graph and permission modelling:** `scripts/build_operation_graph.py` builds a
   bounded inventory of operation candidates. `scripts/authz_effective.py` compares
   intended, configured and enforced access using declared semantics (default deny, leaf-only
   inheritance), without calling live systems. `scripts/control_dependency.py` checks what
   happens if any single control in the declared trust edges fails.
4. **Forensic invariant audit:** the seven-step method in `references/instructions.md` (scope, observed
   facts, boundary conditions, competing reconstructions, degradation, trust dynamics, failure
   points and discriminating proof). It produces a nine-item dossier for each protected operation.
5. **Platform & multi-source advisory enumeration:** `scripts/inventory_platform.py` inventories
   runtime/middleware components (excluding docs/lockfiles and local workspace dirs by default) and
   `scripts/platform_advisories.py` queries NVD, CISA KEV, and engagement-specific vendor feeds into
   `WORKSPACE/platform-advisories.json` (`references/known-vulnerability-scanning.md`).
6. **Reproduction, completeness, and validation gates:** `scripts/run_repro.py` records local synthetic
   reproductions with explicit arguments and a time limit. `scripts/reconcile_report.py` validates
   a separate candidate against the workspace evidence before writing it. `scripts/validate_report.py`,
   `scripts/validate_assessment.py`, and `scripts/audit_checklist.py` verify schema v2, evidence
   artifacts, presentation parity, and W0–W5 check completeness (`scripts/simulate_audit_workflow.py`).
7. **Deterministic remediation policy & offline D3.js publishing:** `scripts/remediation_policy.py`
   evaluates findings across 13 independent dimensions (with typed closure evidence validation and
   6 deduplicated vulnerability populations) into canonical schema v2 (`assets/templates/remediation-policy.schema.json`),
   and `scripts/render_assessment.py` embeds locally vendored D3.js v7.9.0 (`assets/vendor/d3/`)
   to render an offline, interactive executive dashboard (`references/remediation-criticality-methodology.md`).

Semgrep and CodeQL results are only candidates for investigation. A finding is confirmed only
when a trace or reproduction proves it.

### Risk classes: what it scans for

- **Authorization and access-control flaws:** fail-open checks, NULL boolean authorization,
  DML without an authorization call, unscoped tenant lookups and incorrect permission data.
- **Transactional and state-integrity bugs:** check-then-act races, lost updates, transaction
  boundary errors, autonomous transactions and unguarded state transitions.
- **Supply-chain and runtime trust-boundary flaws:** privileged CI triggers, trust in gateway
  and ambient headers, definer-rights units, and external effects through scheduler and `UTL_*` calls.

## Repository layout

```text
.apm/skills/forensic-code-auditor/  # Canonical source shipped by APM
  SKILL.md                        # Compact routing, intake protocol, and discovery gate
  requirements.in                 # Runtime Python dependencies
  requirements-tests.in / .txt    # Test Python dependencies
  agents/                         # Analyst (judge) plus optional personas: threat actor, threat modeler,
                                  #   trust-boundary reviewer, remediation, variant/bypass, detection,
                                  #   blast radius, agent injection tester
  references/                     # instructions.md, testing.md, W0-W5 DAG (.mmd), simulators, and rules
  assets/templates/               # Report/presentation/remediation-policy schemas, checklist, advisory, intake, and issue templates
  assets/assessment/              # Offline HTML/CSS/D3.js dashboard templates and B.C. Design System accordions
  assets/vendor/d3/               # Pinned D3.js v7.9.0 minified build + ISC license (SHA-256 verified in tools.lock)
  assets/examples/                # Example configuration and policy fixtures
  scripts/                        # Validators, platform/advisory scanners, checklist, DAG simulator, demo
  tests/                          # Synthetic local acceptance and workflow simulation tests
  evals/                          # Existing routing and behavioral evaluation cases
.apm/skills/verifying-audit-findings/
  assets/templates/               # Verification result and tracker schemas and examples
  assets/synthetic-fixture/       # Local synthetic controls
  scripts/                        # Plan, validate results, refresh tracker and propose updates
  references/                     # Result contract, review procedure and optional backends
.apm/skills/comparing-audit-models/        # Synthetic model comparisons
.apm/skills/configuring-security-pipelines/ # CI, policy gates and regression rules
.apm/skills/setting-up-cyber-verification/ # Optional Defense Access setup
.apm/agents/                      # Independent audit and pipeline reviewers
apm.yml                           # Standalone package manifest
```

See [testing.md](.apm/skills/forensic-code-auditor/references/testing.md) for actual tests, migrations and remaining limits.

Local `repos/`, `temp/`, `issues/`, runtime downloads, installed harness copies and build outputs
are ignored. Audit outputs default to an external workspace (`../security-audits/<target>-<YYYY-MM-DD>/`)
outside both target and skill repositories. Optional checkouts in `repos/` are audit targets or
development tools, not package dependencies. Only authored source belongs in `.apm/`; make changes
there and install through APM.

The former skill/package name was `code-logic-auditor`. See the migration instructions in
[INSTALL.md](INSTALL.md). Existing CodeQL pack names and original query IDs remain stable for consumers.

## Cyber Verification Program (optional)

To run audits through an Anthropic Defense Access workspace (separate API billing),
see the [setup guide](.apm/skills/setting-up-cyber-verification/references/setup-guide.md). It covers
workspace and key setup, the `cvp` shell switch, and how to confirm which credential a
Claude Code session uses via `/status`. Keys and account IDs stay out of the repo.
**Do not run `cvp` + `claude` directly** (uncapped, pay-per-token); use the capped
`headless` command from a Pro session instead.
**Cost caution:** sessions on the API key are billed per token on top of any Pro/Max
subscription; Pro-login sessions are not. Check `/status` before long audits.

## Acknowledgments

The data-lifecycle, resource-budget, messaging and local-authority procedures, incremental revalidation
and challenge-review improvements draw on [Cloudflare's security-audit-skill](https://github.com/cloudflare/security-audit-skill),
reviewed at commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`. They are adapted to this skill's
operation dossiers, independent policy provenance and evidence/verification/assurance contract.
This comparison does not establish a measured detection improvement or imply Cloudflare endorsement.
Cloudflare's MIT copyright and permission notice are preserved in [LICENSE](LICENSE) and the
[notice shipped with the skill](.apm/skills/forensic-code-auditor/assets/cloudflare-security-audit-skill.LICENSE).

The offline interactive assessment dashboard embeds [D3.js v7.9.0](https://d3js.org/) (a JavaScript
library vendored locally rather than listed in Python `requirements*.txt` files; pinned by version
and SHA-256 in [tools.lock](.apm/skills/forensic-code-auditor/tools.lock)). D3.js is licensed under
the ISC License, preserved in [assets/vendor/d3/LICENSE](.apm/skills/forensic-code-auditor/assets/vendor/d3/LICENSE).

## License

Licensed under the [MIT License](LICENSE).
