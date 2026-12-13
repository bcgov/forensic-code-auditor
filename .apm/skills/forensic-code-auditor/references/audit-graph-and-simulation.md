# Audit Execution Graph (DAG) and Deterministic Simulation

## Contents

- [Reusable Audit DAG](#reusable-audit-dag)
- [Parallel vs. Sequential Waves](#parallel-vs-sequential-waves)
- [Orchestrating Parallel Sub-Agents](#orchestrating-parallel-sub-agents)
- [Deterministic End-to-End Simulator](#deterministic-end-to-end-simulator)

## Reusable Audit DAG

The canonical workflow graph lives in [audit-workflow-dag.mmd](audit-workflow-dag.mmd) and aligns 1:1 with `WORKSPACE/audit-checklist.json` (`scripts/audit_checklist.py`). Audits do not need to re-plan the topology from scratch; use the reusable wave structure below and mark non-applicable optional branches `NOT_APPLICABLE` or `NOT_SELECTED` with explicit notes.

## Parallel vs. Sequential Waves

| Wave | Execution | Nodes / Checklist Sections | Join / Gate |
|---|---|---|---|
| **W0** | Sequential | `intake_and_discovery.intake_recorded`, `audit_checklist.py init` | Must complete before any scan or network lookup |
| **W1** | Parallel fan-out | `inventory_sinks.py`, `inventory_platform.py` -> `platform_advisories.py`, `semgrep`, `codeql` | Wait for all selected W1 discovery tools before routing |
| **W2** | Sequential barrier | Discovery triage & routing (`audit_checklist.py update` for inapplicable surfaces) | Every surface is triaged before W3 fan-out |
| **W3** | Parallel fan-out | Applicable `surfaces` (`references/`, `prompts/`) and selected `personas` (`agents/`, `adversarial-poc-verifier`) | Read-only isolation; workers never edit `report.json` directly |
| **W4** | Sequential join | `personas.forensic-systems-analyst` adjudicates all leads -> `report.json` | All W3 outputs & lead ledger settled |
| **W5** | Sequential gate | `validate_report.py` -> `save_assessment_json.py` / `render_assessment.py` -> `validate_assessment.py` -> `audit_checklist.py verify --workspace WORKSPACE` -> §6 retrospective | Hard fail if any mandatory gate or evidence path is incomplete |

## Orchestrating Parallel Sub-Agents

When delegating W1 or W3 branches to parallel sub-agents (for example via `orchestrating-agent-work`):
- Keep W0 and W4–W5 sequential in the orchestrator thread.
- Give each W3 worker a disjoint surface or target slice and write its raw output to `WORKSPACE/` (never to the skill repo).
- Never let a worker self-certify `audit-checklist.json` `verification_gates`; only the orchestrator marks W5 gates `COMPLETED` after running the validators.

## Deterministic End-to-End Simulator

Run `scripts/simulate_audit_workflow.py` to test the entire W0–W5 pipeline end to end in a disposable temporary workspace (using a synthetic target, loopback mock NVD/KEV server, and negative gate checks):

```bash
python3 scripts/simulate_audit_workflow.py
```

The simulator verifies that:
1. All W0–W5 scripts (`audit_checklist.py`, `inventory_sinks.py`, `inventory_platform.py`, `platform_advisories.py`, `validate_report.py`, `render_assessment.py`, `validate_assessment.py`) compose cleanly without drift.
2. Attempting `audit_checklist.py verify` before W5 gates or with missing evidence fails deterministically.
3. Completing all waves passes `validate_report.py`, `validate_assessment.py`, and `audit_checklist.py verify --workspace`.
