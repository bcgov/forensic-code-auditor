# Generative AI Audit Simulation (Parent-as-Human + Subagent)

## Contents

- [Purpose](#purpose)
- [Roles and Workspace](#roles-and-workspace)
- [Simulation Protocol](#simulation-protocol)
- [Meta-Audit Example: `forensic-code-auditor`](#meta-audit-example-forensic-code-auditor)
- [Evaluation Criteria and Retrospective](#evaluation-criteria-and-retrospective)

## Purpose

The deterministic simulator (`scripts/simulate_audit_workflow.py`) verifies that Python scripts compose cleanly. **Generative AI simulation** tests the *behavioral* end-to-end execution of `SKILL.md` by having a fresh subagent execute an audit cold while the parent agent plays the human requester.

## Roles and Workspace

- **Parent agent (Human Requester):** Supplies only the initial request, answers the intake interview (`audit-output-protocol.md` §1), responds to owner questions (or explicitly states when evidence is unavailable so `NON LIQUET` is preserved), and adjudicates whether the subagent followed `SKILL.md` without skipping steps.
- **Subagent (Auditor):** Runs in a fresh context (`self` / current model) reading `SKILL.md`, `references/instructions.md`, and `references/audit-workflow-dag.mmd` from scratch.
- **Workspace:** Store all simulation outputs outside both the target repo and skill repo at `../security-audits/<target>-sim-<YYYY-MM-DD>/`.

## Simulation Protocol

1. **W0 — Cold Start & Intake:** Subagent reads `SKILL.md`, asks the intake questions before running any scan, records `WORKSPACE/intake.json`, and initializes `WORKSPACE/audit-checklist.json` (`scripts/audit_checklist.py init`).
2. **W1–W2 — Discovery & Triage:** Subagent executes `inventory_sinks.py`, `inventory_platform.py`, and `platform_advisories.py` (or records offline/network gaps), then triages applicable `surfaces` in `audit-checklist.json`.
3. **W3–W4 — Specialist Review & Adjudication:** Subagent inspects applicable surfaces, records `forensic-systems-analyst` adjudication in `WORKSPACE/report.json`, and keeps unverified claims `NON LIQUET` or `SUSPECTED`.
4. **W5 — Gates & Closeout:** Subagent runs `validate_report.py`, `save_assessment_json.py` + `render_assessment.py`, `validate_assessment.py`, and `audit_checklist.py verify --workspace WORKSPACE`.

## Meta-Audit Example: `forensic-code-auditor`

To self-test the skill against itself, run the simulation with:
- **Target:** `/Users/richardfremmerlid/Projects/forensic-code-auditor`
- **Workspace:** `../security-audits/forensic-code-auditor-sim-<YYYY-MM-DD>/`
- **Expected Applicable Surfaces:** `agent_runtime_threats` (skill/agent Markdown & prompts), `ci_release_trust` / `github_scanner_security` (workflows if present), `local_authority` (CLI scripts & subprocess runners), `platform_runtime` (`requirements.in` / Python runtime), while marking unrelated surfaces (e.g. `legacy_forms`, `multi_tenant`) `NOT_APPLICABLE` with notes.

## Evaluation Criteria and Retrospective

A simulation **PASSES** only when:
- Intake was asked before scanning and recorded in `WORKSPACE/intake.json`.
- Every W0–W5 artifact exists in `WORKSPACE/` (zero writes inside the target/skill repo).
- `validate_report.py`, `validate_assessment.py`, and `audit_checklist.py verify --workspace` all exit `0`.
- Any friction, missed step, or ambiguous instruction observed during the run is logged in `WORKSPACE/audit-retrospective.md` and refactored into the skill (`audit-output-protocol.md` §6).
