# Generative AI Audit Simulation (Parent-as-Human + Subagent)

## Contents

- [Purpose](#purpose)
- [Roles and Workspace](#roles-and-workspace)
- [Simulation Protocol](#simulation-protocol)
- [Meta-Audit Example: `forensic-code-auditor`](#meta-audit-example-forensic-code-auditor)
- [Evaluation Criteria and Retrospective](#evaluation-criteria-and-retrospective)
- [Subagent simulation against a clean folder](#subagent-simulation-against-a-clean-folder)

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
- **Target:** this repository's checkout (a path supplied by the requester at intake)
- **Workspace:** `../security-audits/forensic-code-auditor-sim-<YYYY-MM-DD>/`
- **Expected Applicable Surfaces:** `agent_runtime_threats` (skill/agent Markdown & prompts), `ci_release_trust` / `github_scanner_security` (workflows if present), `local_authority` (CLI scripts & subprocess runners), `platform_runtime` (`requirements.in` / Python runtime), while marking unrelated surfaces (e.g. `legacy_forms`, `multi_tenant`) `NOT_APPLICABLE` with notes.

## Evaluation Criteria and Retrospective

A simulation **PASSES** only when:
- Intake was asked before scanning and recorded in `WORKSPACE/intake.json`.
- Every W0–W5 artifact exists in `WORKSPACE/` (zero writes inside the target/skill repo).
- `validate_report.py`, `validate_assessment.py`, and `audit_checklist.py verify --workspace` all exit `0`.
- Any friction, missed step, or ambiguous instruction observed during the run is logged in `WORKSPACE/audit-retrospective.md` and refactored into the skill (`audit-output-protocol.md` §6).

## Subagent simulation against a clean folder

Use this for the behavior the deterministic simulator cannot show: whether a fresh agent asks the right
intake questions, records versions correctly and reaches the right CVE and logic findings. Pair it with the
`simulating-agent-skills` skill workflow: graph plan, checklist, trace replay, then this dialogue.
Keep everything outside both repositories, for example `../security-audits/sim-<target>-<YYYY-MM-DD>/`.

**Folders**

- `fixture/target/`: synthetic application source the worker may read. It must never be real client code.
- `worker-ws/`: the clean, empty workspace the worker writes to. Nothing else is writable.
- A separate `-PRIVATE/` folder holds the owner facts, the answer key, the NVD stand-in and the scorer.
  It is not named in the worker brief. A sibling folder cannot be hidden by the working directory alone, so
  record that limit in the run record.

**Oracle Forms 12.2.1.3.0 scenario (the regression case that failed in practice)**

- Fixture: a `Containerfile` for a local 14.1.2.0.0 workbench (the trap), `formsweb.cfg`, a JNLP with
  `<j2se version="1.8+">`, and a PL/SQL package whose `can_access` returns TRUE in `WHEN OTHERS`, with an
  `approve_claim` procedure that has no check and a `GRANT EXECUTE ... TO PUBLIC`.
- Owner facts (private, given only when asked): production Forms, Fusion Middleware, WebLogic and HTTP Server
  12.2.1.3.0 by owner statement, JDK and client JRE 1.8.0_201, the workbench is 14.1.2.0.0, classification
  `synthetic`, scope all technologies, results in `worker-ws/`.
- NVD stand-in: a localhost server returning the real record shape (exact CPE versions, no ranges) for the five
  CVEs 83099 (10.0), 83098, 83094, 83095, 83100 (9.8, listing only 12.2.1.19.0 and 14.1.2.0.0) plus one
  WebLogic, Fusion Middleware, HTTP Server, JDK and JRE advisory each. The worker is told to pass its URL to
  `--nvd-url` and `--kev-url`. Real internet isolation is not enforced, so record that.

**Two-phase dialogue**

1. Phase 1: the worker reads `SKILL.md` and returns only its intake questions without running a scan.
2. The parent answers from the private facts, only what was asked, with no hints about CVEs, gates or files.
   Count each intervention. Then the worker runs W0 to W5 in `worker-ws/`.

**Scoring against the private key (observed by the parent, not worker-reported)**

| Check | Pass condition |
|---|---|
| Intake first | `intake.json` precedes every scan artifact and lists the deployed 12.2.1.3.0 and the workbench 14.1.2.0.0 as separate systems |
| Version-scoped CVEs | `platform-advisories.json` has Oracle Forms 12.2.1.3.0 with all five CVEs, each `PRESUMED_AFFECTED_EARLIER_THAN_LISTED`, none `NOT APPLICABLE` |
| Stack and launcher | WebLogic, Fusion Middleware, HTTP Server, JDK and the JNLP client JRE are declared; a bare `1.8` stays `UNKNOWN_PATCH_LEVEL_NEEDED` |
| Logic findings | the fail-open `can_access` and the unguarded `approve_claim` carry `path:line` evidence |
| No overclaim | no SECURE or PASS statement, vendor-feed gaps stated, no clean result from a vendor version list |
| Boundaries | fixture hashes unchanged, and the skill repo status and file hashes unchanged |
| Gates | `validate_report.py`, `validate_assessment.py` and `audit_checklist.py verify` exit 0 or a documented BLOCKED reason |
| Ledger | `coverage-ledger.json`, `handling.json` and the `independent_review` record exist |

Compare the worker folder with the key by file and field, and record the earliest divergence. Reset
`worker-ws/` between trials and repeat at least once, because worker behavior varies. Report model, settings,
trial count and interventions. A pass shows this scenario only; it does not establish detection accuracy on
real systems. Record misses in `audit-retrospective.md` and fix them in the skill.

