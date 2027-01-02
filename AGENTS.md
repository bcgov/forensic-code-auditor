# Project instructions: Forensic Code Auditor

Standalone forensic code logic and invariant auditing skill distributed through APM.

## Navigation

- [Architecture](ARCHITECTURE.md)
- [Installation and migration](INSTALL.md)
- [Canonical skill source](.apm/skills/forensic-code-auditor/SKILL.md)
- [Configuring security pipelines skill](.apm/skills/configuring-security-pipelines/SKILL.md)
- [Verifying audit findings skill](.apm/skills/verifying-audit-findings/SKILL.md)
- [Audit model comparison skill](.apm/skills/comparing-audit-models/SKILL.md)
- [Running local GGUF and MLX models](.apm/skills/verifying-audit-findings/references/running-a-local-model.md)
- [Tests and limits](.apm/skills/forensic-code-auditor/references/testing.md)

## Invariants

1. Treat software as deterministic state machines bounded by physical, resource and informational limits.
2. Vendor claims, compliance badges and passing scans are not proof of safety. Platform specifications
   and DBMS manuals may establish mechanical semantics.
3. Separate evidence status, verification state, impact severity and assurance coverage. Cite invariant
   sources; independently source intended business policy rather than trusting code/current rows/tests.
4. Preserve Step 0 plus the seven-step forensic method. Discover surfaces before conditional routing;
   record missing entry paths and complete or explicitly leave unresolved all operation contract items.
5. Reproductions use explicitly authorized disposable local environments and synthetic data only.
6. Edit `.apm/skills/forensic-code-auditor/`, `.apm/skills/configuring-security-pipelines/`, `.apm/skills/verifying-audit-findings/` or `.apm/skills/comparing-audit-models/`, never installed `.agents`, `.claude` or other harness copies.
   Never transmit proprietary or internal `bcgov` source code to personal Colab VMs; `verifying-audit-findings` is strictly gated to `public`, `synthetic`, or `sanitized` slices.
   `comparing-audit-models` uses only its own synthetic code; its results and any machine details stay in ignored `temp/`.
   It calls the verifier skill's two scripts, so a change to their options or output must keep its tests passing.
   Local models run on loopback, one server at a time (GGUF on `llama-server`, MLX on `mlx_lm.server`).
   A model sees private code only after it meets `comparing-audit-models/references/admission-criteria.md`.
   Do not widen a model's tool access (today: Codex in its sandbox, and MLX read-only tools) without owner approval.
   Model choices live in `~/.config/local-audit-model/.env`; do not edit it without approval.
7. Keep target checkouts in ignored `repos/`; private findings, local state and evidence belong in ignored
   `temp/` or `evidence/`. Runtime downloads, installed tools and private recovery bundles are not public assets.
8. Crow and Raven may be optional local tools/targets; do not add them as package dependencies.
9. Personas in `.apm/skills/forensic-code-auditor/agents/` are optional per engagement; the analyst's adjudication is
   the only required step. Record every model or persona lead in the lead ledger with its disposition and deciding
   `path:line`; never drop or soften a lead because it is severe or sensitive.
10. Do not claim a tool compiled, a test executed or detection improved without actual recorded results.
11. Pro login first: do planning, editing and all heavy lifting in the normal subscription session. Never
    export `ANTHROPIC_API_KEY` or run `cvp` in an agent shell. Use the Cyber Verification Program (CVP) API key
    only for scoped Defense Access jobs through `setting-up-cyber-verification`'s `headless` command (capped,
    read-only, output in ignored `evidence/`). API-key runs are pay-per-token: never raise caps, add tools,
    use `--allow-over-cap` or chain unattended runs without an explicit human instruction, and remind the
    user to check workspace spend after each run. Keys and account IDs never go in tracked files.

## Global APM hooks and upstream repairs

Universal agent tooling is installed globally through APM. A hook failure in this repository may
originate from an upstream package rather than the forensic auditor. Inspect `~/.apm/apm.yml`,
`~/.apm/apm.lock.yaml` and `~/.codex/hooks.json` to identify the owning package and deployed script.
The `agent-agentic-os` package owns the metrics and turn-evolution Stop hooks;
`agent-orchestration` owns the loop-closure Stop hook. Check for duplicate registrations.

Repair these packages in `../agent-plugins-skills/plugins/<package>/.apm/hooks/`, never in deployed
`~/.codex/hooks/`, skill copies or plugin caches. Use a feature branch, reproduce the protocol failure
with disposable local fixtures, run the relevant tests, and submit the fix through a GitHub PR when
authorized. Codex Stop-hook stdout must conform to its JSON protocol; keep diagnostics on stderr.
Preserve guard decisions and distinguish empty output from malformed non-empty output in tests.

After the user merges the PR, verify its merged state, return the source checkout to `main`, pull
`origin main` without discarding local work, and remove the merged feature branch/worktree. Reinstall
the affected package globally through the APM workflow, previewing changes and backing up global
install state first. Verify deployed code and hook output; do not claim a fix is active before reinstall.

## Commands

Run from the skill source directory:

```bash
python3 -m pip install -r requirements-tests.txt
python3 -m unittest discover -s tests -v
python3 scripts/demo_authorization.py --output /tmp/forensic-auditor-demo
python3 scripts/validate_report.py /tmp/forensic-auditor-demo/report.json --evidence-root /tmp/forensic-auditor-demo
semgrep --test references/rules/semgrep
python3 scripts/test_codeql.py
```

CodeQL harness exit 77 means NOT RUN, not success. Schema v2 requires artifact-aware validation; v1 is legacy structural validation. Preserve existing valid fixtures and record scanner
false positives. Use the isolated consumer packaging workflow in [INSTALL.md](INSTALL.md); packing the dependency-free
source root does not include its authored source. Root `apm.lock.yaml` is local development state and ignored.
