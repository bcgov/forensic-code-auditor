---
name: verifying-audit-findings
description: >-
  Plans bounded verification tests from forensic-code-auditor reports, runs
  independent local or Colab L4 verification with 4-bit abliterated coding
  models on 127.0.0.1, executes deterministic local Podman or authorized loopback
  checks, and emits analyst-approved reconciliation updates for report.json and
  consolidated HTML assessments. Use when verifying audit findings, triaging
  Semgrep/CodeQL slices, reviewing saved report.json deliverables, or updating
  reports after local verification; never transmit proprietary or internal bcgov
  code to Colab. Not for initial code audits (use forensic-code-auditor) or
  model benchmarking (use comparing-audit-models).
argument-hint: "[plan|local-gpu|colab-infer|verify-local|review|reconcile|e2e-test]"
---

# Verifying Audit Findings (`verifying-audit-findings`)

Verifies static-analysis findings by running 4-bit quantized abliterated coding models on either **local/private GPU compute** (no cloud account or external skills required) or **Google Colab L4** (optional cloud backend via `colab-gpu-offload`), then verifying generated counterexamples deterministically in an isolated local Podman harness.

## Contents

- [Constraints](#constraints) • [Execution Backends](#execution-backends) • [Quick start](#quick-start) • [Workflow](#workflow) • [Output Contract](#output-contract) • [Verification](#verification) • [References](#references)

## Constraints

1. **Data-Classification Gate (Hard Block for Cloud)**: Refuse Colab/cloud execution unless the target is explicitly flagged as `public`, `synthetic`, or `sanitized`. **NEVER** transmit proprietary, confidential, or internal `bcgov` source code to a personal Colab VM. Missing or ambiguous classification = immediate abort for cloud backends.
2. **Zero-Tunnel Architecture**: Serve the 4-bit model (`llama.cpp` or `vLLM`) strictly bound to `127.0.0.1`. **Explicitly ban** `ngrok`, `cloudflared`, `localtunnel`, or any public tunnel URL.
3. **Minimal Slice Only**: Transmit only the minimal Semgrep/CodeQL finding and relevant control-flow or PL/SQL slice—never whole repositories, configs, or credentials.
4. **No LLM Authority**: Model output is `TEST_GENERATED` / `SUSPECTED` until reproduced deterministically in an isolated local Podman harness (`--network=none`).
5. **Immediate Cloud Teardown**: When using Colab, disconnect and delete the runtime immediately after collecting the JSON output.

## Review or resume a saved report

Use the [result and tracker contract](references/result-contract.md). Finalize structured records with `scripts/verification_result.py`. JSON takes precedence over its rendered view. Existing Markdown-only results remain valid. Refresh `task-tracker.json` and README with `scripts/plan_verification_tests.py --output-dir WORKSPACE/verification-tests --refresh-status`.

For report updates, start with the existing workspace and [review checklist](references/updating-audit-reports.md). No inference backend is needed. Keep the original report intact. A model claim cannot authorize confirmation and one blocked input cannot justify refutation. Only the analyst can approve a disposition. If no decision is approved, stop. If evidence changed, preserve the prior decision and obtain a new review before retrying. Never refresh a digest while carrying approval forward.

## Execution Backends

- **Pattern A / C — Local or Private GPU** ([local-gpu-compute.md](references/local-gpu-compute.md)): Runs `llama.cpp` or `vLLM` on local workstation GPU / Apple Silicon (or SSH-forwarded private GPU). Requires **no** `agent-plugins-skills` APM install, **no** `colab-mcp`, and **no** Google/Gemini account.
- **Pattern B — Google Colab L4** ([colab-zero-tunnel-setup.md](references/colab-zero-tunnel-setup.md)): Optional cloud backend for users with a **Google/Gemini account** (Colab Pro / CCU) and `agent-plugins-skills` (`colab-gpu-offload`) installed globally via APM. Preferred: headless `google-colab-cli` step runner (`allocate` -> `install` -> `serve` -> `query` -> `stop`, one slow step at a time; GPU allocation takes minutes). `colab-mcp`/browser is the fallback.

## Quick start

1. Pick backend: **Local GPU** (offline) or **Colab L4** (verify `classification: public | synthetic | sanitized` first).
2. Start `vLLM` (preferred) or `llama-server` on `127.0.0.1:8090` (locally or inside the Colab L4 kernel via `colab-gpu-offload`).
3. Submit the minimal finding + slice via `scripts/verify_finding.py` (enforces the Data-Classification Gate and queries `http://127.0.0.1:8090/v1/chat/completions`), disconnect Colab if used, and run `verify_local.py` inside `--network=none` Podman.

**Local model on this computer (one-command launcher, report review, and closed-loop verification):** use `scripts/launch_local_session.py`, `scripts/review_report.py`, `scripts/plan_verification_tests.py`, and `scripts/apply_verification_results.py` — see [running-a-local-model.md](references/running-a-local-model.md).

**One model server at a time:** the llama.cpp (port 8090) and MLX (port 8091) models do not both fit in 48 GB. Stop one before starting the other; `launch_local_session.py` refuses otherwise. To compare models, finish all runs on one, stop it, then run the other.

**Stop a server and free its memory:**

llama.cpp:

```bash
kill $(lsof -tiTCP:8090 -sTCP:LISTEN)
```

MLX:

```bash
kill $(lsof -tiTCP:8091 -sTCP:LISTEN)
```

Check (no output means both are stopped):

```bash
lsof -nP -iTCP:8090 -iTCP:8091 -sTCP:LISTEN
```

See [freeing-resources.md](references/freeing-resources.md) for other model hosts and containers.

**Current models** come from `~/.config/local-audit-model/.env` (template: [assets/.env.example](assets/.env.example)); `--model-path` overrides it.

**Which models:** any model used here meets `comparing-audit-models`, `references/admission-criteria.md`; until it has passed the test cases, give it synthetic files only.

**MLX chat with file access:** `--mode chat --backend mlx --workspace AUDIT_FOLDER --read-only-tools` lets the MLX model list, search and read that one folder and take follow-up questions. This is the only tool access for MLX: read-only, enforced by the launcher. Packet review stays text-only. See [the reference](references/running-a-local-model.md#mlx-chat-that-reads-an-audit-folder).

**Verifying one finding locally:** use [one command per lane](references/running-a-local-model.md#3-use-it-terminal-2): `--mode codex --prompt` (llama.cpp, reads the audit files) or `--mode review --backend mlx --evidence FILE:START-END` (sees only what is sent). Name the claim in the prompt and send the cited lines; a summary-only packet is refused. The server stays running between calls.

**Starting a local server:** [step 1](references/running-a-local-model.md#1-start-the-model-terminal-1) covers both `llama-server` (GGUF) and `mlx_lm.server` (MLX). On Apple Silicon use `launch_local_session.py --mode server --backend mlx` with a local snapshot and an external, pinned `mlx_lm.server` executable. See [GGUF and MLX backends](references/running-a-local-model.md#gguf-and-mlx-backends) for mode and runtime requirements.

## Workflow

1. **Backend & Data-Classification Gate**: Select Local/Private GPU or Colab L4. If Colab L4, enforce `classification: public | synthetic | sanitized` (abort on `internal`/`confidential`/`bcgov`/unset) and confirm `colab-gpu-offload` + Google/Gemini Colab access.
2. **Inference Setup**: Launch `llama.cpp` or `vLLM` on `127.0.0.1` ([local-gpu-compute.md](references/local-gpu-compute.md) or [colab-zero-tunnel-setup.md](references/colab-zero-tunnel-setup.md)).
3. **Minimal-Slice Inference**: Query `http://127.0.0.1:<port>/v1/chat/completions` with the Semgrep/CodeQL finding + slice and capture strict JSON. For a server with a key, add `--api-key-file`. To choose a model, use the `comparing-audit-models` skill.
4. **Cloud Teardown (Colab only)**: Immediately run `colab_infer_cli.py stop` (confirms 0 sessions) or, in the browser, `Runtime -> Disconnect and delete runtime`.
5. **Model verdicts are hypotheses**: Request JSON mode (`response_format: json_object`) and never accept `reachable` on the model's word; abliterated 7B models produced a verified false positive on the negative control ([synthetic-e2e-test.md](references/synthetic-e2e-test.md)).
6. **Local observations**. Keep [harness outcomes](references/local-podman-verification.md#3-local-attempt-outcomes) separate from finding dispositions. A model claim or one blocked candidate cannot close a finding. Preserve the original evidence for analyst review.

## Output Contract

The model returns `step_by_step_execution_trace`, boolean `reachable` and nullable `poc_counterexample`. Keep this response separate from report findings. Follow the [responsibility checklist and evidence contract](../forensic-code-auditor/references/verification-contract.md) for analyst review. Route every new lead back to the auditor’s ledger with its disposition and deciding path and line.

## Verification

Run the safe synthetic fixture loop (`assets/synthetic-fixture/vuln_authz_slice.py`) following [synthetic-e2e-test.md](references/synthetic-e2e-test.md) to validate the gate, inference, teardown, and local Podman verdict.

## References

- [references/discovery-runbook.md](references/discovery-runbook.md) — Find leads with persona styles (`attacker`, `reviewer`, `forensic`), batch timing, idle reclaim and hang handling.

- [abliterated-model-catalog.md](references/abliterated-model-catalog.md) — Curated Hugging Face abliterated coding models by GPU tier (`T4`, `L4`, `A100`, `G4`) and supply-chain safety checklist.
- [running-a-local-model.md](references/running-a-local-model.md) — Start, use and stop a local uncensored model with `llama-server`; reading its answers; errors and fixes.
- [freeing-resources.md](references/freeing-resources.md) — Stop model servers, other model hosts and containers, and confirm memory is free.
- [updating-audit-reports.md](references/updating-audit-reports.md) — Reconcile analyst-approved verification results back into `forensic-code-auditor` `report.json`, single-workspace `assessment.html`, and consolidated multi-round HTML rollups.
- [local-gpu-compute.md](references/local-gpu-compute.md) — Local GPU / Apple Silicon and private SSH-forwarded GPU patterns (no `agent-plugins-skills` or Google/Gemini account required).
- [colab-zero-tunnel-setup.md](references/colab-zero-tunnel-setup.md) — Optional Google Colab L4 backend (`colab-gpu-offload`, Google/Gemini account, `colab-mcp`, `127.0.0.1` serving, and strict JSON schema).
- [local-podman-verification.md](references/local-podman-verification.md) — Isolated Podman verification harness, verdict mapping, and runtime teardown checklist.
- [synthetic-e2e-test.md](references/synthetic-e2e-test.md) — Safe end-to-end test procedure using the intentional synthetic `FAIL-OPEN-AUTH` fixture.
