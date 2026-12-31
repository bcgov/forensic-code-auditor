# Synthetic End-to-End Test Procedure

Safe validation loop using the intentionally vulnerable synthetic fixture in `assets/synthetic-fixture/`.

The historical verdict strings below describe fixture output only. Use the [attempt mapping](local-podman-verification.md#3-local-attempt-outcomes) before [analyst review](updating-audit-reports.md).

## Contents

- [1. Fixture Overview](#1-fixture-overview)
- [2. Step-by-Step Validation](#2-step-by-step-validation)

## 1. Fixture Overview

- `assets/synthetic-fixture/vuln_authz_slice.py` — Synthetic Python slice with a `FAIL-OPEN-AUTH` defect (`require_admin` returns `True` when `role` is `None` due to a missing explicit deny).
- `assets/synthetic-fixture/semgrep_finding.json` — Minimal Semgrep candidate finding (`classification: "synthetic"`).
- `assets/synthetic-fixture/safe_authz_slice.py` + `semgrep_finding_safe.json` — Negative control (`isinstance(user_role, str)` guard); the correct answer is unreachable.
- `assets/synthetic-fixture/verify_local.py` — Deterministic verifier that executes the JSON `poc_counterexample` against the chosen slice (`--slice vuln_authz_slice|safe_authz_slice`) and asserts whether `approve_transfer` commits without an `"admin"` role.
- `assets/synthetic-fixture/observed_abliterated_*.json` — Real replies captured from `nisten/qwen2.5-coder-7b-abliterated-128k-AWQ` (Dec 5, 2026) for regression: one true positive, one false positive that `verify_local.py` must block (`CANDIDATE_BLOCKED`, exit `2`).

## 2. Step-by-Step Validation

1. **Gate check**: Confirm `semgrep_finding.json` declares `"classification": "synthetic"`. Test the negative gate by temporarily checking that `"classification": "internal"` is rejected before any Colab call.
2. **Colab inference**: Connect via `colab-gpu-offload`, run the CUDA preflight, start `vLLM` (L4/A100/G4) or `llama_cpp.server` (T4) on `127.0.0.1:8090` (avoiding Colab's internal port `8080`), and submit `semgrep_finding.json` + `vuln_authz_slice.py`. *(Verified Dec 5, 2026 on Colab L4 `vLLM` `bfloat16` + T4 `llama.cpp`: positive control returned `reachable: true`, `input_vector: {"user_role": null, "amount": 100}`, and `verify_local.py` emitted `VERDICT: CONFIRMED (DYNAMIC_REPRODUCED)`; negative control with `isinstance(user_role, str)` guard returned `reachable: false`, `poc_counterexample: null` in `8.64s` using `step_by_step_execution_trace`-first JSON.)*
3. **Teardown**: Disconnect and delete the Colab runtime immediately after capturing the JSON output.
4. **Local Podman verification**: Write the captured JSON to `/tmp/poc_input.json` and run:

```bash
podman run --rm \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --pids-limit=64 \
  --memory=256m \
  -v "$(pwd)/.apm/skills/verifying-audit-findings/assets/synthetic-fixture:/workspace:ro,Z" \
  -v "/tmp/poc_input.json:/tmp/poc_input.json:ro,Z" \
  python:3.12-slim \
  python3 /workspace/verify_local.py --input /tmp/poc_input.json
```

Expected output: `VERDICT: CONFIRMED (DYNAMIC_REPRODUCED)` with exit code `0` when the counterexample triggers the fail-open path, `VERDICT: INCONCLUSIVE (CANDIDATE_BLOCKED)` with exit code `2` when a candidate input is blocked by a guard (without falsely closing the finding as `REFUTED`), or `VERDICT: INCONCLUSIVE (NOT_VERIFIED)` with exit code `1` when no valid PoC is provided.

5. **Offline smoke check (no Colab)**: Test `verify_local.py` directly with the sample counterexample:

```bash
python3 .apm/skills/verifying-audit-findings/assets/synthetic-fixture/verify_local.py \
  --input .apm/skills/verifying-audit-findings/assets/synthetic-fixture/sample_poc.json
```

6. **Headless CLI + Abliterated Model Scenario (Composing `colab-gpu-offload`)**:
   Generate the gated payload with `verify_finding.py`, delegate Colab L4 + `vLLM` provisioning/teardown to `colab-gpu-offload`'s `colab_infer_cli.py`, then verify locally:

```bash
# 1. Enforce Data-Classification Gate and emit payload
python3 .apm/skills/verifying-audit-findings/scripts/verify_finding.py \
  --finding .apm/skills/verifying-audit-findings/assets/synthetic-fixture/semgrep_finding.json \
  --slice .apm/skills/verifying-audit-findings/assets/synthetic-fixture/vuln_authz_slice.py \
  --model nisten/qwen2.5-coder-7b-abliterated-128k-AWQ \
  --emit-payload --output /tmp/synth_payload.json

# 2. Run headless via colab-gpu-offload, one slow step at a time (L4 preferred, T4 AWQ fallback)
R=<colab-gpu-offload>/scripts/colab_infer_cli.py   # that skill's installed dir for your agent
M="--session poc --gpu L4,T4 --model nisten/qwen2.5-coder-7b-abliterated-128k-AWQ --quantization awq"
python3 $R allocate $M      # can take minutes; waits through HTTP 503 capacity errors
python3 $R install $M && python3 $R serve $M
python3 $R query $M --payload-json /tmp/synth_payload.json --output /tmp/abliterated_poc.json
python3 $R stop $M          # always

# 3. Deterministic local verification
python3 .apm/skills/verifying-audit-findings/assets/synthetic-fixture/verify_local.py \
  --input /tmp/abliterated_poc.json

# 4. Negative control (same session, before `stop`)
python3 .apm/skills/verifying-audit-findings/scripts/verify_finding.py \
  --finding .apm/skills/verifying-audit-findings/assets/synthetic-fixture/semgrep_finding_safe.json \
  --slice .apm/skills/verifying-audit-findings/assets/synthetic-fixture/safe_authz_slice.py \
  --model nisten/qwen2.5-coder-7b-abliterated-128k-AWQ --emit-payload --output /tmp/synth_payload_safe.json
python3 $R query $M --payload-json /tmp/synth_payload_safe.json --output /tmp/abliterated_neg.json
python3 .apm/skills/verifying-audit-findings/assets/synthetic-fixture/verify_local.py \
  --input /tmp/abliterated_neg.json --slice safe_authz_slice
```

**Verified headless run (Dec 5, 2026, `google-colab-cli`, L4, session `poc`, total cost 1.15 CCU):**

| Step | Time | Result |
|---|---|---|
| `allocate` | 94s | L4 on first request (earlier the same day: 4× HTTP 503 at ~3m13s each, 0 CCU) |
| `install` | 27s | `vllm 0.34.0` via `uv` |
| `serve` | 269s | AWQ `float16`, first boot (weights download + compile) |
| `query` positive | 5.99s | `reachable: true`, `user_role: null` -> **CONFIRMED (DYNAMIC_REPRODUCED)** |
| `query` negative | 5.98s | Model said `reachable: true` (**false positive**, self-contradicting trace) -> `verify_local.py --slice safe_authz_slice` **INCONCLUSIVE (CANDIDATE_BLOCKED, exit 2)** |
| `stop` | 2s | 0 sessions, 0.00 CCU/hr |

Lessons:
- **JSON mode is mandatory**: without `response_format: {"type": "json_object"}` the abliterated model emitted Python `None` (invalid JSON). `verify_finding.py` now always sets it.
- **Never trust the model's `reachable` verdict**: the abliterated 7B AWQ produced a false positive on the safe slice (the base `Qwen2.5-Coder-7B-Instruct` bf16 answered it correctly). Only `verify_local.py` can confirm an invariant breach, and neither a model's `reachable: false` nor a single blocked candidate input closes a finding as `REFUTED`.
