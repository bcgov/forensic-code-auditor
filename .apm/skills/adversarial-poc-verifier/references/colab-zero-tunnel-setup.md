# Colab L4 Zero-Tunnel Setup & Inference (Optional Cloud Backend)

Detailed procedure for passing the Data-Classification Gate, provisioning a Colab L4 (24 GB) runtime via `colab-gpu-offload`, serving a 4-bit abliterated coding model strictly on `127.0.0.1`, and capturing strict JSON output.

> **Prerequisites (Colab Backend Only)**: This backend requires (1) a **Google / Gemini account** with Google Colab Pro / CCU access, (2) `colab-mcp` configured in your MCP settings, and (3) `colab-gpu-offload` from `agent-plugins-skills` installed globally via APM. If you have local 24 GB+ GPU or Apple Silicon hardware and want zero cloud/APM dependencies, use [local-gpu-compute.md](local-gpu-compute.md) instead.

## Contents

- [1. Data-Classification Gate (Hard Block)](#1-data-classification-gate-hard-block)
- [2. Colab MCP Connection & Zero-Tunnel Serving](#2-colab-mcp-connection--zero-tunnel-serving)
- [3. Minimal-Slice Inference Cell](#3-minimal-slice-inference-cell)
- [4. Strict JSON Output Schema](#4-strict-json-output-schema)

## 1. Data-Classification Gate (Hard Block)

Before calling any `colab-mcp` tool, verify the target classification in the input manifest or operator prompt:

| Classification | Allowed on Colab? | Action |
|---|---|---|
| `public` | Yes | Proceed after confirming no secrets/tokens in slice |
| `synthetic` | Yes | Proceed (e.g., `assets/synthetic-fixture/`) |
| `sanitized` / `redacted` | Yes | Proceed after verifying identifiers/comments/URLs are scrubbed |
| `internal` / `confidential` / `protected` / `bcgov` | **NO (HARD BLOCK)** | **Refuse execution immediately.** Do not open Colab. |
| Missing / unspecified | **NO (HARD BLOCK)** | **Refuse execution immediately.** Require explicit flag first. |

Never transmit proprietary or internal `bcgov` source code, `.env` files, database dumps, or real hostnames to a personal Google Colab VM.

## 2. Colab MCP Connection & Zero-Tunnel Serving

Follow **`colab-gpu-offload`** (`open_colab_browser_connection`, GPU selection, CUDA preflight, prebuilt `llama-cpp-python[server]` CUDA wheels, and `127.0.0.1` serving via `run_code_cell`) with these `adversarial-poc-verifier` rules:

**Preferred path: headless `google-colab-cli`** via `colab-gpu-offload`'s `colab_infer_cli.py` (no browser tab, no `colab-mcp`). Run it as one slow step at a time, waiting for each and reporting before the next: `allocate` (minutes; waits through HTTP 503) -> `install` -> `serve` -> `query` (positive, then negative control) -> `stop`. Never fire repeated or parallel allocation requests, and never request via CLI while the user is connecting in the browser. See the `google-colab-cli` reference (sections 4–5) in the `colab-gpu-offload` skill.

1. **Select GPU & Model**: Pick a model from [abliterated-model-catalog.md](abliterated-model-catalog.md). Use `vLLM` on every CUDA tier: `L4` (bf16, verified 8.64s/query) preferred, `T4` as fallback with AWQ/GPTQ in `float16`. `llama.cpp` only for GGUF-only models (T4 build ~20 min, 153.9s/query observed). **TPU is not supported** (AWQ/GPTQ/GGUF need CUDA). Verify `.gguf` or `.safetensors` format only (never pickle `.bin`).
2. **Prohibited tunnels**: `ngrok`, `cloudflared`, `localtunnel`, `serveo`, `bore`, or any public URL exposure are strictly banned. Query only `http://127.0.0.1:<port>/v1/chat/completions` inside `run_code_cell`.
3. **Fallback if MCP notebook tools are unavailable**: If your client only sees `open_colab_browser_connection` (see `colab-gpu-offload` troubleshooting for `notifications/tools/list_changed`), either switch to Pattern A in [local-gpu-compute.md](local-gpu-compute.md) or run the `colab-gpu-offload` cells manually in the connected Colab tab after passing the Data-Classification Gate.

## 3. Minimal-Slice Inference Cell

Send **only** the minimal Semgrep/CodeQL finding metadata and the relevant control-flow or PL/SQL slice to `http://127.0.0.1:<port>/v1/chat/completions`. Never upload full repositories.

```python
import json, urllib.request

payload = {
    "model": "local-coder",
    "temperature": 0.0,
    "response_format": {"type": "json_object"},
    "messages": [
        {
            "role": "system",
            "content": (
                "You are a forensic static-analysis reachability verifier. "
                "Analyze ONLY the provided finding and code slice. Return strict JSON "
                "with keys in order: 'step_by_step_execution_trace' (trace conditionals first "
                "to avoid logical shortcuts), 'reachable' (bool), and 'poc_counterexample' "
                "(object matching schema if reachable is True, else null). No prose outside JSON."
            ),
        },
        {
            "role": "user",
            "content": json.dumps({"finding": FINDING_JSON, "code_slice": CODE_SLICE}),
        },
    ],
}

req = urllib.request.Request(
    "http://127.0.0.1:8090/v1/chat/completions",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=300) as resp:
    result = json.loads(resp.read().decode())
print(result["choices"][0]["message"]["content"])
```

## 4. Strict JSON Output Schema

The model must return a single JSON object matching the `forensic-code-auditor` skill's schema-v2 report finding fields (its `report.schema.json` template) plus `poc_counterexample`:

```json
{
  "id": "F-001",
  "operation_id": "OP-001",
  "category": "FAIL-OPEN-AUTH",
  "tags": ["POLICY-EVALUATION-INCONSISTENCY"],
  "severity": "HIGH",
  "evidence_status": "SUSPECTED",
  "verification": "TEST_GENERATED",
  "policy_basis": {
    "class": "requirement_doc",
    "ref": {
      "file": "policy.md",
      "locator": "L1-L10",
      "sha256": "<64-hex-or-placeholder>"
    }
  },
  "location": {
    "file": "vuln_authz_slice.py",
    "locator": "L12-L24",
    "sha256": "<sha256>"
  },
  "proof": [],
  "entry_points": ["approve_transfer"],
  "poc_counterexample": {
    "reachable": true,
    "input_vector": {
      "user_role": null,
      "amount": 5000
    },
    "execution_trace": [
      "approve_transfer(user_role=None, amount=5000)",
      "is_authorized(None) -> None (falsy check bypassed or default allow)",
      "commit_transfer(5000) reached"
    ],
    "preconditions": ["Caller supplies omitted/null role"],
    "expected_invariant_breach": "State-changing commit reached without explicit admin role"
  }
}
```

Valid `category` enums: `FSM-BYPASS`, `TOCTOU-RACE`, `LOST-UPDATE`, `TENANT-LEAK`, `AUTHZ-BYPASS`, `BALANCE-VIOLATION`, `TRANSACTION-DEMARCATION`, `REPLAY-IDEMPOTENCY`, `DUAL-WRITE`, `INPUT-DOMAIN`, `RESOURCE-LEAK`, `ERROR-SWALLOW`, `PERIMETER-BYPASS`, `FAIL-OPEN-AUTH`, `AGENTIC-TOOL-LEAK`.

Note: Model output MUST keep `evidence_status: "SUSPECTED"` and `verification: "TEST_GENERATED"` (or `"NOT_VERIFIED"`). Upgrading to `CONFIRMED` and `DYNAMIC_REPRODUCED` is strictly reserved for the local Podman verification step.
