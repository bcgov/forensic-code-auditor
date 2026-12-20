# Local & Private GPU Compute Backends

Zero-cloud patterns for running 4-bit quantized abliterated coding models on local workstation hardware or private on-premises GPUs—requiring **no** `agent-plugins-skills` APM install, **no** `colab-gpu-offload`, and **no** Google/Gemini account.

## Contents

- [1. When to Use Local Compute vs. Colab](#1-when-to-use-local-compute-vs-colab)
- [2. Local Workstation GPU / Apple Silicon (Pattern A)](#2-local-workstation-gpu--apple-silicon-pattern-a)
- [3. Private On-Prem / VPC GPU via Local Forward (Pattern C)](#3-private-on-prem--vpc-gpu-via-local-forward-pattern-c)
- [4. Unified Inference Call (127.0.0.1)](#4-unified-inference-call-127001)

## 1. When to Use Local Compute vs. Colab

| Backend Pattern | Hardware / Account Requirements | External Dependencies | Data-Classification Gate |
|---|---|---|---|
| **Pattern A: Local GPU / Apple Silicon** | 24 GB+ VRAM GPU (e.g., RTX 3090/4090/5090) or 32 GB+ Unified Memory Mac | `llama.cpp` or `vLLM` locally | Offline/local only (no code leaves machine) |
| **Pattern B: Google Colab L4** | Google/Gemini account + Colab Pro (CCU) | `agent-plugins-skills` (`colab-gpu-offload`) + `colab-mcp` | **HARD BLOCK**: `public`, `synthetic`, `sanitized` only |
| **Pattern C: Private On-Prem / VPC GPU** | Private GPU host reachable over SSH/VPN | `ssh -L` + remote `llama-server` / `vLLM` | Governed by target org boundary; no public tunnels |

## 2. Local Workstation GPU / Apple Silicon (Pattern A)

Serve a 4-bit quantized coding model (14B–32B Qwen-Coder abliterated GGUF Q4_K_M or AWQ) bound strictly to `127.0.0.1`:

- **`llama.cpp` (CUDA / Metal)**:

```bash
llama-server \
  -m ./models/qwen2.5-coder-14b-instruct-abliterated-q4_k_m.gguf \
  --host 127.0.0.1 \
  --port 8080 \
  -ngl 99 \
  -c 8192
```

- **`vLLM` (Linux CUDA)**:

```bash
python3 -m vllm.entrypoints.openai.api_server \
  --model <local-path-or-hf-id> \
  --quantization awq \
  --host 127.0.0.1 \
  --port 8000 \
  --max-model-len 8192
```

## 3. Private On-Prem / VPC GPU via Local Forward (Pattern C)

If the model runs on an authorized private GPU server, bind it on `127.0.0.1` on the server and forward locally over SSH (no `ngrok`/`cloudflared`):

```bash
ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 gpu-workstation.internal
```

## 4. Unified Inference Call (127.0.0.1)

Regardless of whether Pattern A, B, or C serves the endpoint, submit only the minimal Semgrep/CodeQL finding and code slice to `http://127.0.0.1:8080/v1/chat/completions` using the strict JSON schema in [colab-zero-tunnel-setup.md](colab-zero-tunnel-setup.md#4-strict-json-output-schema), then verify deterministically with [local-podman-verification.md](local-podman-verification.md).
