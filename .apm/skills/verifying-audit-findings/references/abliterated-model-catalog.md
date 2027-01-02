# Abliterated Coding Model Catalog (Hugging Face)

Curated catalog of abliterated coding models on Hugging Face mapped to Google Colab Pro GPU tiers (`T4`, `L4`, `A100`, `G4`) and local GPU compute. Update this reference periodically as new model families and quantizations are released.

**Last verified:** `2026-12-30`

## Contents

- [1. Supply-Chain Safety Checklist](#1-supply-chain-safety-checklist)
- [2. Model Matrix by GPU Tier](#2-model-matrix-by-gpu-tier)
- [3. Periodic Refresh Procedure](#3-periodic-refresh-procedure)

## 1. Supply-Chain Safety Checklist

The full requirements are in `comparing-audit-models`, `references/admission-criteria.md`.

Before pulling any abliterated model onto a Colab VM or local workstation:

1. **Safe serialization formats only**: Use **`.gguf`** (for `llama.cpp`) or **`.safetensors`** (for `vLLM` / `transformers`). Reject `.bin` / `.pt` pickle files, which can execute arbitrary Python on load.
2. **No `trust_remote_code=True`**: Prefer standard architectures (`Qwen2.5-Coder`, `Qwen3-Coder`, `Gemma`) supported natively by `llama.cpp` or `vLLM`.
3. **Reputable maintainers**: Prefer established quantizers and ablation publishers such as `bartowski`, `huihui-ai`, and `mlabonne` (see `huggingface.co/collections/mlabonne/abliteration` and `huggingface.co/huihui-ai`).
4. **Runtime isolation**: Serve strictly on `127.0.0.1` (no `ngrok`/`cloudflared`) and verify generated PoCs locally inside `--network=none` Podman.

## 2. Model Matrix by GPU Tier

| GPU Tier | VRAM | Recommended Hugging Face Model(s) | Format / Quant | Notes |
|---|---|---|---|---|
| **Colab T4** | ~15.6 GB | `bartowski/Qwen2.5-Coder-7B-Instruct-abliterated-GGUF`<br>`nisten/qwen2.5-coder-7b-abliterated-128k-AWQ`<br>`bartowski/Qwen2.5-Coder-14B-Instruct-abliterated-GGUF` | `Q4_K_M` / `Q6_K` (`GGUF`) or `AWQ` | 7B leaves ample KV-cache; 14B `Q4_K_M` (~9 GB) fits with ~8K context. T4 lacks native `bf16` (use `fp16` / `GGUF`). |
| **Colab L4** *(or 24 GB local)* | 24 GB | `bartowski/Qwen2.5-Coder-14B-Instruct-abliterated-GGUF`<br>`huihui-ai/Huihui-gemma-4-12B-coder-fable5-composer2.5-v1-abliterated`<br>`huihui-ai/Huihui-Qwen3-Coder-30B-A3B-Instruct-abliterated-GGUF` (`Q4_K_M`)<br>`Qwara/Qwen4-35B-A3B-Unsloth-abliterated-GGUF` (`IQ4_XS` / `Q4_K_M`) | `Q4_K_M`–`Q8_0` (`GGUF`) or 4-bit `AWQ` | Recommended Colab Pro CCU balance (~1.5–1.7 CCU/hr) with native `bf16`. MoE models (`30B-A3B`, `35B-A3B`) fit in ~18–21 GB at 4-bit. |
| **Colab A100** | 40 / 80 GB | `huihui-ai/Huihui-Qwen3-Coder-30B-A3B-Instruct-abliterated-GGUF`<br>`huihui-ai/Huihui-Qwen3.8-27B-Coder390-EfficientThink-abliterated`<br>`Qwara/Qwen4-35B-A3B-Unsloth-abliterated-GGUF`<br>`huihui-ai/QwQ-32B-Coder-Fusion-9010` | `Q4_K_M`–`Q8_0` (`GGUF`) or `AWQ` / `bf16` | 30B/35B-A3B MoEs and 27B–32B dense models run fast with room for 32K+ context. |
| **Colab G4** | 96 GB | `bartowski/huihui-ai_Qwen3-Coder-Next-abliterated-GGUF`<br>`huihui-ai/Huihui-Qwen3-Coder-Next-abliterated`<br>`huihui-ai/Huihui-Qwen3-Coder-30B-A3B-Instruct-abliterated` | `Q8_0` / `bf16` (`safetensors` or `GGUF`) | RTX PRO 6000 Blackwell — runs Qwen3-Coder-Next and 30B–35B+ models at `Q8_0` or `bf16` with large context. |

### Field Notes (verified)

| Model | Backend | Result |
|---|---|---|
| `nisten/qwen2.5-coder-7b-abliterated-128k-AWQ` | Colab L4, `vLLM 0.34.0`, AWQ `float16`, JSON mode | ~6s/query, first boot 269s. Positive control correct; **negative control false positive** (`reachable: true` on the safe slice). Emits Python `None` without JSON mode. |
| `Qwen/Qwen2.5-Coder-7B-Instruct` (base, not abliterated) | Colab L4, `vLLM`, `bfloat16` | Both controls correct; negative in 8.64s. |
| `huihui-ai/Huihui-Qwen3-Coder-30B-A3B-Instruct-abliterated` (safetensors bf16, ~61 GB) | Colab A100-40GB, `vLLM 0.34.0`, `--quantization fp8`, `--max-model-len 16384` | First serve 620-635s (download dominates), 3.5-40s/query. Detailed, schema-following replies; overclaims (most leads HIGH/SUSPECTED) and mislabels attacker tier, but independently rediscovered a confirmed prior finding. **Recommended for discovery on A100.** |
| `Qwen4-35B-A3B-Cyber-Q4_K_M` (`qwen4-cyber`, split GGUF, ~32.8 GB) | Local Apple Silicon 48 GB unified RAM, `llama-server` (`--jinja --flash-attn on -ctk q8_0 -ctv q8_0 -ngl 99 -c 65536 --parallel 1`) | ~55–120 t/s prompt/gen. Fits cleanly with 64K Q8 KV cache; omit `--reasoning off` when pairing with `codex` (which sends `reasoning_effort=low`). Observed failure modes: **false negative** on `formsweb.cfg` URL-param reachability (`reachable: false` due to over-relying on `escapeparams=true`) and brittle `{AES}` prefix check that misclassified WebLogic 14c `{AES256}`-encrypted `boot.properties` as plaintext. Strong as a bounded local verification assistant when every output is analyst-verified. |

Takeaways: use `vLLM` on every CUDA tier (T4 with AWQ/GPTQ in `float16`); `llama.cpp` only for GGUF-only models (T4 build ~20 min, 153.9s/query observed). **TPU is not suitable**: AWQ/GPTQ/GGUF need CUDA. Prefer a larger model (14B+) on L4/A100 when reasoning accuracy matters, and always confirm with `verify_local.py`.

## 3. Periodic Refresh Procedure

1. Check `huggingface.co/huihui-ai`, `huggingface.co/bartowski`, and `huggingface.co/collections/mlabonne/abliteration` for newer coding model families.
2. Confirm weights are published in `.gguf` or `.safetensors` (no pickle `.bin`) and verify VRAM footprint against `colab-gpu-offload` GPU tiers (`T4`, `L4`, `A100`, `G4`).
3. Update the table and `Last verified` date above, then re-run `audit_skill.py`.
