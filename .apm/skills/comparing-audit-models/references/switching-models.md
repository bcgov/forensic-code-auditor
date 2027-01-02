# Switching the Audit Model

Use one audit model at a time. Serve GGUF checkpoints with `llama-server` and the Birdlex MLX checkpoint with its own MLX runtime.

## Contents

[Before](#before) · [Download](#download) · [Serve](#serve) · [Switch](#switch) · [Free space](#free-space) · [If it fails](#if-it-fails) · [Birdlex MLX](#birdlex-mlx)

## Before

- `llama.cpp` and the `hf` command: `brew install llama.cpp`, `pip install huggingface_hub`. Ask before installing.
- `llama-server --version`: use a recent build. New architectures need one.
- Run the commands from this skill's folder.
- `DIR` below is what `manage_models.py where` prints.
- Free disk for the file, and free memory for the model with everything else that will be running.
- A published size is a file size, not memory use. Some models keep a lookup table (`paged_gb` in the list) that `llama.cpp` can read from disk. Measure.

`compare_models.py` skips a model whose files exceed 70% of memory. That is a rough guide: a smaller one can still run badly. `--allow-large` tries anyway.

## Download

Ask first, with publisher, size and licence.

```bash
hf download REPO FILE --revision REVISION --local-dir DIR/ID
shasum -a 256 DIR/ID/FILE      # compare with sha256 in assets/models.json
```

Take `REPO`, `REVISION` and every entry in `files` from the list. Keep a split model's parts together. `llama-server` is given the first part.

## Serve

```bash
KEYFILE="$(mktemp -d)/key"; (umask 077; openssl rand -hex 32 > "$KEYFILE")
llama-server --model DIR/ID/FILE --host 127.0.0.1 --port 8090 \
  --api-key-file "$KEYFILE" --no-webui --offline -c 16384
```

Delete the key folder after stopping the server. `compare_models.py` does all this itself, with a temporary key. Serve by hand only for discovery work, and give `verify_finding.py` the same file with `--api-key-file KEYFILE`.

## Switch

Stop the server (Ctrl+C), then serve the next file. Two large models together can exhaust memory.

## Free space

`python3 scripts/manage_models.py remove ID` previews; `--yes` deletes that model's listed files and the download cache in its folder. Other files stay, and it refuses if any part is a link. Copies made by other tools, such as the shared Hugging Face cache, are not touched.

## If it fails

| What you see | Try |
| :--- | :--- |
| Unknown architecture | Update `llama.cpp` |
| Out of memory, or heavy swapping | A smaller quantization, or `-c 8192` |
| Empty answers | The model used its whole output limit thinking: `--reasoning off` |
| `401` | The caller and server use different key files |


## Birdlex MLX

Use `Birdlex/Qwen4-35B-A3B-CyberSec-Agent-v1-MLX-4bit` for the MLX side of the comparison and retain `qwen4-cyber` as the GGUF baseline. The two split files listed for `qwen4-cyber` are both required. Keep one format of the Birdlex checkpoint for this comparison. Its MLX weights use unified memory directly, without the GGUF PLE row-streaming workaround.

Use the [standalone launcher](../../verifying-audit-findings/references/running-a-local-model.md#gguf-and-mlx-backends) with an existing pinned MLX-LM environment and a local snapshot. Run from the repository root.

```bash
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py \
  --mode server --backend mlx --model-path /path/to/pinned/birdlex/snapshot \
  --mlx-server ~/models/audit/birdlex-mlx/.venv/bin/mlx_lm.server
```

- Use the dedicated virtual environment and Hugging Face cache under `~/models/audit/birdlex-mlx/`. Check that the pinned MLX-LM build supports the snapshot architecture. Review model-supplied Python before opting in with `--mlx-trust-remote-code`.
- MLX binds to loopback on port 8091 by default. `compare_models.py` currently manages GGUF through `llama-server`. Use the standalone MLX endpoint for text-only checks.
- On a 48 GB Mac, check memory pressure and swap before launching. Pause heavy workloads you control and unload other model servers when needed. Start with a short synthetic text request and a small output limit. Use a conservative context and quantized KV cache where the runtime supports them. The roughly 34 GB download size does not establish runtime fit.
- Record peak memory, memory pressure and swap change during a test. Check response format and context at the intended settings. Use text-only comparison with no tools attached. Record differences in tool-call formatting only if separately checked with inert schemas. Change default routing after the standalone service passes those checks.
- The publisher ships the DealignAI Community Model License v0.3 and an upstream Apache 2.0 license. The community license permits personal and internal use subject to its terms and restricts hosted inference for third parties. Read both files in the pinned snapshot before deploying.
