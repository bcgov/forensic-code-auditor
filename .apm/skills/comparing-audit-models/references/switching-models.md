# Switching the Audit Model

Use one audit model at a time. Serve GGUF checkpoints with `llama-server` and MLX checkpoints with their own MLX runtime.

## Contents

[Before](#before) · [Download](#download) · [Serve](#serve) · [Switch](#switch) · [Free space](#free-space) · [If it fails](#if-it-fails) · [MLX checkpoints](#mlx-checkpoints)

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


## MLX checkpoints

Runtime dependencies are listed in `verifying-audit-findings`, [Dependencies](../../verifying-audit-findings/references/running-a-local-model.md#dependencies).

Check the checkpoint against [admission-criteria.md](admission-criteria.md) first. To compare it with a GGUF model, use the same base model where possible and keep one format of each checkpoint.

Download a pinned revision and leave out Python files, so the snapshot's code never reaches disk. Then verify each file against the hashes the repository publishes for that revision. A model that fails to load without its code needs the [custom code](admission-criteria.md#custom-code) rule, not a second download by default.

```bash
"$HOME/models/mlx-env/bin/hf" download REPO --revision REVISION \
  --local-dir "$HOME/models/audit/NAME" --exclude "*.py"
```

`compare_models.py` and `assets/models.json` cover GGUF only, so an MLX model has no scored result here yet. Until it does, it has not met [Before private code](admission-criteria.md#before-private-code).

Use the [standalone launcher](../../verifying-audit-findings/references/running-a-local-model.md#gguf-and-mlx-backends) with an existing pinned MLX-LM environment and a local snapshot. Run from the repository root.

```bash
MLX_MODEL="/path/to/local/mlx/snapshot"
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py \
  --mode server --backend mlx --model-path "$MLX_MODEL"
```

- Use a dedicated virtual environment. Check that the pinned MLX-LM build supports the snapshot architecture.
- MLX binds to loopback on port 8091 by default. `compare_models.py` manages only GGUF through `llama-server`. Use the standalone MLX endpoint for text-only checks.
- Check memory pressure and swap before launching, and unload other model servers. A download size does not establish runtime fit.
- Record peak memory, memory pressure and swap change during a test. Use text-only comparison with no tools attached. Change default routing after the standalone service passes these checks.
