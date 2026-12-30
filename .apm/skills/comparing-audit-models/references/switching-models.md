# Switching the Audit Model

One model at a time on `llama-server`. This covers audit models only. It does not change any agent host's live model.

## Contents

[Before](#before) · [Download](#download) · [Serve](#serve) · [Switch](#switch) · [Free space](#free-space) · [If it fails](#if-it-fails)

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
