# Running a Local Model, Step by Step

Start an uncensored model on this computer with `llama-server` (GGUF) or `mlx_lm.server` (MLX), have it check a finding or review a report, then shut it down. Nothing here uses the cloud.

## Contents

[Before](#before) · [1. Start](#1-start-the-model-terminal-1) · [2. Check](#2-check-it-is-ready-terminal-2) · [3. Use](#3-use-it-terminal-2) · [4. Stop](#4-stop-and-clean-up) · [Reading the answer](#reading-the-answer) · [Using an agent](#using-an-agent) · [If it fails](#if-it-fails)

## Before

- `llama-server --version` works, and the model is downloaded and its checksum verified. The `comparing-audit-models` skill covers choosing and downloading.
- **Run one model server at a time.** The llama.cpp and MLX models do not both fit in 48 GB of memory. To switch, stop the running one (`kill $(lsof -tiTCP:8090 -sTCP:LISTEN)` for llama.cpp, `8091` for MLX), then start the other. The launcher refuses to start one while the other listens on its default port. It cannot see a custom `--port` or other hosts such as Ollama, and commands run directly (`llama-server`, `llama-cli`) are not checked.
- Run commands from this skill's folder, except the MLX ones with `--mlx-server`, which run from the repository root. The model path below is an example: use your own. For a split model, give the first part.

## Dependencies

| Lane | Needs | Install |
|---|---|---|
| GGUF | `llama.cpp` (`llama-server`); tested 1.2.0 | `brew install llama.cpp` |
| Codex session | `codex` CLI; tested 0.180.0 | see its own documentation |
| MLX | Apple Silicon, macOS 15 or later, Python 3.12, [`requirements-mlx.txt`](../requirements-mlx.txt) | below |
| Both | `lsof` for the stop commands | ships with macOS |

Create the MLX environment from the skill folder. Ask before installing; it downloads about 1 GB.

```bash
uv venv --python 3.12 ~/models/mlx-env
VIRTUAL_ENV="$HOME/models/mlx-env" uv pip sync requirements-mlx.txt
```

The lock pins versions, including `mlx-lm` at a commit, without file hashes.

## Set your models once

Copy [`assets/.env.example`](../assets/.env.example) to `~/.config/local-audit-model/.env` and fill it in:

```bash
mkdir -p ~/.config/local-audit-model && cp -n .apm/skills/verifying-audit-findings/assets/.env.example ~/.config/local-audit-model/.env
```

Then pick a type and leave `--model-path` out: `--backend gguf` uses `AUDIT_GGUF_MODEL`, `--backend mlx` uses `AUDIT_MLX_MODEL`, and with neither `AUDIT_BACKEND` decides (`gguf` if unset). `server`, `chat` and `review` work with both; `codex` is GGUF only and `--read-only-tools` MLX only. It prints the model it picked. Flags win over the file. The launcher reads only that location, never a `.env` in the current or audited folder, because the file chooses which program runs. Keep secrets out of it. The `*_REPO` and `*_REVISION` lines are your record of where each model came from; the launcher does not read or check them.

## 1. Start the model (terminal 1)

Start one of the two.

**GGUF with `llama-server`** (port 8090, API key):

```bash
KEYDIR="$HOME/.cache/local-audit-model"
mkdir -p "$KEYDIR" && chmod 700 "$KEYDIR"
(umask 077; openssl rand -hex 32 > "$KEYDIR/key")

llama-server \
  --model ~/models/audit/qwen4-cyber/Qwen4-35B-A3B-Cyber-Q4_K_M-00001-of-00002.gguf \
  --host 127.0.0.1 --port 8090 --api-key-file "$KEYDIR/key" \
  --no-webui --offline -c 16384 --parallel 1 --reasoning off
```

Leave this terminal open. The key is in a fixed folder so the second terminal can find it.

- `--parallel 1` handles one request at a time and queues the rest. Without it, requests running together share the `-c` context and can all fail.
- `-c 16384` must hold the prompt **and** the answer.

**MLX with `mlx_lm.server`** (port 8091, no API key), with your own local snapshot:

```bash
MLX_MODEL="/path/to/local/mlx/snapshot"
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py --mode server --backend mlx \
  --model-path "$MLX_MODEL"
```

Set `MLX_MODEL` to any local MLX snapshot. The launcher uses `mlx_lm.server` from the shared environment `~/models/mlx-env`, or from `PATH`; `--mlx-server` overrides it. For a GGUF model, pass its file (first part if split) as `--model-path` to `--mode server`, `codex` or `chat`. Some snapshots need `--mlx-trust-remote-code`, which runs code shipped with the model on your machine. Use it only when `comparing-audit-models`, `references/admission-criteria.md` is met.

## 2. Check it is ready (terminal 2)

```bash
curl -s http://127.0.0.1:8090/health      # {"status":"ok"} when loaded
```

For MLX, there is no separate check: `--mode review` (below) starts the server when none is running, or reuses it.

## 3. Use it (terminal 2)

**Verify one finding with one command (either lane).** State the claim in the prompt.

| Lane | What the model can see | Command |
|---|---|---|
| llama.cpp with Codex | Reads files in the audit folder | `--mode codex --workspace AUDIT_FOLDER --prompt "..."` |
| MLX packet review | Only the packet and `--evidence` lines; no files or tools | `--mode review --backend mlx` (below) |
| MLX chat | With `--read-only-tools`, reads files in one folder | `--mode chat --backend mlx --workspace AUDIT_FOLDER --read-only-tools` ([details](#mlx-chat-that-reads-an-audit-folder)) |

```bash
MLX_MODEL="/path/to/local/mlx/snapshot"
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py --mode review --backend mlx \
  --model-path "$MLX_MODEL" \
  --evidence "AUDIT_FOLDER/source/FILE:START-END" \
  --review-input "AUDIT_FOLDER/verification-tests/review-inputs/F-001.json" \
  --output "AUDIT_FOLDER/model-verification/mlx/F-001.md" \
  --prompt "Claim to verify (F-001): STATE THE CLAIM. Say what these lines cannot show."
```

- A review is refused unless the packet has an `evidence` list with `source` and `content`, or you pass `--evidence` (repeatable). A summary alone cannot be verified.
- The answer starts with `VERDICT: SUPPORTED`, `REFUTED` or `INSUFFICIENT`. The verdict covers only the attached lines and remains `TEST_GENERATED`.
- Literal values assigned to password, secret, token or key names are masked. This is a narrow filter: read the evidence before sending it.
- The saved file ends with a run record: endpoint, served model, settings, prompt and evidence hashes.
- The server stays running. Each review is a new request with no earlier history, so nothing needs clearing or compacting. Codex sessions do grow; the launcher's Codex config sets auto-compaction.

**Interactive MLX chat.** Uses the running MLX server, or starts one, so the model is loaded once and stays loaded. Type `r` to clear the history and `q` to quit:

```bash
MLX_MODEL="/path/to/local/mlx/snapshot"
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py --mode chat --backend mlx \
  --model-path "$MLX_MODEL"
```

### MLX chat that reads an audit folder

The MLX model can list, search and read files in **one folder you choose**, and answer follow-up questions. Run from the repository root:

```bash
MLX_MODEL="/path/to/local/mlx/snapshot"
python3 .apm/skills/verifying-audit-findings/scripts/launch_local_session.py --mode chat --backend mlx \
  --model-path "$MLX_MODEL" \
  --workspace ../security-audits/TARGET --read-only-tools
```

A starting prompt: `Review finding F-001 in report.json. Read only the files it cites. For each claim answer SUPPORTED, REFUTED or INSUFFICIENT with file and line. Say what the source cannot show about the running system.`

Each file operation is printed as `[tool] ...`. Commands attach files yourself, without the model choosing, and work with `--workspace` even without `--read-only-tools`:

| Command | Effect |
|---|---|
| `/ls [dir]` | List a directory |
| `/read FILE [START] [END]` | Attach numbered lines to your next question |
| `/search TEXT [dir]` | Attach literal, case-insensitive matches; quote text with spaces |
| `/files` | Show what was read in this conversation |
| `/clear` (or `r`) | Clear the history without reloading the model |

**What the launcher enforces, whatever the prompt says:** only `list_directory`, `read_file`, `search_files` and `file_info`; no writing, shell or network. Paths must stay inside the folder. Hidden names, common credential file names, links leading outside, hard-linked, special, binary and large files are refused. A call returns at most 200 lines or about 12,000 characters, a question runs at most 12 tool rounds, and the conversation stops at 280,000 characters: about 125,000 tokens for dense text and fewer for prose. Long inputs are slow: on a 48 GB Mac, 155,000 tokens took about 150 seconds with one 4-bit 35B MLX model and left little memory free.

**What it does not guarantee:** secret masking matches only literal assignments to password, secret, token or key names. Other secrets inside readable files (logs, captures, result files) reach the local model and your terminal. Choose the narrowest folder. File contents can still try to steer the model, so check every citation.

Tool calling depends on the model: check that it emits structured calls on synthetic files first; otherwise use `/read` and `/search`. `mlx_lm.server` chooses a tool parser from the model's `tool_parser_type` or its chat template. Some snapshots keep the template only in `tokenizer-compat/`, where the server does not see it; the launcher then passes it as `--chat-template`. Restart a server that was started another way if calls are not parsed.

**Review a saved audit report.** Prints nothing until it finishes, which can take a few minutes:

```bash
python3 scripts/review_report.py --report AUDIT_FOLDER/report.json \
  --api-key-file ~/.cache/local-audit-model/key --local-offline
```

The review is saved in `AUDIT_FOLDER/model-verification/`. The script sends every finding in full, with a summary of scope and without hashes. `--raw-report` sends the whole file, which usually needs a much larger `-c`.

**Check one finding** against its code slice:

```bash
python3 scripts/verify_finding.py --finding finding.json --slice slice.txt \
  --api-key-file ~/.cache/local-audit-model/key --local-offline --output result.json
```

**Find new leads:** see [discovery-runbook.md](discovery-runbook.md).

**GGUF chat and review** use `llama-server`, started if none is running:

```bash
python3 scripts/launch_local_session.py --mode chat --backend gguf
```

Add `--system-prompt-file FILE`, or `--workspace AUDIT_FOLDER` to attach files with `/read` and `/search`. For a review, use the `--mode review` command above with `--backend gguf`.

**Managed launcher (`scripts/launch_local_session.py`, recommended):** Handles the 0600 key, isolated `CODEX_HOME`, `127.0.0.1:8090` `llama-server` (`--flash-attn on -ctk q4_0 -ctv q4_0 -c 131072 --parallel 1`: 128K context by default; omitting `--reasoning off` for `codex`), and health check in one command. `codex` and `review` leave the server they start running for the next call:

```bash
# Single-terminal codex + auto-managed llama-server (128K context; --kv-quant q8_0 --ctx-size 65536 for a more precise 64K cache)
python3 scripts/launch_local_session.py --mode codex --workspace AUDIT_FOLDER

# Or start llama-server alone (128K context)
python3 scripts/launch_local_session.py --mode server

# Or interactive chat
python3 scripts/launch_local_session.py --mode chat --system-prompt-file AUDIT_FOLDER/report-chat-system-prompt.txt
```

### GGUF and MLX backends

The launcher defaults to `--backend auto`. A `.gguf` file (the first shard for a split model) selects `llama-cpp`. A local directory with safetensors weights and an MLX-style `quantization` object in `config.json` selects `mlx`. Pass `--backend mlx` for an unquantized MLX snapshot. Pass `--dry-run` to inspect the generated command.

| Backend | Runtime | Modes | Default listener |
|---|---|---|---|
| `gguf` / `llama-cpp` | `llama-server` | `server`, `codex`, `chat`, `review` | `127.0.0.1:8090` with API key for server modes |
| `mlx` | `mlx_lm.server` in a dedicated Apple Silicon environment | `server`, `review`, `chat` | `127.0.0.1:8091`, unauthenticated |

```bash
python3 scripts/launch_local_session.py --mode server --backend mlx \
  --model-path /path/to/local/mlx/snapshot \
  --mlx-server /path/to/mlx-venv/bin/mlx_lm.server
```

The MLX lane has no context-size setting: `mlx_lm.server` grows its four-bit KV cache with the request, so long inputs cost memory and time.

MLX-LM is an optional external executable. The launcher uses only the Python standard library. Use a separately managed, pinned MLX environment. The local CLI flags were checked against MLX-LM revision `e3ddb0ae8692f87b9be319845b59aba692bbd373`. The launcher supplies four-bit KV caching and single-request concurrency for MLX. GGUF context, KV quantization, GPU-layer, and reasoning flags apply to the llama.cpp paths. MLX uses local weights with Hugging Face Hub offline mode. Add `--mlx-trust-remote-code` only after reviewing the pinned snapshot's custom code.

### Review a report through an existing local host

`review_report.py` uses Chat Completions for both hosts. Pass a scoped JSON
report and select the backend. The preset selects the endpoint and served model
ID. Set `--endpoint` or `--model` to override either independently.

| Preset | Default endpoint | Default model ID |
|---|---|---|
| `llama-cpp` (default) | `http://127.0.0.1:8090/v1/chat/completions` | `qwen4-cyber` |
| `mlx` | `http://127.0.0.1:8091/v1/chat/completions` | `default_model` |

```bash
python3 scripts/review_report.py --backend mlx --review-input scoped-evidence.json --local-offline
python3 scripts/review_report.py --backend llama-cpp --review-input scoped-evidence.json \
  --api-key-file ~/.cache/local-audit-model/key --local-offline
```

Use `--review-input` for pre-scoped JSON with fields such as observations,
contradictory evidence, and missing evidence. It preserves those fields in
the model request. Use `--report` for canonical audit reports when the
review client should compact them. Check the scoped input and its
classification before sending it.

A reasoning model can consume the output budget before returning final content.
Record that attempt as incomplete and raise `--max-tokens` for one bounded
retry if the run budget allows it. For a short MLX evidence check, use
`--mlx-no-thinking` when the served chat template supports it. Record it as a
changed run setting when comparing model configurations.

**Manual two-terminal agentic CLI (`codex` + `llama-server`, opt-in with approval):** If you prefer running the two terminals manually, start `llama-server` in terminal 1 with `--jinja --flash-attn on -ctk q4_0 -ctv q4_0 -c 131072 --parallel 1` (and `-ngl 99` on Apple Silicon) and **omit `--reasoning off`** (`codex` sends `reasoning_effort=low`, which conflicts with `--reasoning off` in Qwen's Jinja template). Then launch `codex` in terminal 2 with `-s workspace-write -a on-request`:

```bash
# Terminal 2 — isolated CODEX_HOME (no ChatGPT auth.json, no -c quoting issues)
CODEX_DIR="$HOME/.cache/local-audit-model/codex-home"
mkdir -p "$CODEX_DIR"
cat > "$CODEX_DIR/config.toml" <<'TOML'
model = "qwen4-cyber"
model_provider = "local_llama"
model_context_window = 131072
model_auto_compact_token_limit = 102236

[model_providers.local_llama]
name = "Local llama-server"
base_url = "http://127.0.0.1:8090/v1"
env_key = "LOCAL_AUDIT_KEY"
requires_openai_auth = false
TOML

CODEX_HOME="$CODEX_DIR" LOCAL_AUDIT_KEY="$(cat "$HOME/.cache/local-audit-model/key")" \
codex -C AUDIT_FOLDER -s workspace-write -a on-request
```

- **Keep prompts narrow**: scope each prompt to **one finding** with exact absolute paths and start a fresh session (`/new`) between findings to stay inside the context window.
- **Launch inside the audit folder (`-C AUDIT_FOLDER`)**: launching `codex` from the skill repo instead of the audit folder causes `-s workspace-write` to block writes to `AUDIT_FOLDER`, triggering `/tmp` copy retries that waste context and cause `context_limit` cutoffs.
- **Sandbox approvals**: `-s workspace-write` blocks loopback network calls and container sockets (such as `podman ps`) until you approve the command; review every command before approving it and never run this mode against production or shared environments.

For an existing report, follow the [result and tracker contract](result-contract.md) and [single-workspace review procedure](updating-audit-reports.md). A model reply is only a hypothesis. A fresh local session does not authorize a disposition or report update.

## 4. Stop and clean up

A server stays loaded, holding its memory, until you stop it, even after Codex or chat exits. Press Ctrl+C in its terminal, or stop a server the launcher left running:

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

A `kill: not enough arguments` message means nothing was listening on that port. Quit `llama-cli` with `/exit`. Other model hosts, such as Ollama, are stopped separately.

[freeing-resources.md](freeing-resources.md) also covers Ollama, containers and leftover files.

For `llama-server`, then remove the key:

```bash
rm ~/.cache/local-audit-model/key
```

## Reading the answer

- Everything the model says is a lead (`TEST_GENERATED`), including its severity ratings. Check each claim against the code.
- Models state guesses as facts. Look for claims the report doesn't support, such as "unauthenticated", attack setups that a table's keys make impossible, invalid negative controls (for example, broken relative paths or `curl /forms/frmservlet` tests that never spawn `frmweb`, falsely declaring a flaw refuted), and brittle verifier assertions (observed: checking `value.startswith("{AES}")` against WebLogic 14c `{AES256}` values and falsely reporting encrypted `boot.properties` as plaintext).
- `STATIC_PROVEN` means proven by reading code. It isn't a demonstration on a running system.
- A `--network=none` container can't reach a running database or server, so it can only test copied or simulated logic. A live demonstration needs a separate, authorized setup: a throwaway copy on an isolated network, with made-up data.

## Using an agent

- An agent such as Claude Code, Codex or Antigravity runs on its maker's cloud model. Whatever code **it** reads leaves this computer, even when the local model does the checking. For code that must stay local, run the commands above yourself.
- Hosted models may block security work partway through. These scripts don't depend on one.
- The local model gets no real keys or internet access. In packet review and with the review scripts it gets text only. Two opt-in exceptions: Codex on llama.cpp runs tools in its sandbox with approvals, and MLX chat with `--read-only-tools` can only list, search and read one selected folder.
- Let one agent edit or test at a time.

## If it fails

| What you see | Cause and fix |
| :--- | :--- |
| `exceeds the available context size` (HTTP 400) | The prompt is too big. Leave out `--raw-report`, send a smaller slice, or raise `-c` if memory allows |
| `Context size has been exceeded` (HTTP 500) | The context filled up while answering, often because requests ran together. Use `--parallel 1` |
| `Compute error` (HTTP 500), with `Insufficient Memory` in terminal 1 | Out of GPU memory, often because a second model is running. `pgrep -fl llama` lists them. Close the other one, then **restart this server**: it doesn't recover by itself |
| `Incomplete: the model reached its output limit` | Raise `--max-tokens` |
| HTTP 401 | The key doesn't match the one the server started with |
| `Connection refused` | The server isn't running, or is on another port |
| Nothing printed for minutes | Normal while it works or waits its turn. Look at terminal 1 |
| `Conflicting thinking settings: enable_thinking=false with reasoning_effort=low` (HTTP 500) | `codex` sends `reasoning_effort=low`, which clashes with `--reasoning off` in Qwen's Jinja template. Restart `llama-server` without `--reasoning off` |
| `Incomplete response returned, reason: context_limit` in `codex` | Prompt + tool outputs filled the context (often from reading full `report.json` or write-retry loops). Use `-c 32768 --parallel 1`, pass `-C AUDIT_FOLDER`, scope one finding per prompt, and run `/new` between findings |
| `Sandbox blocked the write outside the workspace` in `codex` | `codex` was started from another directory (e.g., the skill repo). Restart `codex` with `-C AUDIT_FOLDER` so the audit workspace is writable directly |
| `The 'qwen4-cyber' model is not supported when using Codex with a ChatGPT account` | `codex` loaded `~/.codex/auth.json` (ChatGPT) instead of the local provider. Use `scripts/launch_local_session.py --mode codex --workspace AUDIT_FOLDER` (or an isolated `CODEX_HOME` with `requires_openai_auth = false` in `config.toml`) |
| `heredoc>` after pasting | Pasted spaces broke the command. Press Ctrl+C and use the scripts here |
| `unsupported Responses tool type 'namespace' / 'web_search' skipped` in server log | Benign warning — `codex` advertises OpenAI built-in tools that `llama-server` safely ignores while keeping shell/patch tools active |
| `Not inside a trusted directory and --skip-git-repo-check was not specified` in `codex exec` | External audit folders live outside git repos; pass `--skip-git-repo-check` to `codex exec` |
