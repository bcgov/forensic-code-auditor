# Running a Local Model, Step by Step

Start an uncensored model on this computer with `llama-server`, have it check a finding or review a report, then shut it down. Nothing here uses the cloud.

## Contents

[Before](#before) · [1. Start](#1-start-the-model-terminal-1) · [2. Check](#2-check-it-is-ready-terminal-2) · [3. Use](#3-use-it-terminal-2) · [4. Stop](#4-stop-and-clean-up) · [Reading the answer](#reading-the-answer) · [Using an agent](#using-an-agent) · [If it fails](#if-it-fails)

## Before

- `llama-server --version` works, and the model is downloaded and its checksum verified. The `comparing-audit-models` skill covers choosing and downloading.
- Run one large model at a time. Close other model servers first.
- Run every command from this skill's folder. The model path below is an example: use your own. For a split model, give the first part.

## 1. Start the model (terminal 1)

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

## 2. Check it is ready (terminal 2)

```bash
curl -s http://127.0.0.1:8090/health      # {"status":"ok"} when loaded
```

## 3. Use it (terminal 2)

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

**Interactive terminal chat (`llama-cli`)**: Stop `llama-server` first so you don't load the weights twice. Conversation mode is the default in current `llama.cpp` (do not pass `-cnv`):

```bash
llama-cli --model ~/models/audit/qwen4-cyber/Qwen4-35B-A3B-Cyber-Q4_K_M-00001-of-00002.gguf \
  -ngl 99 -c 16384 --reasoning off --system-prompt-file AUDIT_FOLDER/report-chat-system-prompt.txt
```

Inside `llama-cli`, the model has no filesystem or shell tools; `/read <path>` only works when it is the entire line with no extra text.

**Managed launcher (`scripts/launch_local_session.py`, recommended):** Handles the 0600 key, isolated `CODEX_HOME`, `127.0.0.1:8090` `llama-server` (`--flash-attn on -ctk q8_0 -ctv q8_0 -c 65536 --parallel 1`, omitting `--reasoning off` for `codex`), health check, and cleanup in one command:

```bash
# Single-terminal codex + auto-managed llama-server (reuses an already-running server if healthy)
python3 scripts/launch_local_session.py --mode codex --workspace AUDIT_FOLDER

# Or start llama-server alone (64K context with Q8 KV cache)
python3 scripts/launch_local_session.py --mode server

# Or interactive llama-cli chat
python3 scripts/launch_local_session.py --mode chat --system-prompt-file AUDIT_FOLDER/report-chat-system-prompt.txt
```

**Manual two-terminal agentic CLI (`codex` + `llama-server`, opt-in with approval):** If you prefer running the two terminals manually, start `llama-server` in terminal 1 with `--jinja --flash-attn on -ctk q8_0 -ctv q8_0 -c 65536 --parallel 1` (and `-ngl 99` on Apple Silicon) and **omit `--reasoning off`** (`codex` sends `reasoning_effort=low`, which conflicts with `--reasoning off` in Qwen's Jinja template). Then launch `codex` in terminal 2 with `-s workspace-write -a on-request`:

```bash
# Terminal 2 — isolated CODEX_HOME (no ChatGPT auth.json, no -c quoting issues)
CODEX_DIR="$HOME/.cache/local-audit-model/codex-home"
mkdir -p "$CODEX_DIR"
cat > "$CODEX_DIR/config.toml" <<'TOML'
model = "qwen4-cyber"
model_provider = "local_llama"

[model_providers.local_llama]
name = "Local llama-server"
base_url = "http://127.0.0.1:8090/v1"
env_key = "LOCAL_AUDIT_KEY"
requires_openai_auth = false
TOML

CODEX_HOME="$CODEX_DIR" LOCAL_AUDIT_KEY="$(cat "$HOME/.cache/local-audit-model/key")" \
codex -C AUDIT_FOLDER -s workspace-write -a on-request
```

- **Keep prompts narrow**: scope each prompt to **one finding** with exact absolute paths and start a fresh session (`/new`) between findings (or launch directly with `./run-codex.sh "Follow the instructions in verification-tests/<prompt>.md..."`) to stay inside the context window.
- **Launch inside the audit folder (`-C AUDIT_FOLDER`)**: launching `codex` from the skill repo instead of the audit folder causes `-s workspace-write` to block writes to `AUDIT_FOLDER`, triggering `/tmp` copy retries that waste context and cause `context_limit` cutoffs.
- **Sandbox approvals**: `-s workspace-write` blocks loopback network calls and container sockets (such as `podman ps`) until you approve the command; review every command before approving it and never run this mode against production or shared environments.

**Closed-loop verification from `forensic-code-auditor` reports (`plan_verification_tests.py` & `apply_verification_results.py`):**

```bash
# 1. Generate bounded per-finding prompts + verification-tests/README.md (with status table & launch commands)
python3 scripts/plan_verification_tests.py --report AUDIT_FOLDER/report.json --source-root /path/to/repo

# 2. Run each pending prompt in a fresh local codex session (with operator approval).
#    Because `codex` accepts `[PROMPT]` directly, a thin `./run-codex.sh` wrapper (`exec codex -C ... "$@"`)
#    lets you launch one clean session per prompt and optionally append an inline hint without editing the file:
cd AUDIT_FOLDER
./run-codex.sh "Follow the instructions and rules in verification-tests/01-verify-F-001.md exactly. Stay strictly read-only, mask all credentials, save raw evidence to runs/verify_f001/, and write the report to verification-tests/results/F-001-result.md."

#    Refresh README.md status table after each completed result:
python3 scripts/plan_verification_tests.py --output-dir AUDIT_FOLDER/verification-tests --refresh-status

# 3. Scaffold analyst adjudications (defaults analyst_approved=false — model output never auto-confirms)
python3 scripts/apply_verification_results.py \
  --manifest AUDIT_FOLDER/verification-tests/verification-manifest.json \
  --init-adjudications AUDIT_FOLDER/verification-tests/adjudications.json

# 4. After reviewing each script/result and setting analyst_approved=true + reviewer, emit reconcile_report.py changes:
python3 scripts/apply_verification_results.py \
  --report AUDIT_FOLDER/report.json \
  --manifest AUDIT_FOLDER/verification-tests/verification-manifest.json \
  --adjudications AUDIT_FOLDER/verification-tests/adjudications.json \
  --output AUDIT_FOLDER/verification-tests/reconcile-changes.json \
  --refresh-readme

# 5. Apply to report.json with forensic-code-auditor's reconcile_report.py:
python3 ../forensic-code-auditor/scripts/reconcile_report.py \
  AUDIT_FOLDER/report.json AUDIT_FOLDER/verification-tests/reconcile-changes.json \
  --output AUDIT_FOLDER/report.reconciled.json
```

## 4. Stop and clean up

Press Ctrl+C in terminal 1, then:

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
- The local model gets text only: never tools, real keys or internet access.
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
