# Freeing Memory and Other Resources

Stop what an audit session started, so the next model has room. The commands are for macOS and zsh or bash. Run each on its own: a pasted trailing `#` comment breaks commands at a zsh prompt.

## Contents

[What is running](#what-is-running) · [Model servers](#model-servers) · [Other model hosts](#other-model-hosts) · [Containers](#containers) · [Confirm](#confirm) · [Leftovers](#leftovers)

## What is running

```bash
lsof -nP -iTCP:8090 -iTCP:8091 -sTCP:LISTEN
```

```bash
pgrep -f "mlx_lm|llama-server|llama-cli"
```

```bash
memory_pressure | tail -1
```

Before stopping anything, check that you started it or that its owner agrees.

## Model servers

A server keeps its model loaded after Codex, a review or a chat exits. The llama.cpp and MLX models do not both fit in 48 GB, so stop one before starting the other.

Press Ctrl+C in the server's terminal. For a server the launcher left running in the background, use the commands below. They are safe to repeat: when nothing is listening, they do nothing and print nothing.

Stop both:

```bash
lsof -t -iTCP:8090 -iTCP:8091 -sTCP:LISTEN | xargs kill
```

Stop llama.cpp only:

```bash
lsof -t -iTCP:8090 -sTCP:LISTEN | xargs kill
```

Stop MLX only:

```bash
lsof -t -iTCP:8091 -sTCP:LISTEN | xargs kill
```

The launcher prints the form `kill $(lsof -tiTCP:PORT -sTCP:LISTEN)`. It stops the same server, but reports `kill: not enough arguments` when nothing is listening on that port. That message is harmless. For a server on a custom `--port`, use that port.

Quit `llama-cli` with `/exit`, the MLX chat with `q` and Codex with `/quit`. Quitting the MLX chat or Codex does not stop the server.

## Other model hosts

Ollama and similar apps hold memory separately, and the launcher does not check for them. List loaded Ollama models, then stop one by the name shown:

```bash
ollama ps
```

```bash
ollama stop MODEL_NAME
```

## Containers

Test containers and the Podman machine also use memory, and may publish ports on all network interfaces. Stop them when the session no longer needs them. Stopping keeps their data.

```bash
podman ps
```

```bash
podman stop CONTAINER_NAME
```

Stop the whole machine only when nothing else is using it:

```bash
podman machine stop
```

## Confirm

Run the commands under [What is running](#what-is-running) again. No output from `lsof` and `pgrep` means both model servers are gone. macOS may keep swap in use for a while after memory is freed; check it with:

```bash
sysctl vm.swapusage
```

## Leftovers

- The `llama-server` API key stays in `~/.cache/local-audit-model/key`. Remove it at the end of a session with `rm ~/.cache/local-audit-model/key`; the launcher creates a new one.
- Server logs in `~/.cache/local-audit-model/` are overwritten at each start. Treat them as audit data.
- Keep model weights and audit workspaces. Ask before deleting either.
