#!/usr/bin/env python3
"""Cross-platform launcher for local loopback GGUF and MLX model servers and GGUF audit sessions.

Key Input Dependencies:
    - Local GGUF model file (--model-path, default ~/models/audit/qwen4-cyber/Qwen4-35B-A3B-Cyber-Q4_K_M-00001-of-00002.gguf)
    - Local llama-server / llama-cli / codex binaries on PATH
    - Optional mlx_lm.server executable and a local MLX snapshot directory
    - Cache directory ~/.cache/local-audit-model (stores 0600 API key and isolated codex-home/config.toml)

Usage:
    python3 scripts/launch_local_session.py --mode server
    python3 scripts/launch_local_session.py --mode codex --workspace ../security-audits/TARGET
    python3 scripts/launch_local_session.py --mode chat --system-prompt-file prompt.txt
    python3 scripts/launch_local_session.py --mode codex --workspace /tmp/audit --dry-run

    python3 scripts/launch_local_session.py --mode server --backend mlx --model-path SNAPSHOT

Index:
    ensure_api_key, write_codex_config, build_server_cmd, build_codex_cmd,
    build_chat_cmd, is_server_healthy, wait_for_server, run_codex_session,
    resolve_backend, run_mlx_server, parse_args, main
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEFAULT_MODEL_PATH = Path("~/models/audit/qwen4-cyber/Qwen4-35B-A3B-Cyber-Q4_K_M-00001-of-00002.gguf")
DEFAULT_CACHE_DIR = Path("~/.cache/local-audit-model")


# Ensure a 0700 cache directory and 0600 random hex API key exist.
def ensure_api_key(cache_dir: Path) -> Path:
    """Create cache_dir (0700) and a random hex API key file (0600) if missing.

    Args:
        cache_dir (Path): Directory to hold ``key``.

    Returns:
        Path: Path to the API key file.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cache_dir, 0o700)
    key_file = cache_dir / "key"
    if not key_file.exists():
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(secrets.token_hex(32) + "\n")
    return key_file


# Write an isolated CODEX_HOME config.toml pointing strictly at 127.0.0.1 without ChatGPT auth.
def write_codex_config(
    cache_dir: Path,
    *,
    model_name: str,
    port: int,
    ctx_size: int = 65536,
) -> Path:
    """Write isolated codex-home/config.toml configured for local loopback llama-server.

    Args:
        cache_dir (Path): Cache directory root.
        model_name (str): Model identifier string (e.g., ``qwen4-cyber``).
        port (int): Loopback port for llama-server.
        ctx_size (int): Context window size in tokens (used for Codex auto-compaction).

    Returns:
        Path: Isolated CODEX_HOME directory path.
    """
    codex_dir = cache_dir / "codex-home"
    codex_dir.mkdir(parents=True, exist_ok=True)
    compact_limit = max(4096, int(ctx_size * 0.78))
    config_text = (
        f'model = "{model_name}"\n'
        'model_provider = "local_llama"\n'
        f"model_context_window = {ctx_size}\n"
        f"model_auto_compact_token_limit = {compact_limit}\n\n"
        "[model_providers.local_llama]\n"
        'name = "Local llama-server"\n'
        f'base_url = "http://127.0.0.1:{port}/v1"\n'
        'env_key = "LOCAL_AUDIT_KEY"\n'
        "requires_openai_auth = false\n"
    )
    (codex_dir / "config.toml").write_text(config_text, encoding="utf-8")
    return codex_dir


# Build the loopback-only llama-server argv list with KV-cache quantization and single-slot context.
def build_server_cmd(
    model_path: Path,
    key_file: Path,
    *,
    port: int,
    ctx_size: int,
    ngl: int,
    reasoning: str | None,
    kv_quant: str = "q8_0",
) -> list[str]:
    """Assemble llama-server command arguments.

    Args:
        model_path (Path): Local GGUF model path.
        key_file (Path): Path to the bearer API key file.
        port (int): Loopback TCP port.
        ctx_size (int): Context window size in tokens.
        ngl (int): GPU layers to offload.
        reasoning (str | None): Optional ``--reasoning`` value (omit for codex compatibility).
        kv_quant (str): KV-cache quantization format (``q8_0`` or ``q4_0``; ``q4_0`` fits 128K in ~64K q8_0 RAM).

    Returns:
        list[str]: Command argv list.
    """
    cmd = [
        "llama-server",
        "--model", str(model_path),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--api-key-file", str(key_file),
        "--no-webui",
        "--offline",
        "--jinja",
        "--flash-attn", "on",
        "-ctk", kv_quant,
        "-ctv", kv_quant,
        "-ngl", str(ngl),
        "-c", str(ctx_size),
        "--parallel", "1",
    ]
    if reasoning:
        cmd.extend(["--reasoning", reasoning])
    return cmd


# Build the codex interactive argv list scoped to the target audit workspace.
def build_codex_cmd(workspace: Path) -> list[str]:
    """Assemble codex command arguments bound to workspace with approval prompts.

    Args:
        workspace (Path): Writable audit workspace directory.

    Returns:
        list[str]: Command argv list.
    """
    return ["codex", "-C", str(workspace), "-s", "workspace-write", "-a", "on-request"]


# Build the llama-cli interactive chat argv list (conversation mode is default; no -cnv).
def build_chat_cmd(
    model_path: Path,
    *,
    ctx_size: int,
    ngl: int,
    reasoning: str | None,
    system_prompt_file: Path | None,
) -> list[str]:
    """Assemble llama-cli interactive chat arguments.

    Args:
        model_path (Path): Local GGUF model path.
        ctx_size (int): Context window size in tokens.
        ngl (int): GPU layers to offload.
        reasoning (str | None): Optional ``--reasoning`` value.
        system_prompt_file (Path | None): Optional system prompt file path.

    Returns:
        list[str]: Command argv list.
    """
    cmd = ["llama-cli", "--model", str(model_path), "-ngl", str(ngl), "-c", str(ctx_size)]
    if reasoning:
        cmd.extend(["--reasoning", reasoning])
    if system_prompt_file is not None:
        cmd.extend(["--system-prompt-file", str(system_prompt_file)])
    return cmd


# Check whether a local llama-server is already healthy on 127.0.0.1:<port>.
def is_server_healthy(port: int, timeout: float = 2.0) -> bool:
    """Return True if http://127.0.0.1:<port>/health responds with status ok.

    Args:
        port (int): Loopback TCP port.
        timeout (float): Request timeout in seconds.

    Returns:
        bool: True when healthy, False otherwise.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/health", timeout=timeout) as resp:
            data = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
            return data.get("status") == "ok"
    except (OSError, urllib.error.URLError, ValueError):
        return False


# Poll /health until llama-server finishes loading or exits.
def wait_for_server(proc: subprocess.Popen[bytes], port: int, timeout: int) -> None:
    """Wait until llama-server reports healthy or raise RuntimeError.

    Args:
        proc (subprocess.Popen[bytes]): Running llama-server process.
        port (int): Loopback TCP port.
        timeout (int): Maximum seconds to wait.

    Raises:
        RuntimeError: If process exits early or does not become healthy in time.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"llama-server exited early with code {proc.returncode}")
        if is_server_healthy(port):
            return
        time.sleep(1.0)
    raise RuntimeError(f"llama-server on 127.0.0.1:{port} did not become healthy within {timeout}s")


# Run codex against a healthy (or managed background) loopback llama-server, cleaning up on exit.
def run_codex_session(
    server_cmd: list[str],
    codex_cmd: list[str],
    *,
    cache_dir: Path,
    codex_home: Path,
    key_file: Path,
    port: int,
    startup_timeout: int,
) -> int:
    """Launch codex against 127.0.0.1:<port>, starting and stopping llama-server if needed.

    Args:
        server_cmd (list[str]): Command to start llama-server if not already running.
        codex_cmd (list[str]): Command to launch codex.
        cache_dir (Path): Directory for llama-server.log.
        codex_home (Path): Isolated CODEX_HOME path.
        key_file (Path): API key file path.
        port (int): Loopback port.
        startup_timeout (int): Seconds to wait for llama-server startup.

    Returns:
        int: Codex exit code.
    """
    started_proc: subprocess.Popen[bytes] | None = None
    log_fh = None
    try:
        if not is_server_healthy(port):
            log_path = cache_dir / "llama-server.log"
            print(f"Starting llama-server on 127.0.0.1:{port} (log: {log_path})...", file=sys.stderr)
            log_fh = log_path.open("wb")
            started_proc = subprocess.Popen(server_cmd, stdout=log_fh, stderr=subprocess.STDOUT)
            wait_for_server(started_proc, port, startup_timeout)
        else:
            print(f"Reusing healthy llama-server on 127.0.0.1:{port}.", file=sys.stderr)

        env = os.environ.copy()
        env["CODEX_HOME"] = str(codex_home)
        env["LOCAL_AUDIT_KEY"] = key_file.read_text(encoding="utf-8").strip()
        return subprocess.call(codex_cmd, env=env)
    finally:
        if started_proc is not None and started_proc.poll() is None:
            started_proc.terminate()
            try:
                started_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                started_proc.kill()
        if log_fh is not None:
            log_fh.close()



# Identify GGUF by extension and quantized MLX by local snapshot metadata.
def resolve_backend(backend: str, model_path: Path) -> str:
    """Resolve an explicit backend or infer one from a local model path.

    Args:
        backend: Requested backend.
        model_path: GGUF file or model snapshot directory.

    Returns:
        Selected runtime name.

    Raises:
        ValueError: The model format cannot be inferred.
    """
    if backend != "auto":
        return backend
    if model_path.suffix.lower() == ".gguf" and not model_path.is_dir():
        return "llama-cpp"
    config_path = model_path / "config.json"
    if config_path.is_file() and any(model_path.glob("*.safetensors")):
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise ValueError(f"Could not read model configuration: {config_path}") from exc
        if isinstance(config, dict) and isinstance(config.get("quantization"), dict):
            return "mlx"
    raise ValueError("Cannot infer the model backend. Specify --backend llama-cpp or --backend mlx.")


# Launch MLX-LM in the foreground with a local snapshot and loopback binding.
def run_mlx_server(args: argparse.Namespace, model_path: Path) -> int:
    """Run or preview the standalone MLX-LM server.

    Args:
        args: Parsed launcher options.
        model_path: Local MLX snapshot directory.

    Returns:
        Server exit status, or zero for a dry run.

    Raises:
        ValueError: The requested mode or model path is unsupported.
    """
    if args.mode != "server":
        raise ValueError("MLX supports --mode server only.")
    if not (model_path / "config.json").is_file() or not any(model_path.glob("*.safetensors")):
        raise ValueError("MLX requires a local snapshot with config.json and safetensors weights.")
    port = 8091 if args.port is None else args.port
    cmd = [
        str(args.mlx_server.expanduser()), "--model", str(model_path.resolve()),
        "--host", "127.0.0.1", "--port", str(port),
        "--max-tokens", "128", "--kv-bits", "4", "--quantized-kv-start", "0",
        "--prompt-cache-size", "1", "--prefill-step-size", "256",
        "--decode-concurrency", "1", "--prompt-concurrency", "1",
    ]
    if args.mlx_trust_remote_code:
        cmd.append("--trust-remote-code")
    if args.dry_run:
        print(json.dumps({"mode": "server", "backend": "mlx", "cmd": cmd}, indent=2))
        return 0
    return subprocess.call(cmd, env={**os.environ, "HF_HUB_OFFLINE": "1"})


# Define the CLI shared by the GGUF and MLX launch paths.
def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Parse launcher options.

    Args:
        argv: Optional arguments supplied in place of sys.argv.

    Returns:
        Parsed launcher options.
    """
    parser = argparse.ArgumentParser(description="Launch local loopback GGUF or MLX sessions.")
    parser.add_argument("--mode", choices=("server", "codex", "chat"), default="codex")
    parser.add_argument("--backend", choices=("auto", "llama-cpp", "mlx"), default="auto")
    parser.add_argument("--mlx-server", type=Path, default=Path("mlx_lm.server"),
                        help="MLX-LM server executable on PATH or in a dedicated virtual environment.")
    parser.add_argument("--mlx-trust-remote-code", action="store_true",
                        help="Allow reviewed custom code from the local MLX snapshot.")
    parser.add_argument("--workspace", type=Path, default=Path.cwd(), help="Audit workspace for --mode codex.")
    parser.add_argument("--model-path", type=Path, default=DEFAULT_MODEL_PATH)
    parser.add_argument("--model-name", default="qwen4-cyber")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--port", type=int, help="Default: 8090 for GGUF, 8091 for MLX.")
    parser.add_argument("--ctx-size", type=int, default=65536)
    parser.add_argument("--kv-quant", choices=("q8_0", "q4_0"), default="q8_0", help="KV-cache quant (use q4_0 with -c 131072 to double context in the same RAM).")
    parser.add_argument("--ngl", type=int, default=99)
    parser.add_argument("--reasoning", choices=("on", "off", "auto"), default=None, help="Omit for codex compatibility.")
    parser.add_argument("--system-prompt-file", type=Path, help="Optional system prompt file for --mode chat.")
    parser.add_argument("--startup-timeout", type=int, default=120)
    parser.add_argument("--dry-run", action="store_true", help="Print resolved commands without executing.")
    return parser.parse_args(argv)


# CLI entrypoint for launching local loopback model sessions.
def main(argv: list[str] | None = None) -> int:
    """Run the launch_local_session CLI.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: Process exit code.
    """
    args = parse_args(argv)
    model_path = args.model_path.expanduser()
    try:
        backend = resolve_backend(args.backend, model_path)
        if backend == "mlx":
            return run_mlx_server(args, model_path)
        if args.mlx_trust_remote_code or args.mlx_server != Path("mlx_lm.server"):
            raise ValueError("MLX options require the MLX backend.")
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.port is None:
        args.port = 8090


    cache_dir = args.cache_dir.expanduser()
    workspace = args.workspace.expanduser().resolve()

    if args.mode == "chat":
        cmd = build_chat_cmd(
            model_path,
            ctx_size=args.ctx_size,
            ngl=args.ngl,
            reasoning=args.reasoning or "off",
            system_prompt_file=args.system_prompt_file,
        )
        if args.dry_run:
            print(json.dumps({"mode": "chat", "cmd": cmd}, indent=2))
            return 0
        return subprocess.call(cmd)

    auth_path = ensure_api_key(cache_dir)
    if args.mode == "server":
        if args.dry_run:
            preview_cmd = build_server_cmd(
                model_path, Path("<redacted-path>"), port=args.port, ctx_size=args.ctx_size, ngl=args.ngl, reasoning=args.reasoning, kv_quant=args.kv_quant
            )
            print(json.dumps({"mode": "server", "api_key_configured": True, "cmd": preview_cmd}, indent=2))
            return 0
        server_cmd = build_server_cmd(
            model_path, auth_path, port=args.port, ctx_size=args.ctx_size, ngl=args.ngl, reasoning=args.reasoning, kv_quant=args.kv_quant
        )
        return subprocess.call(server_cmd)

    codex_home = write_codex_config(cache_dir, model_name=args.model_name, port=args.port, ctx_size=args.ctx_size)
    codex_cmd = build_codex_cmd(workspace)
    if args.dry_run:
        preview_cmd = build_server_cmd(
            model_path, Path("<redacted-path>"), port=args.port, ctx_size=args.ctx_size, ngl=args.ngl, reasoning=args.reasoning, kv_quant=args.kv_quant
        )
        print(json.dumps({
            "mode": "codex",
            "codex_home": str(codex_home),
            "api_key_configured": True,
            "server_cmd": preview_cmd,
            "codex_cmd": codex_cmd,
        }, indent=2))
        return 0
    server_cmd = build_server_cmd(
        model_path, auth_path, port=args.port, ctx_size=args.ctx_size, ngl=args.ngl, reasoning=args.reasoning, kv_quant=args.kv_quant
    )
    return run_codex_session(
        server_cmd, codex_cmd, cache_dir=cache_dir, codex_home=codex_home,
        key_file=auth_path, port=args.port, startup_timeout=args.startup_timeout,
    )


if __name__ == "__main__":
    sys.exit(main())
