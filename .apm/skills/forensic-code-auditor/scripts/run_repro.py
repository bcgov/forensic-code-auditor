#!/usr/bin/env python3
"""Capture a reviewed local synthetic reproduction; this runner is NOT a network sandbox.

Key Input Dependencies:
    - Evidence root directory (--evidence-root) containing the reviewed Python script
    - Explicit --environment isolated-local-synthetic opt-in
    - scripts/evidence.py (reference, resolve)

Usage:
    python3 scripts/run_repro.py --evidence-root WORKSPACE --environment isolated-local-synthetic -- python3 reproduce.py

Index:
    now, scrubbed_env, child_python_version, _validate_run_inputs, _resolve_python_script,
    run, _validate_record_artifacts, validate_record, main
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any
import uuid

from evidence import reference, resolve

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "WINDIR")
ALLOWED_PYTHONS = ("python", "python3", "python3.11", "python3.12", "python3.13", "python3.14", "python3.15")


# Return current UTC timestamp in ISO-8601 format.
def now() -> str:
    """Return the current UTC timestamp in ISO-8601 format.

    Returns:
        str: ISO-8601 UTC timestamp string.
    """
    return datetime.now(timezone.utc).isoformat()


# Build a minimal scrubbed environment for child Python reproduction runs.
def scrubbed_env(root: str | Path) -> dict[str, str]:
    """Return a minimal environment dictionary with HOME pinned to root.

    Args:
        root (str | Path): Evidence root directory.

    Returns:
        dict[str, str]: Scrubbed environment mapping.
    """
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env["HOME"] = str(Path(root).resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


# Query the child Python interpreter version string.
def child_python_version(executable: Path, root: Path, env: dict[str, str]) -> str:
    """Probe the child Python executable for its reported version string.

    Args:
        executable (Path): Resolved Python interpreter path.
        root (Path): Working directory for the probe.
        env (dict[str, str]): Scrubbed environment mapping.

    Returns:
        str: Python version string.
    """
    try:
        probe = subprocess.run(
            [str(executable), "-c", "import platform; print(platform.python_version())"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
            shell=False,
        )
        version = probe.stdout.strip()
        if probe.returncode == 0 and version:
            return version
    except (OSError, subprocess.SubprocessError):
        pass
    return sys.version.split()[0]


# Validate isolation opt-in, runtime label, timeout, and command flags.
def _validate_run_inputs(command: list[str], environment: str, runtime: str, timeout: int) -> None:
    """Validate reproduction command safety and isolation declarations.

    Args:
        command (list[str]): Command argv list.
        environment (str): Environment opt-in string.
        runtime (str): Runtime label.
        timeout (int): Timeout in seconds.

    Raises:
        ValueError: If any isolation, timeout, or command guard is violated.
    """
    if environment != "isolated-local-synthetic":
        raise ValueError("explicit isolated-local-synthetic opt-in required")
    if not re.fullmatch(r"(?:isolated-local|local|disposable)-[a-z0-9_-]+", runtime) or re.search(
        r"(?:production|staging|shared|live)", runtime
    ):
        raise ValueError("runtime label contradicts isolated local execution")
    if not command or not 1 <= timeout <= 300:
        raise ValueError("invalid command/timeout")
    for arg in command:
        if re.search(r"(?i)://(?!localhost(?=[:/]|$)|127\.0\.0\.1(?=[:/]|$)|\[::1\])", arg):
            raise ValueError("remote URL forbidden")
        if re.search(r"(?i)(--host|--hostname|--server|--url|--password|--token)(=|$)", arg):
            raise ValueError("remote/secret flags unsupported")


# Resolve and verify the Python interpreter and file-backed script under root.
def _resolve_python_script(command: list[str], root: Path) -> tuple[Path, Path]:
    """Resolve the reviewed Python script and interpreter path under root.

    Args:
        command (list[str]): Command argv list.
        root (Path): Resolved evidence root directory.

    Returns:
        tuple[Path, Path]: Resolved Python executable and script paths.

    Raises:
        ValueError: If script is inline/missing/outside root or interpreter unsupported.
    """
    if len(command) < 2 or command[1] in ("-c", "-m", "-e"):
        raise ValueError("use a reviewed local script, not inline code or an opaque module")
    script = (root / command[1]).resolve()
    if not script.is_relative_to(root) or not script.is_file():
        raise ValueError("reproduction script must be under evidence root")
    requested = command[0]
    located = shutil.which(requested if Path(requested).name == requested else str(root / requested))
    if located is None:
        raise ValueError(f"Python interpreter not found or not executable: {requested}")
    executable = Path(located).resolve()
    if executable.name not in ALLOWED_PYTHONS:
        raise ValueError("only a reviewed Python reproduction is currently supported")
    return executable, script


# Execute a reviewed local synthetic Python script and record run provenance.
def run(
    command: list[str],
    *,
    root: str | Path,
    environment: str,
    runtime: str = "local-python",
    timeout: int = 30,
) -> dict[str, Any]:
    """Run a reviewed local Python reproduction and return a reference to run.json.

    Args:
        command (list[str]): Command argv starting with Python executable and script.
        root (str | Path): Evidence root directory.
        environment (str): Must be 'isolated-local-synthetic'.
        runtime (str): Isolated runtime label.
        timeout (int): Execution timeout in seconds (1..300).

    Returns:
        dict[str, Any]: Evidence reference dictionary pointing to run.json.

    Raises:
        ValueError: On invalid inputs, unsupported interpreter, or execution timeout.
    """
    root_path = Path(root).resolve()
    _validate_run_inputs(command, environment, runtime, timeout)
    executable, script = _resolve_python_script(command, root_path)

    pre_bytes = script.read_bytes()
    pre_ref = reference(script, root_path)
    folder = root_path / "runs" / uuid.uuid4().hex
    folder.mkdir(parents=True)
    snapshot = folder / "executed_script.py"
    snapshot.write_bytes(pre_bytes)

    child_env = scrubbed_env(root_path)
    py_version = child_python_version(executable, root_path, child_env)
    started = now()
    try:
        result = subprocess.run(
            [str(executable), *command[1:]],
            cwd=root_path,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=child_env,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError("reproduction timed out; not verified") from exc
    ended = now()

    post_sha256 = hashlib.sha256(script.read_bytes()).hexdigest() if script.is_file() else ""
    stdout, stderr = folder / "stdout.txt", folder / "stderr.txt"
    stdout.write_text(result.stdout)
    stderr.write_text(result.stderr)
    try:
        observed = json.loads(result.stdout)
    except ValueError:
        observed = {}

    record = {
        "schema_version": 1,
        "producer": "forensic-code-auditor/run_repro-v1",
        "command": [str(executable), *command[1:]],
        "cwd": ".",
        "exit_code": result.returncode,
        "started": started,
        "ended": ended,
        "tool_versions": {"python": py_version},
        "environment": environment,
        "runtime": runtime,
        "script_ref": pre_ref,
        "executed_script_ref": reference(snapshot, root_path),
        "script_mutated": post_sha256 != pre_ref["sha256"],
        "stdout_ref": reference(stdout, root_path),
        "stderr_ref": reference(stderr, root_path),
        "observed": observed,
    }
    path = folder / "run.json"
    path.write_text(json.dumps(record, indent=2) + "\n")
    return reference(path, root_path)


# Validate referenced scripts, stdout/stderr, assertions, and exit code on a run record.
def _validate_record_artifacts(record: dict[str, Any], root: str | Path) -> list[str]:
    """Verify file references, snapshots, and durable-state assertions in a run record.

    Args:
        record (dict[str, Any]): Parsed run.json dictionary.
        root (str | Path): Evidence root directory.

    Returns:
        list[str]: Validation error messages.
    """
    errors: list[str] = []
    try:
        if datetime.fromisoformat(record["ended"]) < datetime.fromisoformat(record["started"]):
            errors.append("invalid run times")
        script = resolve(record["script_ref"], root)
        if "executed_script_ref" in record:
            resolve(record["executed_script_ref"], root)
            if record["executed_script_ref"]["sha256"] != record["script_ref"]["sha256"]:
                errors.append("executed script snapshot differs from declared script_ref")
        if len(record["command"]) < 2 or (Path(root) / record["command"][1]).resolve() != script:
            errors.append("command/script mismatch")
        stdout = resolve(record["stdout_ref"], root)
        resolve(record["stderr_ref"], root)
        if json.loads(stdout.read_text()) != record["observed"]:
            errors.append("run result differs from captured stdout")
        assertions = record["observed"].get("assertions", [])
        if not assertions or not any(a.get("kind") == "durable_state" for a in assertions):
            errors.append("run lacks durable assertions")
        if any(
            a.get("passed") is not True or not a.get("name") or "actual" not in a or "expected" not in a or a["actual"] != a["expected"]
            for a in assertions
        ):
            errors.append("run assertions not satisfied")
        if record["observed"].get("claim") not in ("violation", "defense"):
            errors.append("run lacks claim interpretation")
        if not isinstance(record["exit_code"], int) or record["exit_code"] != 0:
            errors.append("reproduction did not complete asserted observations")
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        errors.append(f"run artifact unavailable/invalid: {exc}")
    return errors


# Validate a run_repro record's schema fields, provenance, and artifacts.
def validate_record(record: dict[str, Any], root: str | Path) -> list[str]:
    """Validate a run_repro-v1 record against provenance and artifact invariants.

    Args:
        record (dict[str, Any]): Parsed run.json dictionary.
        root (str | Path): Evidence root directory.

    Returns:
        list[str]: List of validation errors (empty when valid).
    """
    required = {
        "schema_version", "producer", "command", "cwd", "exit_code", "started", "ended",
        "tool_versions", "environment", "runtime", "script_ref", "stdout_ref", "stderr_ref", "observed",
    }
    optional = {"executed_script_ref", "script_mutated"}
    if not required.issubset(record) or set(record) - (required | optional):
        return ["run record has missing/unknown fields"]

    errors: list[str] = []
    if record["producer"] != "forensic-code-auditor/run_repro-v1" or record["schema_version"] != 1:
        errors.append("unknown run producer/version")
    if record["environment"] != "isolated-local-synthetic" or record["cwd"] != ".":
        errors.append("invalid run environment/cwd")
    if (
        not isinstance(record["runtime"], str)
        or not re.fullmatch(r"(?:isolated-local|local|disposable)-[a-z0-9_-]+", record["runtime"])
        or re.search(r"(?:production|staging|shared|live)", record["runtime"])
    ):
        errors.append("runtime label contradicts isolation declaration")
    if not record["command"] or not record["tool_versions"] or not record["runtime"]:
        errors.append("incomplete run provenance")
    if record.get("script_mutated") is True:
        errors.append("reproduction script mutated during execution")
    errors.extend(_validate_record_artifacts(record, root))
    return errors


# CLI entrypoint for running a reviewed local synthetic reproduction.
def main() -> None:
    """Parse runner arguments, execute reproduction, and print run.json reference."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--runtime", default="local-python")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    try:
        ref = run(command, root=args.evidence_root, environment=args.environment, runtime=args.runtime, timeout=args.timeout)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(ref))


if __name__ == "__main__":
    main()
