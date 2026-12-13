#!/usr/bin/env python3
"""Minimal-slice reachability verifier for adversarial-poc-verifier.

Key Input Dependencies:
    - Finding JSON file (--finding) with classification field
    - Minimal code slice file (--slice)
    - Loopback-only OpenAI-compatible inference endpoint (http://127.0.0.1:8090/v1/chat/completions)

Usage:
    python3 scripts/verify_finding.py --finding finding.json --slice slice.py --output out.json
    python3 scripts/verify_finding.py --finding finding.json --slice slice.py --output payload.json --emit-payload

Index:
    check_data_classification, _validate_loopback_endpoint, build_payload,
    query_endpoint, main
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import urllib.parse
import urllib.request

ALLOWED_CLOUD_CLASSIFICATIONS = {"public", "synthetic", "sanitized", "redacted"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_RESPONSE_BYTES = 2_000_000


# Enforce hard data-classification gate before any cloud/Colab inference.
def check_data_classification(finding: dict, is_local_offline: bool) -> None:
    """Hard-block non-public/internal findings from reaching cloud VMs.

    Args:
        finding (dict): Finding JSON dictionary.
        is_local_offline (bool): True only when running on local/private GPU compute.

    Raises:
        SystemExit: If classification is missing or not public/synthetic/sanitized/redacted.
    """
    if is_local_offline:
        return
    classification = str(finding.get("classification", "")).strip().lower()
    if classification not in ALLOWED_CLOUD_CLASSIFICATIONS:
        raise SystemExit(
            f"HARD BLOCK: classification={classification!r} is not in "
            f"{sorted(ALLOWED_CLOUD_CLASSIFICATIONS)}. Refusing cloud transmission."
        )


# Enforce Zero-Tunnel architecture: only loopback endpoints are permitted.
def _validate_loopback_endpoint(endpoint: str) -> None:
    """Verify that endpoint uses http(s) bound strictly to a loopback host.

    Args:
        endpoint (str): OpenAI-compatible chat-completions URL.

    Raises:
        ValueError: If scheme is not http/https or hostname is not loopback.
    """
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in LOOPBACK_HOSTS:
        raise ValueError(f"Zero-Tunnel violation: endpoint host must be loopback, got {endpoint!r}")


# Construct the strict JSON-mode reachability verification prompt payload.
def build_payload(model: str, finding: dict, code_slice: str) -> dict:
    """Build the ordered step_by_step_execution_trace JSON prompt payload.

    Args:
        model (str): Model identifier string.
        finding (dict): Static-analysis finding dictionary.
        code_slice (str): Minimal source/PLSQL slice text.

    Returns:
        dict: OpenAI-compatible chat-completions request payload.
    """
    return {
        "model": model,
        "temperature": 0.0,
        # JSON mode: vLLM / llama.cpp constrain decoding to valid JSON (prevents Python `None`/`True` leaking in).
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a forensic static-analysis reachability verifier. "
                    "Return ONLY valid JSON with these exact keys in order:\n"
                    "1. 'step_by_step_execution_trace': (string) Trace conditionals and guards step-by-step for untrusted/invalid inputs.\n"
                    "2. 'reachable': (boolean) True only if the invariant breach is reachable, otherwise False.\n"
                    "3. 'poc_counterexample': (object or null) Provide input_vector, execution_trace, preconditions, "
                    "expected_invariant_breach ONLY if reachable is True; MUST be null if reachable is False.\n"
                    "Use JSON literals null/true/false (never Python None/True/False). No markdown formatting or prose outside JSON."
                ),
            },
            {
                "role": "user",
                "content": json.dumps({"finding": finding, "code_slice": code_slice}),
            },
        ],
    }


# Query loopback LLM server and parse the strict JSON reachability response.
def query_endpoint(endpoint: str, model: str, finding: dict, code_slice: str, timeout: int) -> dict:
    """Submit minimal finding + slice to a loopback OpenAI-compatible server.

    Args:
        endpoint (str): Loopback chat-completions URL.
        model (str): Model identifier string.
        finding (dict): Finding JSON dictionary.
        code_slice (str): Minimal source slice string.
        timeout (int): Request timeout in seconds.

    Returns:
        dict: Parsed reachability JSON verdict from the model.

    Raises:
        ValueError: If endpoint is non-loopback, response exceeds limit, or JSON shape is invalid.
    """
    _validate_loopback_endpoint(endpoint)
    payload = build_payload(model, finding, code_slice)
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw_bytes) > MAX_RESPONSE_BYTES:
            raise ValueError("endpoint response exceeds byte limit")
        raw = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("choices"), list) or not raw["choices"]:
        raise ValueError("invalid chat-completions response shape")
    content = raw["choices"][0].get("message", {}).get("content")
    if not isinstance(content, str):
        raise ValueError("missing message content in chat-completions response")
    return json.loads(content)


# CLI entrypoint for minimal-slice reachability verification.
def main(argv: list[str] | None = None) -> int:
    """Run the verify_finding CLI.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: 0 on success.
    """
    parser = argparse.ArgumentParser(description="Query 127.0.0.1 LLM for static-finding reachability.")
    parser.add_argument("--finding", required=True, help="Path to finding JSON.")
    parser.add_argument("--slice", required=True, help="Path to minimal code slice.")
    parser.add_argument("--output", required=True, help="Output JSON path (or payload path with --emit-payload).")
    parser.add_argument("--endpoint", default="http://127.0.0.1:8090/v1/chat/completions")
    parser.add_argument("--model", default="Qwen/Qwen2.5-Coder-7B-Instruct")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--local-offline", action="store_true", help="Set only for local workstation GPUs.")
    parser.add_argument("--emit-payload", action="store_true", help="Emit gated chat-completions payload JSON without calling HTTP.")
    args = parser.parse_args(argv)

    finding = json.loads(Path(args.finding).read_text(encoding="utf-8"))
    check_data_classification(finding, is_local_offline=args.local_offline)
    code_slice = Path(args.slice).read_text(encoding="utf-8")

    if args.emit_payload:
        payload = build_payload(args.model, finding, code_slice)
        Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote gated payload {args.output}")
        return 0

    result = query_endpoint(args.endpoint, args.model, finding, code_slice, args.timeout)
    Path(args.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
