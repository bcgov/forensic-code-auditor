#!/usr/bin/env python3
"""Purpose: Minimal-slice reachability verifier for verifying-audit-findings.

Key Input Dependencies:
    - Finding JSON file (--finding) with classification field
    - Minimal code slice file (--slice)
    - Loopback-only OpenAI-compatible inference endpoint (http://127.0.0.1:8090/v1/chat/completions)

Usage:
    python3 scripts/verify_finding.py --finding finding.json --slice slice.py --output out.json
    python3 scripts/verify_finding.py --finding finding.json --slice slice.py --output payload.json --emit-payload

Index:
    redirect_request,
    check_data_classification, _validate_loopback_endpoint, _NoRedirect, _open, build_payload,
    validate_model_response, stamp_epistemic_envelope, query_endpoint, main
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.client import HTTPResponse
import hashlib
import json
from pathlib import Path
import sys
import urllib.parse
import urllib.request

ALLOWED_CLOUD_CLASSIFICATIONS = {"public", "synthetic", "sanitized"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_RESPONSE_BYTES = 2_000_000


# Enforce hard data-classification gate before any cloud/Colab inference.
def check_data_classification(finding: object, is_local_offline: bool) -> None:
    """Hard-block non-public/internal findings from reaching cloud VMs.

    Args:
        finding (object): Parsed finding JSON object (must be a dict).
        is_local_offline (bool): True only when running on local/private GPU compute.

    Raises:
        SystemExit: If finding is not a dict, or classification is missing or not allowed.
    """
    if not isinstance(finding, dict):
        raise SystemExit("HARD BLOCK: finding JSON must be a JSON object.")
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


# A redirect or proxy would carry the key and the code away from loopback.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect."""

    # Decline every HTTP redirect.
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        """Decline every HTTP redirect."""
        return None


# Send one request directly: no proxy, no redirect.
def _open(request: urllib.request.Request, timeout: int) -> HTTPResponse:
    """Send one request directly: no proxy, no redirect."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    return opener.open(request, timeout=timeout)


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


# Validate strict JSON reachability schema returned by the LLM.
def validate_model_response(raw_response: object) -> dict:
    """Validate and normalize the LLM reachability JSON response fail-closed.

    Rejects missing keys, non-boolean reachable flags, missing input_vector on
    reachable claims, or non-null poc_counterexample on unreachable claims.
    Strips any unrequested keys so the model cannot self-assert CONFIRMED status.

    Args:
        raw_response (object): Decoded JSON value from the model message content.

    Returns:
        dict: Normalized dict containing only validated reachability keys.

    Raises:
        ValueError: If any schema invariant is violated.
    """
    if not isinstance(raw_response, dict):
        raise ValueError("model response must be a JSON object")
    trace = raw_response.get("step_by_step_execution_trace")
    if not isinstance(trace, str) or not trace.strip():
        raise ValueError("model response must include non-empty string 'step_by_step_execution_trace'")
    reachable = raw_response.get("reachable")
    if not isinstance(reachable, bool):
        raise ValueError("model response 'reachable' must be a strict boolean")
    poc = raw_response.get("poc_counterexample")
    if reachable:
        if not isinstance(poc, dict) or not isinstance(poc.get("input_vector"), dict):
            raise ValueError(
                "model response with reachable=true must include object 'poc_counterexample' with dict 'input_vector'"
            )
    elif poc is not None:
        raise ValueError("model response with reachable=false must set 'poc_counterexample' to null")
    return {
        "step_by_step_execution_trace": trace,
        "reachable": reachable,
        "poc_counterexample": poc,
    }


# Stamp non-overridable epistemic status and artifact hashes onto model output.
def stamp_epistemic_envelope(
    verdict: dict,
    *,
    model: str,
    finding: dict,
    code_slice: str,
) -> dict:
    """Attach mandatory TEST_GENERATED/SUSPECTED status and SHA-256 provenance.

    Args:
        verdict (dict): Validated reachability verdict from validate_model_response.
        model (str): Model identifier string.
        finding (dict): Input finding JSON dictionary.
        code_slice (str): Input minimal source slice string.

    Returns:
        dict: Copy of verdict stamped with epistemic status and provenance hashes.
    """
    finding_bytes = json.dumps(finding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    slice_bytes = code_slice.encode("utf-8")
    return {
        **verdict,
        "evidence_status": "SUSPECTED",
        "verification": "TEST_GENERATED",
        "deterministic_verdict_required": True,
        "provenance": {
            "model": model,
            "finding_sha256": hashlib.sha256(finding_bytes).hexdigest(),
            "slice_sha256": hashlib.sha256(slice_bytes).hexdigest(),
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    }


# Query loopback LLM server and parse the strict JSON reachability response.
def query_endpoint(
    endpoint: str, model: str, finding: dict, code_slice: str, timeout: int, api_key: str | None = None,
    raw_output: Path | None = None,
    max_tokens: int | None = None,
) -> dict:
    """Submit minimal finding + slice to a loopback OpenAI-compatible server.

    Args:
        endpoint (str): Loopback chat-completions URL.
        model (str): Model identifier string.
        finding (dict): Finding JSON dictionary.
        code_slice (str): Minimal source slice string.
        timeout (int): Request timeout in seconds.
        api_key (str | None): Sent as a bearer token when the server requires one.
        raw_output (Path | None): Save the server's answer here before validating it.
        max_tokens (int | None): Longest answer allowed. Unset leaves it to the server.

    Returns:
        dict: Validated reachability JSON verdict stamped with epistemic metadata.

    Raises:
        ValueError: If endpoint is non-loopback, response exceeds limit, or JSON shape is invalid.
    """
    _validate_loopback_endpoint(endpoint)
    payload = build_payload(model, finding, code_slice)
    if max_tokens:
        payload["max_tokens"] = max_tokens
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers)
    with _open(req, timeout) as resp:
        raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw_bytes) > MAX_RESPONSE_BYTES:
            raise ValueError("endpoint response exceeds byte limit")
        if raw_output:
            raw_output.write_bytes(raw_bytes)
        raw = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("choices"), list) or not raw["choices"]:
        raise ValueError("invalid chat-completions response shape")
    content = raw["choices"][0].get("message", {}).get("content")
    if not isinstance(content, str):
        raise ValueError("missing message content in chat-completions response")
    validated = validate_model_response(json.loads(content))
    return stamp_epistemic_envelope(validated, model=model, finding=finding, code_slice=code_slice)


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
    parser.add_argument("--model", default="qwen4-cyber")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--api-key-file", help="File holding the local server's API key.")
    parser.add_argument("--local-offline", action="store_true", help="Set only for local workstation GPUs.")
    parser.add_argument("--max-tokens", type=int, help="Longest answer allowed.")
    parser.add_argument("--raw-output", type=Path, help="Also save the server's unvalidated answer here.")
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

    api_key = Path(args.api_key_file).read_text(encoding="utf-8").strip() if args.api_key_file else None
    result = query_endpoint(args.endpoint, args.model, finding, code_slice, args.timeout, api_key, args.raw_output, args.max_tokens)
    Path(args.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
