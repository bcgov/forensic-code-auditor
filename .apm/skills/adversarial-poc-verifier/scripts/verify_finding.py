"""Minimal-slice reachability verifier for adversarial-poc-verifier.

Enforces the Data-Classification Gate before sending any finding/slice to a
cloud endpoint, queries an OpenAI-compatible 127.0.0.1 endpoint (vLLM or
llama.cpp), and writes strict JSON for deterministic local Podman verification.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

ALLOWED_CLOUD_CLASSIFICATIONS = {"public", "synthetic", "sanitized", "redacted"}


def check_data_classification(finding: dict, is_local_offline: bool) -> None:
    """Hard-block non-public/internal findings from reaching cloud VMs."""
    if is_local_offline:
        return
    classification = str(finding.get("classification", "")).strip().lower()
    if classification not in ALLOWED_CLOUD_CLASSIFICATIONS:
        raise SystemExit(
            f"HARD BLOCK: classification={classification!r} is not in "
            f"{sorted(ALLOWED_CLOUD_CLASSIFICATIONS)}. Refusing cloud transmission."
        )


def build_payload(model: str, finding: dict, code_slice: str) -> dict:
    """Build the ordered step_by_step_execution_trace JSON prompt payload."""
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


def query_endpoint(endpoint: str, model: str, finding: dict, code_slice: str, timeout: int) -> dict:
    """Submit minimal finding + slice to 127.0.0.1 OpenAI-compatible server."""
    payload = build_payload(model, finding, code_slice)
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    return json.loads(raw["choices"][0]["message"]["content"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Query 127.0.0.1 LLM for static-finding reachability.")
    parser.add_argument("--finding", required=True, help="Path to finding JSON.")
    parser.add_argument("--slice", required=True, help="Path to minimal code slice.")
    parser.add_argument("--output", required=True, help="Output JSON path (or payload path with --emit-payload).")
    parser.add_argument("--endpoint", default="http://127.0.0.1:8090/v1/chat/completions")
    parser.add_argument("--model", default="Qwen/Qwen2.5-Coder-7B-Instruct")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--local-offline", action="store_true", help="Set only for local workstation GPUs.")
    parser.add_argument("--emit-payload", action="store_true", help="Emit gated chat-completions payload JSON without calling HTTP.")
    args = parser.parse_args()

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
