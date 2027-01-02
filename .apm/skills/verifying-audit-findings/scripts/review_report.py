#!/usr/bin/env python3
"""Query a loopback OpenAI-compatible model to review or challenge an audit report.json.

Key Input Dependencies:
    - Canonical audit report (--report) or pre-scoped JSON evidence (--review-input)
    - Loopback Chat Completions endpoint selected by --backend or overridden by --endpoint
    - Optional API key via --api-key-file or --keydir-file (reads <dir>/key)

Usage:
    python3 scripts/review_report.py --report ../security-audits/TARGET/report.json --local-offline
    python3 scripts/review_report.py --review-input evidence.json --backend mlx --local-offline
    python3 scripts/review_report.py --report report.json --model qwen4-cyber --keydir-file /path/to/keydir.txt --local-offline
    python3 scripts/review_report.py --report report.json --api-key-file /path/to/key --output review.md --local-offline

Index:
    _validate_loopback, _NoRedirect, _resolve_api_key, _strip_hashes,
    compact_report_for_review, build_messages, query_review,
    format_review_markdown, main, _run_review
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import re
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_RESPONSE_BYTES = 2_000_000
BACKEND_DEFAULTS = {
    "llama-cpp": ("http://127.0.0.1:8090/v1/chat/completions", "qwen4-cyber"),
    "mlx": ("http://127.0.0.1:8091/v1/chat/completions", "default_model"),
}
DEFAULT_SYSTEM_PROMPT = (
    "You are an independent forensic security challenger reviewing an audit report. "
    "Challenge weak assumptions, check cited evidence and existing safeguards, and prioritize "
    "defensive remediations. Keep the review read-only and omit exploitation or reproduction steps. "
    "Do not claim findings are confirmed without citing evidence."
)


# Enforce Zero-Tunnel architecture: only loopback endpoints are permitted.
def _validate_loopback(endpoint: str) -> None:
    """Verify that endpoint uses http(s) bound strictly to a loopback host.

    Args:
        endpoint (str): OpenAI-compatible chat-completions URL.

    Raises:
        ValueError: If scheme is not http/https or hostname is not loopback.
    """
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in LOOPBACK_HOSTS:
        raise ValueError(f"Zero-Tunnel violation: endpoint host must be loopback, got {endpoint!r}")


# Refuse every HTTP redirect so bearer tokens and report contents never leave loopback.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """HTTP redirect handler that rejects all redirects."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        """Return None to prevent urllib from following redirects."""
        return None


# Resolve optional bearer API key from --api-key-file or --keydir-file (<dir>/key).
def _resolve_api_key(api_key_file: Path | None, keydir_file: Path | None) -> str | None:
    """Load the local server API key from a direct file or key-directory pointer file.

    Args:
        api_key_file (Path | None): Direct path to a key file.
        keydir_file (Path | None): Path to a file containing the directory path holding ``key``.

    Returns:
        str | None: Stripped API key string, or None if neither option is provided.
    """
    if api_key_file is not None:
        return api_key_file.read_text(encoding="utf-8").strip()
    if keydir_file is not None:
        key_dir = Path(keydir_file.read_text(encoding="utf-8").strip())
        return (key_dir / "key").read_text(encoding="utf-8").strip()
    return None


# Strip repetitive 64-hex sha256 fields while keeping paths, lines, and structure intact.
def _strip_hashes(obj: object) -> object:
    """Recursively remove 'sha256' keys from nested dicts/lists to save prompt tokens.

    Args:
        obj (object): Parsed JSON value.

    Returns:
        object: Copy with 'sha256' keys omitted.
    """
    if isinstance(obj, dict):
        return {k: _strip_hashes(v) for k, v in obj.items() if k != "sha256"}
    if isinstance(obj, list):
        return [_strip_hashes(x) for x in obj]
    return obj


# Compact a schema-v2 report.json: whole findings, summarized scope, no hashes or per-operation dossiers.
def compact_report_for_review(report_text: str) -> str:
    """Produce a smaller digest of report.json that keeps each finding's proof and policy basis.

    Args:
        report_text (str): Raw JSON text of report.json.

    Returns:
        str: Compact JSON string. Its size still grows with the number of findings.
    """
    data = json.loads(report_text)
    if not isinstance(data, dict):
        return report_text
    scope_limitations = {
        c.get("category"): c.get("limitations")
        for c in (data.get("scope") or {}).get("categories", [])
        if isinstance(c, dict) and c.get("limitations")
    }
    compact = {
        "assurance": data.get("assurance"),
        "conclusion": data.get("conclusion"),
        "operations_count": len(data.get("operations") or []),
        "scope_limitations": scope_limitations,
        "findings": _strip_hashes(data.get("findings") or []),
    }
    return json.dumps(compact, separators=(",", ":"))


# Build the chat-completions messages list for report review.
def build_messages(report_text: str, prompt: str | None = None) -> list[dict[str, str]]:
    """Construct system and user messages for reviewing an audit report.

    Args:
        report_text (str): Raw text of report.json.
        prompt (str | None): Optional custom user instruction.

    Returns:
        list[dict[str, str]]: OpenAI-compatible messages list.
    """
    instruction = prompt.strip() if prompt else "Investigate this audit report:"
    return [
        {"role": "system", "content": DEFAULT_SYSTEM_PROMPT},
        {"role": "user", "content": f"{instruction}\n\n{report_text}"},
    ]


# Submit the report review request to the loopback OpenAI-compatible server.
def query_review(
    endpoint: str,
    model: str,
    report_text: str,
    *,
    timeout: int = 300,
    max_tokens: int = 4096,
    temperature: float = 0.2,
    api_key: str | None = None,
    prompt: str | None = None,
    mlx_no_thinking: bool = False,
) -> str:
    """Query a loopback chat-completions endpoint and return the assistant message content.

    Args:
        endpoint (str): Loopback chat-completions URL.
        model (str): Model identifier string.
        report_text (str): Contents of report.json.
        timeout (int): Request timeout in seconds.
        max_tokens (int): Maximum completion tokens.
        temperature (float): Sampling temperature.
        api_key (str | None): Optional bearer token.
        prompt (str | None): Optional custom user instruction.
        mlx_no_thinking: Ask MLX-LM to disable thinking in the chat template.

    Returns:
        str: Model reply text.

    Raises:
        ValueError: If endpoint is non-loopback, response exceeds limit, or shape is invalid.
    """
    _validate_loopback(endpoint)
    payload = {
        "model": model,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "messages": build_messages(report_text, prompt=prompt),
    }
    if mlx_no_thinking:
        payload["chat_template_kwargs"] = {"enable_thinking": False}
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace").strip()
        hint = ""
        if "context size" in body.lower():
            hint = (
                "\nThe prompt plus the answer did not fit in the server's context. Another request running at the "
                "same time also uses it up. Start llama-server with --parallel 1, wait for other requests to finish, "
                "or raise -c."
            )
        raise RuntimeError(f"HTTP {exc.code} from {endpoint}: {body}{hint}") from exc
    if len(raw_bytes) > MAX_RESPONSE_BYTES:
        raise ValueError("endpoint response exceeds byte limit")
    raw = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("choices"), list) or not raw["choices"]:
        raise ValueError("invalid chat-completions response shape")
    choice = raw["choices"][0]
    content = choice.get("message", {}).get("content")
    truncated = choice.get("finish_reason") == "length"
    if not isinstance(content, str) or not content.strip():
        if truncated:
            raise ValueError("The model reached its output limit before returning a final answer. "
                             "Raise --max-tokens and run again.")
        raise ValueError("missing message content in chat-completions response")
    if truncated:
        content += "\n\n**Incomplete: the model reached its output limit. Raise --max-tokens and run again.**"
    return content


# Wrap raw model output in a non-authoritative TEST_GENERATED Markdown header.
def format_review_markdown(content: str, *, model: str, report_path: Path, report_sha256: str) -> str:
    """Prepend epistemic provenance metadata to a model-generated report review.

    Args:
        content (str): Raw model reply text.
        model (str): Model identifier string.
        report_path (Path): Path to the reviewed report.json.
        report_sha256 (str): SHA-256 hex digest of report.json.

    Returns:
        str: Formatted Markdown document with TEST_GENERATED banner.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = (
        f"<!-- evidence_status: SUSPECTED | verification: TEST_GENERATED | model: {model} | "
        f"report_sha256: {report_sha256} | timestamp_utc: {ts} -->\n"
        f"> **Non-Authoritative Model Review (`TEST_GENERATED`)**: Generated by `{model}` against "
        f"`{report_path.name}` (`{report_sha256[:12]}`). Treat all claims as leads until verified.\n\n"
    )
    return header + content.rstrip() + "\n"


# CLI entrypoint for querying a local loopback model to review report.json.
def main(argv: list[str] | None = None) -> int:
    """Run the review_report CLI.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: 0 on success, 1 when the review could not be produced.
    """
    parser = argparse.ArgumentParser(description="Ask a local 127.0.0.1 LLM to review an audit report.json.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--report", type=Path, help="Path to canonical audit report JSON.")
    source.add_argument("--review-input", type=Path,
                        help="Path to an approved, already scoped JSON object. Preserves its evidence fields.")
    parser.add_argument("--backend", choices=tuple(BACKEND_DEFAULTS), default="llama-cpp",
                        help="Select the default loopback endpoint and model ID.")
    parser.add_argument("--endpoint", help="Override the backend's loopback Chat Completions URL.")
    parser.add_argument("--model", help="Override the backend's served model ID.")
    parser.add_argument("--api-key-file", type=Path, help="Direct path to the local server API key file.")
    parser.add_argument("--keydir-file", type=Path, help="Path to a file containing the directory holding 'key'.")
    parser.add_argument("--prompt", help="Optional custom user instruction.")
    parser.add_argument("--mlx-no-thinking", action="store_true",
                        help="Ask a compatible MLX-LM chat template to return a direct answer.")
    parser.add_argument("--output", type=Path, help="Optional Markdown path (defaults to <report_dir>/model-verification/<model>-report-review.md).")
    parser.add_argument("--max-tokens", type=int, default=4096)
    parser.add_argument("--temperature", type=float, default=0.2)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--raw-report", action="store_true", help="Send full uncompacted report.json (requires large context window).")
    parser.add_argument("--local-offline", action="store_true", help="Required acknowledgement that inference is local/offline only.")
    args = parser.parse_args(argv)

    if args.mlx_no_thinking and args.backend != "mlx":
        parser.error("--mlx-no-thinking requires --backend mlx.")
    if args.review_input is not None and args.raw_report:
        parser.error("--raw-report applies only to --report.")

    if not args.local_offline:
        raise SystemExit("HARD BLOCK: review_report.py is local-offline only; pass --local-offline to confirm no cloud transmission.")

    endpoint, model = BACKEND_DEFAULTS[args.backend]
    if args.endpoint is None:
        args.endpoint = endpoint
    if args.model is None:
        args.model = model

    try:
        return _run_review(args)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ERROR: no review was produced. {exc}", file=sys.stderr)
        return 1


# Read the report, query the model, then print and save its review.
def _run_review(args: argparse.Namespace) -> int:
    """Produce one review from parsed CLI arguments.

    Args:
        args (argparse.Namespace): Parsed options from main.

    Returns:
        int: 0 on success.
    """
    input_path = args.review_input if args.review_input is not None else args.report
    report_bytes = input_path.read_bytes()
    report_text = report_bytes.decode("utf-8")
    report_sha = hashlib.sha256(report_bytes).hexdigest()
    if args.review_input is not None:
        if not isinstance(json.loads(report_text), dict):
            raise ValueError("--review-input requires a JSON object.")
        prompt_body = report_text
    else:
        prompt_body = report_text if args.raw_report else compact_report_for_review(report_text)
    api_key = _resolve_api_key(args.api_key_file, args.keydir_file)

    print("Waiting for the model. This can take a few minutes and prints nothing until it is done.", file=sys.stderr)
    content = query_review(
        args.endpoint,
        args.model,
        prompt_body,
        timeout=args.timeout,
        max_tokens=args.max_tokens,
        temperature=args.temperature,
        api_key=api_key,
        prompt=args.prompt,
        mlx_no_thinking=args.mlx_no_thinking,
    )
    rendered = format_review_markdown(content, model=args.model, report_path=input_path, report_sha256=report_sha)
    model_label = re.sub(r"[^A-Za-z0-9._-]+", "-", args.model).strip(".-")[:80]
    if model_label != args.model or not model_label:
        model_digest = hashlib.sha256(args.model.encode("utf-8")).hexdigest()[:12]
        model_label = f"{model_label or 'model'}-{model_digest}"
    out_path = args.output or (input_path.parent / "model-verification" / f"{model_label}-report-review.md")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    print(rendered)
    print(f"[Saved TEST_GENERATED review to {out_path}]", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
