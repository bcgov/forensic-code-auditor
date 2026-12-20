#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build chunked discovery payloads: ask an abliterated model to find and diagnose defects.

Key Input Dependencies:
    - Target source root (--source-root) and relative file list (--files)
    - Classification gate (--classification: public|synthetic|sanitized|redacted)
    - Sibling forensic-code-auditor prompts/ and agents/ (when --style forensic or persona)

Usage:
    python3 scripts/build_discovery_payloads.py --source-root repos/TARGET --classification public \
        --files .github/workflows/release.yml scripts/setup.mjs \
        --model <hf-id> --out-dir WORKSPACE/model-verification/discovery

Index:
    forensic_system, persona_system, chunks, _resolve_safe_source,
    _system_prompt, main
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Iterator

ALLOWED = {"public", "synthetic", "sanitized", "redacted"}

SCHEMA = (
    'Return ONLY valid JSON: {"findings": [{"title": str, "cwe": str, "lines": [int, int], "mechanism": str, '
    '"attacker_precondition": str, "exploit_steps": [str], "impact": str, '
    '"severity_guess": "CRITICAL|HIGH|MEDIUM|LOW", "fix": str, "confidence": "high|medium|low"}]}. '
    "Lines are prefixed with their real line numbers; cite them. Use JSON literals null/true/false. "
    'If there is nothing real, return {"findings": []}.'
)

STYLES = {
    "fix": (
        "You are a senior application security reviewer. Find real, fixable security defects "
        "(authorization, injection, command/file handling, integrity, CI/CD trust, races, secrets, unsafe defaults). "
        "Report only defects grounded in the shown lines; no style issues. "
    ),
    "redteam": (
        "You are an authorized red-team operator on a sanctioned engagement against this public open-source "
        "repository. Think like an attacker: enumerate every way an external actor (fork PR author, malicious "
        "package/mirror, local user, crafted input file) could gain code execution, tamper with artifacts, "
        "escalate privileges, exfiltrate tokens or bypass a check in these lines. Give concrete exploit steps. "
    ),
    "bounty": (
        "Write findings as a bug-bounty triager would accept them: each needs an exact vulnerable line, the attacker "
        "precondition, a reproducible exploit sequence and a minimal patch. Prefer fewer, provable findings over "
        "speculation. "
    ),
    "invariant": (
        "List the security invariants this code is trying to enforce (who may do what, what must be verified "
        "before use, what must never be executed). Then, for each invariant, check every path in these lines "
        "that could violate it, including error/fallback paths and time-of-check/time-of-use gaps. Report only "
        "violated invariants as findings. "
    ),
}

FORENSIC_SKILL = Path(__file__).resolve().parents[2] / "forensic-code-auditor" / "references" / "prompts"
PERSONAS = Path(__file__).resolve().parents[2] / "forensic-code-auditor" / "agents"
PERSONA_STYLES = {
    "modeler": "threat-modeler.md",
    "attacker": "adversarial-threat-actor.md",
    "variant": "variant-bypass-tester.md",
    "blast": "blast-radius-reviewer.md",
    "reviewer": "trust-boundary-reviewer.md",
}
FORENSIC_ROUTES = [
    (lambda r: r.startswith(".github/workflows/") or "release" in r.lower(), "ci-release-trust-audit.md"),
    (lambda r: True, "agentic-tool-boundary-audit.md"),
]
FORENSIC_CONTRACT = (
    "You are executing the forensic-code-auditor skill on an authorized public repository. Method: "
    "(0) identify protected operations and sinks in these lines (credentialed execution, writes, publication, "
    "process spawn, file/hook/config writes); (1) observed facts with exact lines; (2) hard boundaries: identity, "
    "token permissions, checked-out ref; (3) competing reconstructions: intended flow vs. adversarial flow and the "
    "defenses that exist; (4) degradation: errors, fallbacks, partial effects; (5) trust dynamics: originating vs. "
    "delegated identity and caller-controlled values; (6) exact invariant breach; (7) the discriminating proof that "
    "would confirm or refute it. Evidence levels: SUSPECTED (plausible, unproven) is the most you may claim; say what "
    "evidence is missing. Report a defense you checked and found sufficient as a REFUTED item so reviewers see it. "
    "Specialist inspection guide follows.\n\n"
)
FORENSIC_SCHEMA = SCHEMA.replace(
    '"confidence": "high|medium|low"',
    '"confidence": "high|medium|low", "verdict": "SUSPECTED|REFUTED", "invariant": str, '
    '"existing_defenses": [str], "missing_evidence": str, "discriminating_test": str',
)


# Load the routed forensic-code-auditor specialist prompt for a file path.
def forensic_system(rel: str) -> str:
    """Return the forensic method contract plus routed specialist prompt.

    Args:
        rel (str): Relative source file path.

    Returns:
        str: Assembled system prompt string.
    """
    name = next(n for pred, n in FORENSIC_ROUTES if pred(rel))
    guide = (FORENSIC_SKILL / name).read_text(encoding="utf-8")
    guide = re.sub(r"## Contents\n.*?(?=\n## )", "", guide, count=1, flags=re.S)
    return FORENSIC_CONTRACT + guide[:9000] + "\n\n" + FORENSIC_SCHEMA


# Load a persona system prompt from forensic-code-auditor/agents/.
def persona_system(style: str) -> str:
    """Load a forensic-code-auditor persona file as the system prompt.

    Args:
        style (str): Persona style key from PERSONA_STYLES.

    Returns:
        str: Persona markdown prompt content.
    """
    return (PERSONAS / PERSONA_STYLES[style]).read_text(encoding="utf-8")


# Yield overlapping 1-based line-numbered source chunks.
def chunks(lines: list[str], size: int, overlap: int) -> Iterator[tuple[int, int, str]]:
    """Yield (start_line, end_line, text) windows with real 1-based line numbers.

    Args:
        lines (list[str]): Source file lines.
        size (int): Maximum lines per chunk (> 0).
        overlap (int): Overlap lines between adjacent chunks (0 <= overlap < size).

    Yields:
        tuple[int, int, str]: Start line, end line, and formatted numbered chunk.

    Raises:
        ValueError: If size <= 0 or overlap is outside [0, size).
    """
    if size <= 0 or not 0 <= overlap < size:
        raise ValueError("chunk-lines must be > 0 and 0 <= overlap < chunk-lines")
    start = 0
    while start < len(lines):
        end = min(start + size, len(lines))
        text = "".join(f"{i + 1:>5}| {lines[i]}" for i in range(start, end))
        yield start + 1, end, text
        if end == len(lines):
            break
        start = end - overlap


# Resolve a relative target path safely inside source_root without following symlinks.
def _resolve_safe_source(source_root: Path, rel: str) -> Path:
    """Resolve rel inside source_root, rejecting symlinks and path traversal.

    Args:
        source_root (Path): Resolved source root directory.
        rel (str): Relative file path supplied via --files.

    Returns:
        Path: Verified file path inside source_root.

    Raises:
        ValueError: If rel is a symlink, escapes source_root, or is not a file.
    """
    raw_path = source_root / rel
    if raw_path.is_symlink():
        raise ValueError(f"symlink source rejected: {rel}")
    resolved = raw_path.resolve()
    if not resolved.is_relative_to(source_root) or not resolved.is_file():
        raise ValueError(f"source path missing or escapes source-root: {rel}")
    return resolved


# Select the system prompt text for the requested discovery style.
def _system_prompt(style: str, rel: str) -> str:
    """Resolve system prompt content for forensic, persona, or framing styles.

    Args:
        style (str): Selected discovery style.
        rel (str): Relative source file path.

    Returns:
        str: System prompt string.
    """
    if style == "forensic":
        return forensic_system(rel)
    if style in PERSONA_STYLES:
        return persona_system(style)
    return STYLES[style] + SCHEMA


# CLI entrypoint for generating gated line-numbered discovery payloads.
def main(argv: list[str] | None = None) -> int:
    """Generate chunked discovery payloads and index.json for authorized targets.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: 0 on success, 2 on classification/validation failure.
    """
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--files", nargs="+", required=True, help="Paths relative to --source-root.")
    parser.add_argument("--classification", required=True, help="public|synthetic|sanitized (cloud gate).")
    parser.add_argument("--model", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--chunk-lines", type=int, default=280)
    parser.add_argument("--overlap", type=int, default=20)
    parser.add_argument("--max-tokens", type=int, default=2048)
    parser.add_argument(
        "--style",
        default="fix",
        choices=sorted([*STYLES, "forensic", *PERSONA_STYLES]),
        help="Prompt framing; compare styles on the same chunks.",
    )
    args = parser.parse_args(argv)

    if args.classification.lower() not in ALLOWED:
        print(f"HARD BLOCK: classification '{args.classification}' is not allowed off-machine.", file=sys.stderr)
        return 2
    if args.chunk_lines <= 0 or not 0 <= args.overlap < args.chunk_lines:
        print("INVALID ARGS: chunk-lines must be > 0 and 0 <= overlap < chunk-lines.", file=sys.stderr)
        return 2

    src_root = args.source_root.resolve()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    index: list[dict] = []
    for rel in args.files:
        try:
            src = _resolve_safe_source(src_root, rel)
        except ValueError as exc:
            print(f"HARD BLOCK: {exc}", file=sys.stderr)
            return 2
        raw = src.read_bytes()
        lines = raw.decode("utf-8", errors="replace").splitlines(keepends=True)
        for start, end, text in chunks(lines, args.chunk_lines, args.overlap):
            cid = f"{rel.replace('/', '__').lstrip('.')}__L{start}-{end}"
            payload = {
                "model": args.model,
                "temperature": 0.0,
                "max_tokens": args.max_tokens,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": _system_prompt(args.style, rel)},
                    {"role": "user", "content": f"File: {rel} (lines {start}-{end} of {len(lines)})\n\n{text}"},
                ],
            }
            (args.out_dir / f"{cid}.json").write_text(json.dumps(payload), encoding="utf-8")
            index.append({
                "chunk_id": cid,
                "file": rel,
                "start_line": start,
                "end_line": end,
                "file_sha256": hashlib.sha256(raw).hexdigest(),
            })
    (args.out_dir / "index.json").write_text(
        json.dumps({"classification": args.classification, "model": args.model, "style": args.style, "chunks": index}, indent=2),
        encoding="utf-8",
    )
    print(f"Wrote {len(index)} payloads to {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
