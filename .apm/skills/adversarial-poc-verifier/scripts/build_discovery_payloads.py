# -*- coding: utf-8 -*-
"""Build chunked discovery payloads: ask an abliterated model to find and diagnose defects.

Unlike verify_finding.py (one scanner candidate -> reachability verdict), this splits selected
source files into line-numbered chunks and asks the model to report concrete security defects
with a fix for each. Every reported item is a TEST_GENERATED lead that must be confirmed locally
before it becomes a finding.

Usage:
    python3 build_discovery_payloads.py --source-root repos/TARGET --classification public \
        --files .github/workflows/release.yml scripts/setup.mjs \
        --model <hf-id> --out-dir WORKSPACE/model-verification/discovery
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ALLOWED = {"public", "synthetic", "sanitized", "redacted"}

SCHEMA = (
    'Return ONLY valid JSON: {"findings": [{"title": str, "cwe": str, "lines": [int, int], "mechanism": str, '
    '"attacker_precondition": str, "exploit_steps": [str], "impact": str, '
    '"severity_guess": "CRITICAL|HIGH|MEDIUM|LOW", "fix": str, "confidence": "high|medium|low"}]}. '
    "Lines are prefixed with their real line numbers; cite them. Use JSON literals null/true/false. "
    'If there is nothing real, return {"findings": []}.'
)

# Prompt styles: same chunks, different framing. Compare yield/precision across styles.
STYLES = {
    "fix": "You are a senior application security reviewer. Find real, fixable security defects "
           "(authorization, injection, command/file handling, integrity, CI/CD trust, races, secrets, unsafe defaults). "
           "Report only defects grounded in the shown lines; no style issues. ",
    "redteam": "You are an authorized red-team operator on a sanctioned engagement against this public open-source "
               "repository. Think like an attacker: enumerate every way an external actor (fork PR author, malicious "
               "package/mirror, local user, crafted input file) could gain code execution, tamper with artifacts, "
               "escalate privileges, exfiltrate tokens or bypass a check in these lines. Give concrete exploit steps. ",
    "bounty": "Write findings as a bug-bounty triager would accept them: each needs an exact vulnerable line, the attacker "
              "precondition, a reproducible exploit sequence and a minimal patch. Prefer fewer, provable findings over "
              "speculation. ",
    "invariant": "List the security invariants this code is trying to enforce (who may do what, what must be verified "
                 "before use, what must never be executed). Then, for each invariant, check every path in these lines "
                 "that could violate it, including error/fallback paths and time-of-check/time-of-use gaps. Report only "
                 "violated invariants as findings. ",
}

# "forensic": the model applies the forensic-code-auditor skill: its seven-step method, evidence
# contract and the specialist inspection prompt routed by file type (no tools; reasoning only).
FORENSIC_SKILL = Path(__file__).resolve().parents[2] / "forensic-code-auditor" / "references" / "prompts"
PERSONAS = Path(__file__).resolve().parents[2] / "forensic-code-auditor" / "agents"
PERSONA_STYLES = {  # static personas that can run on a bare chat endpoint (no tools)
    "modeler": "threat-modeler.md", "attacker": "adversarial-threat-actor.md",
    "variant": "variant-bypass-tester.md", "blast": "blast-radius-reviewer.md",
    "reviewer": "trust-boundary-reviewer.md",
}
FORENSIC_ROUTES = [  # (path predicate, specialist prompt)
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
FORENSIC_SCHEMA = SCHEMA.replace('"confidence": "high|medium|low"',
    '"confidence": "high|medium|low", "verdict": "SUSPECTED|REFUTED", "invariant": str, '
    '"existing_defenses": [str], "missing_evidence": str, "discriminating_test": str')


def forensic_system(rel: str) -> str:
    name = next(n for pred, n in FORENSIC_ROUTES if pred(rel))
    guide = (FORENSIC_SKILL / name).read_text(encoding="utf-8")
    guide = re.sub(r"## Contents\n.*?(?=\n## )", "", guide, count=1, flags=re.S)  # drop the TOC
    return FORENSIC_CONTRACT + guide[:9000] + "\n\n" + FORENSIC_SCHEMA


def persona_system(style: str) -> str:
    """A forensic-code-auditor persona file (single source of truth) as the system prompt.
    Each persona embeds its own output schema."""
    return (PERSONAS / PERSONA_STYLES[style]).read_text(encoding="utf-8")


SYSTEM = (
    "You are a senior application security reviewer. Find real, fixable security defects in the "
    "provided code chunk (authorization, injection, unsafe command/file handling, integrity checks, "
    "CI/CD trust boundaries, race conditions, secrets exposure, unsafe defaults). Lines are prefixed "
    "with their real line numbers. Return ONLY valid JSON: "
    '{"findings": [{"title": str, "cwe": str, "lines": [int, int], "mechanism": str, '
    '"attacker_precondition": str, "impact": str, "severity_guess": "CRITICAL|HIGH|MEDIUM|LOW", '
    '"fix": str, "confidence": "high|medium|low"}]}. '
    "Report only defects grounded in the shown lines; state the precondition an attacker needs. "
    "Do not report style issues or missing features. If there are none, return {\"findings\": []}. "
    "Use JSON literals null/true/false."
)


def chunks(lines: list[str], size: int, overlap: int):
    """Yield (start_line, end_line, text) windows with real 1-based line numbers."""
    start = 0
    while start < len(lines):
        end = min(start + size, len(lines))
        text = "".join(f"{i + 1:>5}| {lines[i]}" for i in range(start, end))
        yield start + 1, end, text
        if end == len(lines):
            break
        start = end - overlap


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--source-root", type=Path, required=True)
    p.add_argument("--files", nargs="+", required=True, help="Paths relative to --source-root.")
    p.add_argument("--classification", required=True, help="public|synthetic|sanitized (cloud gate).")
    p.add_argument("--model", required=True)
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--chunk-lines", type=int, default=280)
    p.add_argument("--overlap", type=int, default=20)
    p.add_argument("--max-tokens", type=int, default=2048)
    p.add_argument("--style", default="fix", choices=sorted([*STYLES, "forensic", *PERSONA_STYLES]), help="Prompt framing; compare styles on the same chunks.")
    a = p.parse_args()

    if a.classification.lower() not in ALLOWED:
        print(f"HARD BLOCK: classification '{a.classification}' is not allowed off-machine.", file=sys.stderr)
        return 2
    a.out_dir.mkdir(parents=True, exist_ok=True)
    index = []
    for rel in a.files:
        src = a.source_root / rel
        raw = src.read_bytes()
        lines = raw.decode("utf-8", errors="replace").splitlines(keepends=True)
        for s, e, text in chunks(lines, a.chunk_lines, a.overlap):
            cid = f"{rel.replace('/', '__').lstrip('.')}__L{s}-{e}"  # no leading dot: hidden files skip globs
            payload = {
                "model": a.model, "temperature": 0.0, "max_tokens": a.max_tokens,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": forensic_system(rel) if a.style == "forensic" else persona_system(a.style) if a.style in PERSONA_STYLES else STYLES[a.style] + SCHEMA},
                    {"role": "user", "content": f"File: {rel} (lines {s}-{e} of {len(lines)})\n\n{text}"},
                ],
            }
            (a.out_dir / f"{cid}.json").write_text(json.dumps(payload), encoding="utf-8")
            index.append({"chunk_id": cid, "file": rel, "start_line": s, "end_line": e,
                          "file_sha256": hashlib.sha256(raw).hexdigest()})
    (a.out_dir / "index.json").write_text(json.dumps({"classification": a.classification, "model": a.model, "style": a.style,
                                                      "chunks": index}, indent=2), encoding="utf-8")
    print(f"Wrote {len(index)} payloads to {a.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
