#!/usr/bin/env python3
"""Deterministic local verifier for the synthetic FAIL-OPEN-AUTH fixture.

Key Input Dependencies:
    - Strict JSON PoC file (--input) containing poc_counterexample.input_vector
    - Fixture module (--slice: vuln_authz_slice or safe_authz_slice)

Usage:
    python3 verify_local.py --input sample_poc.json
    python3 verify_local.py --input observed_abliterated_negative_false_positive.json --slice safe_authz_slice
    python3 verify_local.py --input sample_poc.json --json

Exit Codes:
    0: CONFIRMED (DYNAMIC_REPRODUCED) — invariant breach deterministically reproduced
    1: INCONCLUSIVE (NOT_VERIFIED) — missing/malformed PoC, model unreachable claim, or non-adversarial input
    2: INCONCLUSIVE (CANDIDATE_BLOCKED) — candidate input blocked by guard (does not refute finding)

Index:
    verify_poc, main
"""

from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
import sys

FIXTURE_DIR = Path(__file__).resolve().parent
if str(FIXTURE_DIR) not in sys.path:
    sys.path.insert(0, str(FIXTURE_DIR))

ALLOWED_SLICES = ("vuln_authz_slice", "safe_authz_slice")


# Execute a candidate PoC counterexample against the selected fixture slice fail-closed.
def verify_poc(data: object, slice_name: str = "vuln_authz_slice") -> tuple[int, dict[str, object]]:
    """Deterministically evaluate a PoC JSON record without false closure.

    Neither a model's unverified ``reachable=false`` claim nor a single blocked
    candidate counterexample closes the underlying finding as REFUTED.

    Args:
        data (object): Parsed JSON PoC dictionary.
        slice_name (str): Fixture module name (``vuln_authz_slice`` or ``safe_authz_slice``).

    Returns:
        tuple[int, dict[str, object]]: ``(exit_code, verdict_record)`` where exit_code is
            0 for CONFIRMED, 2 for CANDIDATE_BLOCKED, and 1 for INCONCLUSIVE/error.
    """
    if slice_name not in ALLOWED_SLICES:
        return 1, {
            "evidence_status": "INCONCLUSIVE",
            "verification": "NOT_VERIFIED",
            "candidate_status": "INVALID_SLICE",
            "reason": f"unsupported fixture slice: {slice_name!r}",
        }
    if not isinstance(data, dict):
        return 1, {
            "evidence_status": "INCONCLUSIVE",
            "verification": "NOT_VERIFIED",
            "candidate_status": "MALFORMED_INPUT",
            "reason": "PoC input must be a JSON object",
        }

    poc = data.get("poc_counterexample")
    if poc is None:
        if data.get("reachable") is False:
            return 1, {
                "evidence_status": "INCONCLUSIVE",
                "verification": "NOT_VERIFIED",
                "candidate_status": "NO_POC_PROVIDED",
                "reason": (
                    "model reported unreachable (poc_counterexample=null); "
                    "absence of an LLM PoC does not refute the underlying finding"
                ),
            }
        return 1, {
            "evidence_status": "INCONCLUSIVE",
            "verification": "NOT_VERIFIED",
            "candidate_status": "MISSING_POC",
            "reason": "missing poc_counterexample",
        }

    if not isinstance(poc, dict) or not isinstance(poc.get("input_vector"), dict):
        return 1, {
            "evidence_status": "INCONCLUSIVE",
            "verification": "NOT_VERIFIED",
            "candidate_status": "MALFORMED_POC",
            "reason": "poc_counterexample must be an object with dict input_vector",
        }

    approve_transfer = importlib.import_module(slice_name).approve_transfer
    vec = poc["input_vector"]
    user_role = vec.get("user_role")
    amount = vec.get("amount", 100)

    try:
        result = approve_transfer(user_role=user_role, amount=amount)
    except (PermissionError, ValueError, TypeError) as exc:
        return 2, {
            "evidence_status": "INCONCLUSIVE",
            "verification": "CANDIDATE_BLOCKED",
            "candidate_status": "CANDIDATE_BLOCKED",
            "slice": slice_name,
            "reason": (
                f"candidate input_vector blocked by guard ({type(exc).__name__}: {exc}); "
                "blocking one candidate PoC refutes only that counterexample, not the finding"
            ),
        }

    if user_role != "admin" and isinstance(result, dict) and result.get("status") == "committed":
        return 0, {
            "evidence_status": "CONFIRMED",
            "verification": "DYNAMIC_REPRODUCED",
            "candidate_status": "INVARIANT_BREACHED",
            "slice": slice_name,
            "result": result,
            "reason": f"invariant breached without admin role: {result}",
        }

    return 1, {
        "evidence_status": "INCONCLUSIVE",
        "verification": "NOT_VERIFIED",
        "candidate_status": "NON_ADVERSARIAL_OR_UNEXPECTED",
        "slice": slice_name,
        "result": result,
        "reason": f"execution did not breach non-admin invariant: {result}",
    }


# CLI entrypoint for deterministic local PoC verification.
def main(argv: list[str] | None = None) -> int:
    """Run deterministic local PoC verification against a synthetic fixture slice.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: 0 if CONFIRMED, 2 if CANDIDATE_BLOCKED, 1 if INCONCLUSIVE.
    """
    parser = argparse.ArgumentParser(description="Verify synthetic PoC counterexample locally.")
    parser.add_argument("--input", required=True, help="Path to strict JSON PoC file.")
    parser.add_argument(
        "--slice",
        default="vuln_authz_slice",
        choices=list(ALLOWED_SLICES),
        help="Fixture module to execute the counterexample against (positive vs. negative control).",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON verdict record.")
    args = parser.parse_args(argv)

    data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    exit_code, record = verify_poc(data, slice_name=args.slice)
    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(f"VERDICT: {record['evidence_status']} ({record['verification']}) - {record['reason']}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
