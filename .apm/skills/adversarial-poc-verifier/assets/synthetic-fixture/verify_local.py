"""Deterministic local verifier for the synthetic FAIL-OPEN-AUTH fixture."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify synthetic PoC counterexample locally.")
    parser.add_argument("--input", required=True, help="Path to strict JSON PoC file.")
    parser.add_argument("--slice", default="vuln_authz_slice", choices=["vuln_authz_slice", "safe_authz_slice"],
                        help="Fixture module to execute the counterexample against (positive vs. negative control).")
    args = parser.parse_args()
    approve_transfer = importlib.import_module(args.slice).approve_transfer

    data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    poc = data.get("poc_counterexample")
    if poc is None:
        if data.get("reachable") is False:
            print("VERDICT: REFUTED (NOT_VERIFIED) - model reported unreachable (poc_counterexample=null)")
            return 0
        print("VERDICT: NON LIQUET (NOT_VERIFIED) - missing poc_counterexample")
        return 1

    vec = poc.get("input_vector", {})
    user_role = vec.get("user_role")
    amount = vec.get("amount", 100)

    try:
        result = approve_transfer(user_role=user_role, amount=amount)
    except (PermissionError, ValueError) as exc:
        print(f"VERDICT: REFUTED (DYNAMIC_REPRODUCED) - blocked by guard: {exc}")
        return 0

    if user_role != "admin" and result.get("status") == "committed":
        print(f"VERDICT: CONFIRMED (DYNAMIC_REPRODUCED) - invariant breached: {result}")
        return 0

    print(f"VERDICT: NON LIQUET (NOT_VERIFIED) - unexpected state: {result}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
