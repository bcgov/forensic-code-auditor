# Acceptance criteria

A review is acceptable only when all of the following hold; see
[instructions.md](../instructions.md) for the canonical contract and [TESTING.md](../TESTING.md)
for exact commands, gates and known limits.

- Discovery is recorded before conditional routing; unsupported/dynamic/excluded surfaces survive
  into the report rather than disappearing.
- Every ranked operation completes or explicitly marks unresolved all nine dossier items (invariant,
  entry points, policy provenance, execution trace, competing defenses, failure hypothesis,
  discriminating proof, classification, coverage).
- The [adversary-capability and bypass pass](adversary-capability-and-bypass.md) ran for each ranked
  operation; a control implemented only in an actor-controlled layer is reported as its own finding,
  not silently accepted because the developer's intended path looks correct.
- Evidence, verification, severity and assurance use only the canonical enums and stay independent of
  each other; `VERIFIED_SCOPE`/`NO_FINDINGS_IN_VERIFIED_SCOPE` are never claimed over unresolved
  coverage, uncertain findings, or a `value`/`lifecycle`/`policy` operation with no engaged
  `bypass_matrix` row.
- `python3 scripts/validate_report.py report.json --evidence-root WORKSPACE` prints `VALID`.
- `python3 -m unittest discover -s tests` passes (`TESTING.md` records current known gaps).
