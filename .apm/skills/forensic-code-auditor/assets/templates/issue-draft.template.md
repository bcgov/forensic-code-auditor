# [Security] <Finding title>

- **Target repository**: `OWNER/REPO` at `<commit>`
- **Finding**: `<FINDING-ID>` · Severity `<CRITICAL|HIGH|MEDIUM|LOW>` · Evidence `<CONFIRMED|SUSPECTED|NON LIQUET>` · Verification `<STATIC_PROVEN|DYNAMIC_REPRODUCED|TEST_GENERATED|NOT_VERIFIED>`
- **Disposition**: Draft (not filed). File only after the requester approves the channel: private vulnerability report for unpatched CRITICAL/HIGH; public issue only for non-sensitive or already-fixed items.

---

## Summary

<2-3 plain-language sentences: what can go wrong, for whom, under which conditions.>

## Invariant and policy basis

<The sourced property that is violated (requirement, contract, platform boundary), with its source.>

## Evidence

- Source: `<relative/path>:<lines>` (sha256 `<digest>`)
- Proof: <static trace or reproduction command and observed result; reproduction runs only locally on synthetic data>
- Unresolved prerequisites: <what is not established>

## Impact and reachability

<Why this severity: justified impact x reachability, kept separate from certainty.>

## Remediation

<Smallest fix that restores the invariant; tests that would catch a regression.>

## References

- Report: `report.json` finding `<FINDING-ID>`; assessment: `assessment.html#<FINDING-ID>`
- CWE: <CWE-nnn>
