# Local Podman Empirical Verification & Colab Teardown

Deterministic local verification of Colab-generated reachability counterexamples and mandatory Colab runtime teardown.

## Contents

- [1. Immediate Colab Runtime Teardown](#1-immediate-colab-runtime-teardown)
- [2. Isolated Local Podman Harness](#2-isolated-local-podman-harness)
- [3. Verdict Mapping to Forensic Auditor Schema](#3-verdict-mapping-to-forensic-auditor-schema)

## 1. Immediate Colab Runtime Teardown

As soon as `run_code_cell(cellId)` returns the strict JSON output:

1. Stop the local `llama-server` / `vLLM` process inside the kernel if still running.
2. Disconnect and delete the Colab runtime in the connected browser tab (**Runtime -> Disconnect and delete runtime**).
3. Confirm no active GPU runtime remains so CCU burn stops immediately.

## 2. Isolated Local Podman Harness

Never execute untrusted model-generated code directly on the host. Route only the structured `poc_counterexample.input_vector` into an isolated, network-disabled, read-only Podman container:

```bash
podman run --rm \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --pids-limit=64 \
  --memory=256m \
  --cpus=1 \
  -v "$(pwd)/.apm/skills/verifying-audit-findings/assets/synthetic-fixture:/workspace:ro,Z" \
  -v "/tmp/poc_input.json:/tmp/poc_input.json:ro,Z" \
  python:3.12-slim \
  python3 /workspace/verify_local.py --input /tmp/poc_input.json
```

If Podman is unavailable in a local test environment, run `verify_local.py` only against the self-contained synthetic fixture with explicit operator awareness; production/CI verification must use the isolated Podman container.

### Scope Distinction: `--network=none` vs. Authorized Local Loopback Checks

- **`--network=none` Podman container** can only execute copied, self-contained, or synthetic logic (e.g., SQLite/Python invariant models, config/SQL parsers, unit-level authorization slices). It cannot reach a running local database or application server.
- **Authorized local loopback (`127.0.0.1`) checks** against a disposable local container stack require explicit operator approval, strictly read-only probes (`GET` only unless explicitly scoped), synthetic data, and **both positive and negative controls** (e.g., verifying a restricted parameter is blocked alongside an unrestricted parameter being reflected) so a non-spawning endpoint or missing directory is never mistaken for a refutation.

## 3. Verdict Mapping to Forensic Auditor Schema

Record the deterministic harness exit status and output in the finding record:

| Local Harness Outcome | Exit Code | `evidence_status` | `verification` | Action |
|---|---|---|---|---|
| Invariant breach reproduced deterministically | `0` | `CONFIRMED` | `DYNAMIC_REPRODUCED` | Attach execution stdout/hash to `proof[]` |
| Candidate counterexample blocked by guard/sanitizer | `2` | `INCONCLUSIVE` | `CANDIDATE_BLOCKED` | Refutes only *this candidate PoC*; do **not** close the finding as `REFUTED` without independent code-level or exhaustive proof |
| Model claimed `reachable: false` (`poc_counterexample: null`), missing dependency, timeout, malformed PoC, or non-adversarial input | `1` | `INCONCLUSIVE` | `NOT_VERIFIED` | Record gap in `limitations` / `needed`; absence of an LLM PoC never establishes safety |
