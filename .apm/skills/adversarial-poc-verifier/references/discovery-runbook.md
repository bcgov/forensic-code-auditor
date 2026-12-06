# Discovery runbook (abliterated model finds leads)

Use when the goal is to **find** defects, not to verify one scanner candidate. Personas, adjudication
rules and the lead ledger are owned by `forensic-code-auditor`
([output protocol §4](../../forensic-code-auditor/references/audit-output-protocol.md#4-model-assisted-verification-optional-gpu)).

## Build payloads

```bash
S=scripts/build_discovery_payloads.py
python3 $S --source-root repos/TARGET --classification public --files <paths...> \
  --model <hf-id> --style attacker --max-tokens 4096 --chunk-lines 200 --out-dir WS/model-verification/discovery/styles/attacker
```

| `--style` | System prompt | Use |
|---|---|---|
| `attacker` | `forensic-code-auditor/agents/adversarial-threat-actor.md` | Primary: offensive leads with tier, fix, regression test, coverage |
| `modeler` | `agents/threat-modeler.md` | Pre-pass: map hot spots to focus the attacker |
| `variant` | `agents/variant-bypass-tester.md` | After a patch: bypasses and same-pattern variants |
| `blast` | `agents/blast-radius-reviewer.md` | Assume-breach reach and hardening |
| `reviewer` | `agents/trust-boundary-reviewer.md` | Defensive: violated property, smallest fix, paired assertions |
| `forensic` | skill contract + specialist prompt routed by file type | Applies the forensic seven-step method |
| `redteam`, `bounty`, `invariant`, `fix` | inline framings | Comparison runs |

Persona styles embed their own JSON schema; give them `--max-tokens 4096` and 200-line sections so the
prompt plus answer fit a 16K context. The gate blocks any classification other than public, synthetic,
sanitized or redacted (exit 2).

## Run the batch

Run queries **immediately after `serve`**, back to back: an idle Colab session is reclaimed (observed
~35 min after the last query, with vLLM still running). Wrap each query in a timeout (`timeout 300`):
an occasional `colab exec` hangs without reaching the server; kill orphaned `colab exec` processes,
because the kernel runs one command at a time. Skip replies that already exist so a rerun retries only
failures.

## Observed (A100-40GB, Qwen3-Coder-30B-A3B abliterated, fp8, Dec 2026)

- `forensic` prompts (~7K tokens) took ~20-40s per section; short styles ~7-15s.
- About 1 in 6 `colab exec` calls hung until the timeout; reruns succeeded.
- Replies overclaim (most leads HIGH/SUSPECTED, attacker tier mislabelled); every lead goes through
  local adjudication into the ledger.
