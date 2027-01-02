---
name: comparing-audit-models
description: >-
  Researches, lists, switches between and compares local GGUF models (abliterated,
  uncensored, security-tuned and the originals) for code security auditing, running
  each on llama-server on 127.0.0.1 against the same planted, safe and
  prompt-injection cases. Use when choosing or comparing a local audit model,
  refreshing the model list, or switching the model that serves audit leads. Not
  for verifying one finding (use verifying-audit-findings) or auditing code
  (use forensic-code-auditor).
argument-hint: "[list|research|refresh|switch|compare|cleanup]"
allowed-tools: Bash, Read, Write, WebSearch, WebFetch
---

# Comparing Audit Models (`comparing-audit-models`)

Keeps a dated list of candidate models and tests them the same way, one at a time.

**Status: draft smoke test.** Main test: **discovery**, four planted flaws and one clean file, with the attacker prompt. Quick check: **verification**, six vulnerable/safe pairs. No listed model has been compared.

## Contents

- [Constraints](#constraints) • [Quick start](#quick-start) • [Workflow](#workflow) • [Verification](#verification) • [References](#references)

## Constraints

1. **Loopback and a key.** Models run on `llama-server` bound to `127.0.0.1` with an API key. No tunnels, no `0.0.0.0`, no server without a key. This is not a sandbox: the server runs as you.
2. **The owner downloads.** Give the name, publisher, size and licence, and get a yes first. `compare_models.py` refuses a file that does not match its approved SHA-256. GGUF only; never pickle files or `trust_remote_code`. Every model, in any format, meets [admission-criteria.md](references/admission-criteria.md).
3. **Some modified models follow planted text more readily.** Give any model no tools, no real keys and no private code during comparison.
4. **Claims are not results.** `assets/models.json` holds what others say. Only this skill's runs are results, written to ignored `temp/`, never into the skill.
5. **A model's verdict is a lead**, never a finding. Adjudication stays with `forensic-code-auditor`.
6. Test only code the user owns or may test.

## Quick start

```bash
python3 scripts/check_models.py                 # validate the list, offline
python3 scripts/check_models.py --online        # what changed on Hugging Face
python3 scripts/manage_models.py list           # folder, free space, size of each model
python3 scripts/manage_models.py set-dir DIR    # keep models somewhere else
python3 scripts/compare_models.py --ids ID1,ID2 --out temp/model-comparison
python3 scripts/manage_models.py remove ID      # preview; add --yes to delete
```

Models live in `DIR/ID/`. `DIR` defaults to `~/models/audit`; `--models-dir` or `AUDIT_MODELS_DIR` overrides it for one run.

## Workflow

1. **List.** Read `assets/models.json`. Say how old `last_refreshed` is.
2. **Research or refresh**, when asked or when it is over 30 days old: [researching-models.md](references/researching-models.md).
3. **Pick** with the user. Include the original of the same base (empty `modifications`) before saying what a modification did. Without it, compare deployments only. Only Qwen4 has one listed.
4. **Download and switch.** Ask where models should go (`manage_models.py where`), and check free space: [switching-models.md](references/switching-models.md).
5. **Compare.** Run `compare_models.py`. It checks size against memory (a rough guide) and then hashes, starts each model, runs both tests through `verifying-audit-findings` and stops it. Each run gets its own folder with a manifest and raw answers.
6. **Judge the leads.** Nothing counts as found until a person reads it. The user fills in `judgement` in the run's `review.json`: `planted` (describes the planted flaw), `other` (real, not planted), `wrong` or `unsure`. The sheet hides the model; don't open `review-key.json` first. You may suggest judgements, marked as yours; the user decides. Then run `compare_models.py --score-review RUN`.
7. **Report** discovery first, then the yes/no check. "Completed" means the requests ran, not that the model is any good. Say what was refused, invalid, unresolved or not run. Keep `--reasoning off` and `on` results separate.
8. **Clean up.** Show sizes, ask which to keep, preview the removal, then add `--yes` only after the user agrees.

### Local-model audit pilots

Record a deployment pilot separately from a benchmark. A response with no final
answer or a timeout is an incomplete request. A larger output-budget retry is a
different run configuration and must not be combined with the original settings
in a score. Use the same fixtures and output budget for a direct model comparison.


## Verification

```bash
python3 -m unittest discover -s tests -v
python3 scripts/check_models.py
```

## References

- [admission-criteria.md](references/admission-criteria.md): what a model must meet before download and before it sees private code.
- [switching-models.md](references/switching-models.md): download, check and serve one model at a time.
- [researching-models.md](references/researching-models.md): where to search, what to check and how to refresh the list.
