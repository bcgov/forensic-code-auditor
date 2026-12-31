# Aggregating Multi-Round & Multi-Target Audits

Use `scripts/aggregate_audits.py` when a program area (such as Oracle Forms `12.2.1.3` deployed servers + `14.1.2.0.0` workbench + application/PLSQL audits) spans multiple dated or component-specific workspaces under `../security-audits/`.

## Contents

- [1. Aggregation Rules](#1-aggregation-rules)
- [2. Command Workflow](#2-command-workflow)
- [3. Output Artifacts](#3-output-artifacts)

## 1. Aggregation Rules

0. **Recommended multi-round folder layout**: For programs with 3+ dated rounds, group immutable rounds under `../security-audits/<program>/audits/<round>/` and place the consolidated output under `../security-audits/<program>/program-rollup/` (with a top-level `README.md` index).
1. **Conservative assurance**: The rollup takes the **lowest** assurance across all input workspaces (`NOT_ASSESSED < INSUFFICIENT_EVIDENCE < PARTIAL < VERIFIED_SCOPE`). Combining partial audits never produces `VERIFIED_SCOPE`.
2. **Truthful conclusion**: `FINDINGS_REPORTED` if any workspace has `CONFIRMED` or `SUSPECTED` findings; `INCONCLUSIVE` for an unresolved `NON LIQUET` finding or an inconclusive workspace conclusion when no higher-priority finding applies; `NO_FINDINGS_IN_VERIFIED_SCOPE` only when every input workspace agrees.
3. **Provenance preservation**: Every input workspace's `report.json` SHA-256 and follow-up result filenames (JSON preferred, Markdown-only retained) under `verification-tests/results/` are recorded in `aggregate-manifest.json`. Duplicate finding or operation IDs are namespaced as `<workspace>:<id>` rather than overwritten.
4. **Canonical HTML rendering**: Always render the combined HTML via `scripts/render_assessment.py` (with `remediation_assessment` computed by `remediation_policy.py`) and validate with `scripts/validate_assessment.py`.

## 2. Command Workflow

```bash
SKILL=.apm/skills/forensic-code-auditor
OUT=../security-audits/oracle-forms-program-rollup-2026-12-30

# 1. Aggregate workspaces into report.json, assessment.json, aggregate-manifest.json, EXECUTIVE-ROLLUP.md
python3 "$SKILL/scripts/aggregate_audits.py" \
  --workspace ../security-audits/oracle-forms-12.2.1.3-2026-12-19 \
  --workspace ../security-audits/oracle-forms-workbench-14c-2026-12-13 \
  --workspace ../security-audits/oracle-forms-14c-install-2026-12-30 \
  --output-dir "$OUT" \
  --title "Oracle Forms Program-Wide Security Rollup"

# 2. Render offline HTML assessment (D3.js Executive Remediation Summary + heatmap + filters)
uv run --python 3.12 --with jsonschema==4.25.1 python "$SKILL/scripts/render_assessment.py" \
  "$OUT/report.json" "$OUT/assessment.html" \
  --presentation "$OUT/assessment.json" \
  --title "Oracle Forms Program-Wide Security Rollup"

# 3. Validate report, presentation, and rendered HTML count consistency
uv run --python 3.12 --with jsonschema==4.25.1 python "$SKILL/scripts/validate_assessment.py" \
  "$OUT/report.json" --presentation "$OUT/assessment.json" --html "$OUT/assessment.html"
```

## 3. Output Artifacts

| File | Purpose |
|---|---|
| `aggregate-manifest.json` | Source workspace paths, `report.json` SHA-256 digests, finding/advisory counts, verification note index |
| `report.json` | Combined findings, operations, and scope limitations with conservative assurance |
| `assessment.json` | Combined presentation JSON with `remediation_assessment` and 1:1 plain-language `risk_summaries` |
| `assessment.html` | Offline interactive HTML dashboard rendered by `render_assessment.py` |
| `EXECUTIVE-ROLLUP.md` | Concise Markdown executive table across all input workspaces |
