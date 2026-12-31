# Assessment workflow: create and update the JSON and HTML

## Contents

- [Artifacts and who owns them](#artifacts-and-who-owns-them)
- [Setup](#setup)
- [Create the evidence report](#create-the-evidence-report)
- [Update an existing report](#update-an-existing-report)
- [Presentation JSON](#presentation-json)
- [Render the HTML](#render-the-html)
- [B.C. Design System](#bc-design-system)
- [Record the rebuild command](#record-the-rebuild-command)
- [Troubleshooting](#troubleshooting)

Use after the audit reasoning is done. Scripts validate structure, hashes and links. They do not decide
verdicts, severity or policy. Classification comes from the audit; never edit the HTML to change it.

## Artifacts and who owns them

| Artifact | Made by | Rule |
|---|---|---|
| `operations.json` | `scripts/inventory_sinks.py` (alias `build_operation_graph.py`) plus `--manual-operations` | Candidate inventory, never ground truth. Add unsupported formats (PL/SQL library exports, JNLP, config) by hand with exact lines |
| `report.json` (schema v2) | The auditor, in a small project-local script | No generator CLI. Shape: `assets/templates/report.schema.json` |
| `coverage.json`, `owner_questions.json`, `matrix.csv` | The auditor | Referenced from `artifacts` in the report |
| Presentation JSON | Draft by the auditor, saved with `scripts/save_assessment_json.py` | Context, decisions, questions and plain-language risk summaries. Never classification |
| `assessment.html` | `scripts/render_assessment.py` | Generated. Change inputs or templates, then re-render |
| `coverage-ledger.json`, `handling.json`, `intake.json` review record | `scripts/audit_records.py` | Checked by `audit_records.py verify` and `audit_checklist.py verify --workspace` |

Keep all of these in the consuming project, not in the skill.

## Setup

```sh
skill=PATH/TO/forensic-code-auditor/.apm/skills/forensic-code-auditor   # the checkout, not a stale installed copy
run() { uv run --python 3.12 --with jsonschema==4.25.1 python "$@"; }
```

`jsonschema` is required by `validate_report.py`, `save_assessment_json.py` and `render_assessment.py`
(with presentation JSON). Installed copies under `~/.claude/skills` can lag the source checkout; templates
differ between revisions. Diff or reinstall before trusting an old copy, and note the renderer revision
(`git -C "$skill" rev-parse --short HEAD`) in the project README.

Evidence layout (the validator resolves paths against `--evidence-root`): `target/<repo path>`,
`policy/<repo path>`, `observations/<file>`, `artifacts/<file>`. Every reference carries a SHA-256 and,
usually, a line.

## Create the evidence report

1. Snapshot the in-scope files into the layout above, outside the repositories. Record the commit.
2. Discover operations:
   ```sh
   run "$skill/scripts/inventory_sinks.py" --source-root WORKSPACE/target --evidence-root WORKSPACE \
     --semgrep-json WORKSPACE/semgrep.json --manual-operations WORKSPACE/manual-ops.json \
     --output WORKSPACE/operations.json
   ```
3. Build `report.json` with a project-local script. Use `scripts/evidence.py`:
   `reference(path, root, line=N)` returns `{path, sha256, line}`. Copy a complete operation and finding from
   `assets/templates/report.schema.json` or from `scripts/demo_authorization.py` output, then change fields. Required
   top-level keys: `schema_version` (2), `assurance`, `conclusion`, `scope`, `operations`, `findings`,
   `references_loaded`, `artifacts`, `discovery`, `tools_executed`.
4. Make the script idempotent: load, refuse if the ID already exists, append, dump. Keep it next to the record.
5. Validate:
   ```sh
   run "$skill/scripts/validate_report.py" WORKSPACE/report.json --evidence-root WORKSPACE
   ```
   `VALID` means structure, hashes and declared coverage only. It does not certify the reasoning.
6. For reproductions, run `scripts/run_repro.py --evidence-root WORKSPACE --environment NAME -- CMD...` on
   reviewed synthetic files and keep its output with the record. It is not a network sandbox.

## Update an existing report

- New finding or operation: append through the project-local script, validate, then update the presentation
  JSON (summary entry, counts) and re-render.
- Changed source or policy: follow [incremental revalidation](revalidating-audits.md). Take a new snapshot
  directory. Never rewrite an old evidence file to make a hash match.
- Owner answers: change a finding's verdict only with the new evidence reference. Otherwise it stays unresolved.
- Several reports: `--additional-report` needs the same schema version, assurance and conclusion and unique
  finding IDs across files. If a second pass has different assurance, merge into one report first.
- Counts in prose (README, summaries) are derived. Recompute them from the JSON after every change.

## Known vulnerabilities from the advisory inventory

Do not hand-copy CVEs. Generate the section from the per-version inventory so every presumed-affected release
is shown:

```sh
run "$skill/scripts/advisories_to_presentation.py" --inventory WORKSPACE/platform-advisories.json \
  --output WORKSPACE/known-vulnerabilities-section.json --min-severity HIGH
```

Merge its `entries` into the presentation draft's `known_vulnerabilities` section, then complete exposure and
remediation text from owner answers. Entries carry `deployed_version`, `version_assessment` and
`version_assessment_reason`; the renderer shows them and the validator rejects `NOT APPLICABLE` for a listed or
presumed-affected verdict. Run `platform_advisories.py verify` first, and `audit_records.py verify` before delivery.

## Presentation JSON

After adopting an [approved verification revision](verification-contract.md), refresh the tracker, update the presentation draft and repeat the save, render and validation steps.

Shape: `assets/templates/assessment-presentation.schema.json`; example beside it. Sections have `heading`,
`entries[{heading,text,findings?}]` and a `purpose`: `overview`, `risk_summaries`, `decisions`, `questions`,
`actions`, `limits`. A `risk_summaries` section needs one entry per finding, linking its ID, stating the effect
in plain language, and keeping severity, evidence status and uncertainty visible.

To enable the interactive offline D3.js v7.9.0 dashboard (Remediation Priority Matrix, CVSS 0–10 scatterplot,
Component Inventory & Coverage, Decision Flow, and Historical Research accordions), include a top-level
`remediation_assessment` object generated by `scripts/remediation_policy.py` and validated against
`assets/templates/remediation-policy.schema.json` (see [remediation criticality methodology](remediation-criticality-methodology.md)).

```sh
run "$skill/scripts/save_assessment_json.py" assessment-presentation.json --input draft.json
```

The saver validates the schema before writing. Edit the saved JSON only through this command.

## Render the HTML

```sh
run "$skill/scripts/render_assessment.py" report.json assessment.html \
  --additional-report access-report.json --presentation assessment-presentation.json \
  --title 'PROJECT assessment' --design-assets "$HOME/.agents/skills/bc-gov-design-system/assets"
```

The output path must differ from every input. Identical inputs, assets and renderer revision give identical
bytes: render twice and compare `shasum` to prove a rebuild. Open the page and check that the KPI counts match
the JSON and every risk summary links to a detail.

## B.C. Design System

For government deliverables, pass `--design-assets` from the
[`bc-gov-design-system`](https://github.com/richfrem/bc-gov-design-system) skill's `assets` directory. The renderer embeds
only `colors_and_type.css` (`:root` rules), `fonts/BCSans-Regular.woff2`, `fonts/BCSans-Bold.woff2`,
`fonts/LICENSE` and `icons/bc-logo.png`, as data URIs, so the page stays offline and self-contained. Use a
trusted local copy; the renderer reads the files without sandboxing. Without the flag, the page is unbranded.

Load the design-system skill itself only for work beyond the renderer: a custom page, a deck, or embedding
`heatmap(findings)` in a branded site. Keep finding IDs matching the detail anchors. Do not paste generated
HTML into other pages by hand.

## Record the rebuild command

Put the exact commands, the skill revision, the design-system path and the commit of the audited source in the
audit folder's README. A reader should be able to regenerate the HTML without this conversation.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `No module named 'jsonschema'` | Run through `uv run --with jsonschema==4.25.1` |
| `evidence hash mismatch` | Source changed after hashing. Re-snapshot and rehash into a new record |
| `evidence line out of range` | Line number from a different revision. Recheck against the snapshot file |
| `Choose an output separate from the JSON inputs` | Output path equals an input path |
| Presentation `$.sections...` error | Violates the presentation schema. Fix the draft and re-save |
| `Missing plain-language risk summaries for finding IDs: ...` | Every finding needs an entry in a `risk_summaries` section; the example JSON does not cover your findings |
| Duplicate finding ID across reports | Rename or merge. IDs must be unique across `--additional-report` files |
| Unstyled page | `--design-assets` missing, or a required asset file absent |
| Stale look after skill update | The run used an older installed copy. Run from the checkout |
