# Offline assessment publishing

For the end-to-end commands (build, update, render, troubleshooting) see [assessment workflow](assessment-workflow.md).

Validate each schema-v2 evidence report with the corresponding evidence root. Keep the reports,
presentation drafts and generated HTML in the consuming project. Classification, paths and evidence
come from the reports. The optional presentation JSON holds context, decisions, owner questions and plain-language risk
summaries. Include one entry per reported risk in a section with `purpose: "risk_summaries"`.
Each summary should state the possible or demonstrated effect, preserve the finding's uncertainty,
and link its existing finding ID. Keep severity and evidence status in the heading or text so readers
can distinguish a confirmed issue from an unresolved exposure.

Every presentation JSON must include a section with `purpose: "methodology"`. The renderer
shows it as a plain-language "How this assessment was done" panel at the top of the page, above
the view tabs, for every project. Its entries need a `topic`, and together they must cover all four:

- `scope`: what was reviewed (for example source code, database logic, pipelines) and that live servers were not probed;
- `techniques`: the techniques actually run in this engagement;
- `verification`: how leads were confirmed, and what an unresolved status means;
- `risk_areas`: the risk areas covered.

Entries render in that order. Methodology entries must not link finding IDs. Write for a
non-technical reader and name only techniques that were run. `render_assessment.py` and
`validate_assessment.py` reject a presentation that has no methodology section or is missing a
topic. Rendering a report without any presentation JSON shows a generic default panel.

Below the methodology panel, every page also shows a fixed "Limits of AI-assisted review"
notice (`assets/assessment/ai-limits-notice.html`). It records that, across audits of several repositories, AI model
safety controls withheld some findings (possibly the most severe), so results are a lower bound, and that generic scanners such as CodeQL and Dependabot miss
many logic and permission flaws. It is not a finding and does not change finding counts.

Use a `threat_vectors` section for architectural hypotheses that must stay separate from canonical
findings. Each vector requires a stable `TV-n` ID, `status`, `evidence_confidence`,
`current_severity`, `potential_severity`, and explicit `established`, `unresolved`,
`potential_consequence`, `prerequisites`, `security_boundary`, `evidence_required`,
`validation_approach`, `confirms` and `refutes` fields. Supported states are
`CONFIRMED MECHANISM`, `PARTIALLY DEMONSTRATED`, `SUSPECTED`, `NON LIQUET`,
`HYPOTHESIS - NOT TESTED` and `REFUTED`. An untested hypothesis must keep
`current_severity` as `NOT RATED`; potential severity is the impact ceiling, not proof.
Link existing findings without creating a duplicate canonical finding merely to populate a
vector card.

Use a `known_vulnerabilities` section for vendor-advisory matches against platform components
(Oracle Fusion Middleware, WebLogic, Forms, Java runtime and JNLP launcher). Each entry requires
`advisory_id` (unique), `component`, `component_family`, `affected_versions`, `vendor_source`,
`vendor_severity` (as the vendor printed it), `applicability`, `deployed_version_evidence`,
`source_copy`, `exposure`, `potential_consequence`, `validation_approach` and `remediation`.
`applicability` is `CONFIRMED PRESENT`, `POTENTIAL - VERSION UNVERIFIED` or `NOT APPLICABLE`;
`CONFIRMED PRESENT` needs `PRODUCTION` or `OWNER STATEMENT` evidence and a linked CONFIRMED
finding. The methodology section must state how vendor advisories were reconciled. See
[known-vulnerability scanning](known-vulnerability-scanning.md).

Each `known_vulnerabilities` entry may carry `deployed_version`, `version_assessment` (a verdict from
[platform runtime exposure](platform-runtime-exposure.md#version-scoped-enumeration-any-technology)) and
`version_assessment_reason`. `source_copy` also accepts `LAB IMAGE`, `REPOSITORY FILE` and `UNKNOWN`. A
`NOT APPLICABLE` entry whose verdict starts `LISTED_` or `PRESUMED_` fails validation. Generate entries with
`scripts/advisories_to_presentation.py` instead of copying them by hand.

Start with [the presentation example](../assets/templates/assessment-presentation.example.json).
Use [the presentation schema](../assets/templates/assessment-presentation.schema.json) to check
structure. When `remediation_assessment` (from `scripts/remediation_policy.py`, schema
`assets/templates/remediation-policy.schema.json`) is present, `render_assessment.py` embeds the
locally vendored D3.js v7.9.0 build (`assets/vendor/d3/d3.v7.9.0.min.js`) inline with zero external
CDN calls and renders B.C. Design System accordions and a sticky top navigation bar (see
[remediation criticality methodology](remediation-criticality-methodology.md)). `validate_assessment.py`
rejects external `<script>`/`<link>` URLs, tampered canonical decisions, and non-null deployment CVE
counts on unverified components. The save and render commands require `jsonschema` when using presentation JSON.

```sh
python3 scripts/save_assessment_json.py assessment.json --input draft.json
python3 scripts/render_assessment.py report.json assessment.html --presentation assessment.json
python3 scripts/validate_assessment.py report.json --presentation assessment.json --html assessment.html
```

Use `--additional-report` for another separately validated report with the same schema version,
assurance and conclusion. Finding IDs must be unique across the reports. Risk summaries may refer only to those finding IDs. Use `--design-assets` for
offline B.C. styling. Identical inputs, assets and renderer revisions produce identical HTML bytes.

## Reconcile canonical report JSON

Use an explicit, reviewed change file instead of hand-editing or duplicating a report-specific updater:

```sh
python3 scripts/reconcile_report.py WORKSPACE/report.json WORKSPACE/changes.json --output WORKSPACE/updated-report.json
python3 scripts/validate_report.py WORKSPACE/updated-report.json --evidence-root WORKSPACE
```

For verification results, follow the [evidence contract](verification-contract.md) before adoption. The v2 reconciler validates against the input report directory before writing.

The change file supports idempotent `upsert_findings`, `upsert_operations`,
`remove_finding_ids`, `remove_operation_ids`, `scope_operation_ids`, and top-level `report`
updates. Finding splits are represented by removing the old ID and upserting the child IDs.
See [the reconciliation example](../assets/templates/report-reconciliation.example.json).

## Assessment consistency and presentation metadata

`validate_assessment.py` is the delivery check after report validation and rendering. It verifies:

- every report finding has one risk summary;
- linked summary severity and evidence status match the report;
- an answered question is not retained in an open-question section;
- the rendered heat map contains exactly the active finding IDs;
- rendered total/status counts match the report data.

Presentation entries may declare `severity`, `evidence_status` and `question_status`.
For threat vectors, the renderer emits dedicated state, confidence and impact badges and the
assessment validator checks rendered vector IDs/statuses against the presentation JSON.
Canonical reports may declare `source_snapshot` and `handling` metadata; the renderer displays
them beside assurance and embeds machine-readable finding counts for post-render validation.
