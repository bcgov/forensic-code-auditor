# Offline assessment publishing

Validate each schema-v2 evidence report with the corresponding evidence root. Keep the reports,
presentation drafts and generated HTML in the consuming project. Classification, paths and evidence
come from the reports. The optional presentation JSON holds context, decisions, owner questions and plain-language risk
summaries. Include one entry per reported risk in a section with `purpose: "risk_summaries"`.
Each summary should state the possible or demonstrated effect, preserve the finding's uncertainty,
and link its existing finding ID. Keep severity and evidence status in the heading or text so readers
can distinguish a confirmed issue from an unresolved exposure.

Start with [the presentation example](../assets/templates/assessment-presentation.example.json).
Use [the presentation schema](../assets/templates/assessment-presentation.schema.json) to check
structure. The save and render commands require `jsonschema` when using presentation JSON.

```sh
python3 scripts/save_assessment_json.py assessment.json --input draft.json
python3 scripts/render_assessment.py report.json assessment.html --presentation assessment.json
```

Use `--additional-report` for another separately validated report with the same schema version,
assurance and conclusion. Finding IDs must be unique across the reports. Risk summaries may refer only to those finding IDs. Use `--design-assets` for
offline B.C. styling. Identical inputs, assets and renderer revisions produce identical HTML bytes.
