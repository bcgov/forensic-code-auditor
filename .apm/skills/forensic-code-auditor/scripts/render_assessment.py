"""Render an offline assessment from a validated schema-v2 report."""
import argparse
import base64
import json
import re
from html import escape
from pathlib import Path
from string import Template
from urllib.parse import quote

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "assessment"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
ACTIVE = ("CONFIRMED", "SUSPECTED", "NON LIQUET")


def template(name, **fields):
    return Template((ASSETS / name).read_text(encoding="utf-8")).substitute(fields)


def heatmap(findings):
    """Link active findings to matching detail IDs in the containing document."""
    groups = {}
    seen = set()
    for finding in findings:
        severity, status, ident = (finding[k] for k in ("severity", "evidence_status", "id"))
        if severity not in SEVERITIES or status not in (*ACTIVE, "REFUTED"):
            raise ValueError(f"Unknown finding classification for {ident}")
        if not ident or ident in seen:
            raise ValueError(f"Missing or duplicate finding ID: {ident}")
        seen.add(ident)
        link = f'<a href="#{quote(ident, safe="")}">{escape(ident)}</a>'
        groups.setdefault((severity, status), []).append(link)

    rows = []
    for severity in SEVERITIES:
        cells = []
        for status in ACTIVE:
            links = groups.get((severity, status), [])
            shade = f' class="hm-{severity.lower()}"' if links else ""
            cells.append(f'<td{shade}>{", ".join(links) or "None"}</td>')
        rows.append(f'<tr><th scope="row">{severity.title()}</th>{"".join(cells)}</tr>')
    return template("heatmap.html", rows="\n".join(rows))


def finding_detail(finding):
    ident = escape(finding["id"])
    parts = [f'<article id="{ident}"><h3>{ident} · {escape(finding["operation_id"])}</h3><dl>']
    for key, label in (("severity", "Severity"), ("evidence_status", "Evidence"),
                       ("verification", "Verification")):
        parts.append(f'<dt>{label}</dt><dd>{escape(finding[key])}</dd>')
    for path in finding.get("paths", []):
        parts.append(f'<dt>Entry point</dt><dd>{escape(path["entry_point"])}</dd>')
        for edge in path["edges"]:
            description = f'{edge["from"]} → {edge["to"]} ({edge["status"]}). {edge["kind"]}'
            parts.append(f'<dt>Decision path</dt><dd>{escape(description)}</dd>')
    for ref in finding.get("proof", []):
        location = ref["path"]
        if "line" in ref:
            location += f' (line {ref["line"]})'
        parts.append(f'<dt>Evidence location</dt><dd>{escape(location)}</dd>')
    for item in finding.get("candidate_models", []):
        parts.append(f'<dt>Competing explanation</dt><dd>{escape(item)}</dd>')
    for item in finding.get("unresolved", []):
        parts.append(f'<dt>Evidence needed</dt><dd>{escape(item)}</dd>')
    return "".join(parts) + "</dl></article>"


def design_theme(assets):
    """Embed fonts and palette from a trusted local B.C. Design System skill."""
    if assets is None:
        return dict(theme="", header="", footer="")

    def embed(name):
        return base64.b64encode((assets / name).read_bytes()).decode("ascii")

    css = (assets / "colors_and_type.css").read_text(encoding="utf-8")
    rules = re.findall(r":root\s*\{[^}]*\}", css)
    for weight, name in ((400, "Regular"), (700, "Bold")):
        encoded = embed(f"fonts/BCSans-{name}.woff2")
        rules.append("@font-face{font-family:'BC Sans';font-display:swap;"
                     f"font-weight:{weight};src:url(data:font/woff2;base64,{encoded}) format('woff2')}}")
    logo = embed("icons/bc-logo.png")
    header = f'<header><img alt="Government of British Columbia" src="data:image/png;base64,{logo}"></header>'
    licence = (assets / "fonts/LICENSE").read_text(encoding="utf-8")
    return dict(theme="\n".join(rules), header=header,
                footer=template("bc-footer.html", licence=escape(licence)))


def validate_presentation(presentation):
    try:
        from jsonschema import Draft202012Validator
    except ImportError as error:
        raise ValueError("Assessment presentation requires jsonschema") from error
    schema_file = ASSETS.parent / "templates" / "assessment-presentation.schema.json"
    schema = json.loads(schema_file.read_text(encoding="utf-8"))
    error = next(Draft202012Validator(schema).iter_errors(presentation), None)
    if error is not None:
        raise ValueError(f"{error.json_path}: {error.message}")


def combine_reports(reports):
    """Build a display view of separately validated reports with the same verdict."""
    primary, *additional = reports
    for report in additional:
        if any(report[key] != primary[key] for key in ("schema_version", "assurance", "conclusion")):
            raise ValueError("Additional reports must share the schema, assurance and conclusion")
    return dict(primary, findings=[finding for report in reports for finding in report["findings"]])


def render_presentation(presentation, findings):
    known_ids = {finding["id"] for finding in findings}
    risk_sections = [section for section in presentation["sections"]
                     if section.get("purpose") == "risk_summaries"]
    if risk_sections:
        summarized = []
        for section in risk_sections:
            for entry in section["entries"]:
                ids = entry.get("findings", [])
                if len(ids) != 1:
                    raise ValueError("Each risk summary must link exactly one finding ID")
                summarized.extend(ids)
        duplicates = sorted({ident for ident in summarized if summarized.count(ident) > 1})
        missing = sorted(known_ids - set(summarized))
        if duplicates:
            raise ValueError(f"Duplicate risk summaries for finding IDs: {', '.join(duplicates)}")
        if missing:
            raise ValueError(f"Missing plain-language risk summaries for finding IDs: {', '.join(missing)}")
    sections = []
    for section in presentation["sections"]:
        entries = []
        for entry in section["entries"]:
            ids = entry.get("findings", [])
            unknown = set(ids) - known_ids
            if unknown:
                raise ValueError(f"Unknown finding IDs: {', '.join(sorted(unknown))}")
            links = " · ".join(f'<a href="#{quote(ident, safe="")}">{escape(ident)}</a>' for ident in ids)
            paragraphs = "".join(f"<p>{escape(line)}</p>" for line in entry["text"].splitlines() if line)
            entries.append(template("presentation-entry.html", heading=escape(entry["heading"]),
                                    paragraphs=paragraphs, links=f"<p>{links}</p>" if links else ""))
        sections.append(template("presentation-section.html", heading=escape(section["heading"]),
                                 entries="".join(entries)))
    return "".join(sections)


def render(report, *, title="Security assessment", design_assets=None, presentation=None):
    if report["schema_version"] != 2:
        raise ValueError("Expected schema version 2")
    return template("page.html", title=escape(title), **design_theme(design_assets),
                    assurance=escape(report["assurance"]),
                    conclusion=escape(report["conclusion"]), dashboard=heatmap(report["findings"]),
                    narrative=render_presentation(presentation, report["findings"]) if presentation else "",
                    details="\n".join(finding_detail(f) for f in report["findings"]) or "<p>No findings recorded.</p>")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--title", default="Security assessment")
    parser.add_argument("--design-assets", type=Path, help="Trusted B.C. Design System skill assets directory")
    parser.add_argument("--additional-report", action="append", default=[], type=Path)
    parser.add_argument("--presentation", type=Path, help="Validated assessment presentation JSON")
    args = parser.parse_args()
    reports = [args.report, *args.additional_report]
    inputs = reports + ([args.presentation] if args.presentation else [])
    if args.output.resolve() in {path.resolve() for path in inputs}:
        parser.error("Choose an output separate from the JSON inputs")
    try:
        presentation = None
        if args.presentation:
            presentation = json.loads(args.presentation.read_text(encoding="utf-8"))
            validate_presentation(presentation)
        report = combine_reports([json.loads(path.read_text(encoding="utf-8")) for path in reports])
        page = render(report, title=args.title, design_assets=args.design_assets, presentation=presentation)
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    args.output.write_bytes(page.encode("utf-8"))


if __name__ == "__main__":
    main()
