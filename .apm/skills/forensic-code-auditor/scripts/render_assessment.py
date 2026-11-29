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


def render(report, *, title="Security assessment", design_assets=None):
    if report["schema_version"] != 2:
        raise ValueError("Expected schema version 2")
    return template("page.html", title=escape(title), **design_theme(design_assets),
                    assurance=escape(report["assurance"]),
                    conclusion=escape(report["conclusion"]), dashboard=heatmap(report["findings"]),
                    details="\n".join(finding_detail(f) for f in report["findings"]) or "<p>No findings recorded.</p>")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--title", default="Security assessment")
    parser.add_argument("--design-assets", type=Path, help="Trusted B.C. Design System skill assets directory")
    args = parser.parse_args()
    if args.output.resolve() == args.report.resolve():
        parser.error("Choose an output separate from the report")
    page = render(json.loads(args.report.read_text(encoding="utf-8")),
                  title=args.title, design_assets=args.design_assets)
    args.output.write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
