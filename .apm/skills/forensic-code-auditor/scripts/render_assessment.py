"""Render an offline assessment from a validated schema-v2 report."""
import argparse
import base64
from collections import Counter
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
        link = f'<a class="hm-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>'
        groups.setdefault((severity, status), []).append(link)

    rows = []
    for severity in SEVERITIES:
        cells = []
        for status in ACTIVE:
            links = groups.get((severity, status), [])
            shade = f' class="hm-{severity.lower()}"' if links else ' class="hm-none"'
            cells.append(f'<td{shade}>{" ".join(links) or "None"}</td>')
        rows.append(f'<tr><th scope="row">{severity.title()}</th>{"".join(cells)}</tr>')
    return template("heatmap.html", rows="\n".join(rows))


def finding_detail(finding, summary=None, order=0):
    ident = escape(finding["id"])
    category = finding.get("category", "")
    sev = escape(finding["severity"])
    stat = escape(finding["evidence_status"])
    verif = escape(finding["verification"])
    attrs = (
        f'id="{ident}" class="finding-card"'
        f' data-order="{order}"'
        f' data-severity="{sev}"'
        f' data-status="{stat}"'
        f' data-category="{escape(category)}"'
    )
    badges = (
        f'<div class="badges">'
        f'<span class="badge b-{finding["severity"].lower()}">{sev}</span>'
        f'<span class="badge b-status">{stat}</span>'
        f'<span class="badge b-status">{verif}</span>'
        + (f'<span class="badge b-status">{escape(category)}</span>' if category else "")
        + '</div>'
    )
    parts = [f'<article {attrs}><div class="finding-head"><h3>{ident} · {escape(finding["operation_id"])}</h3>{badges}</div>']
    if summary:
        parts.append(f'<div class="plain-box"><strong>Plain-language summary</strong>{escape(summary)}</div>')
    parts.append('<details class="tech-details"><summary>Technical evidence &amp; decision path</summary><dl>')
    for key, label in (("severity", "Severity"), ("evidence_status", "Evidence"),
                       ("verification", "Verification")):
        parts.append(f'<dt>{label}</dt><dd>{escape(finding[key])}</dd>')
    if category:
        parts.append(f'<dt>Category</dt><dd>{escape(category)}</dd>')
    if summary:
        parts.append(f'<dt>Plain-language summary</dt><dd>{escape(summary)}</dd>')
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
    return "".join(parts) + "</dl></details></article>"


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
    missing = methodology_gaps(presentation)
    if missing:
        raise ValueError(f"Methodology must cover topics: {', '.join(missing)}")
    error = next(Draft202012Validator(schema).iter_errors(presentation), None)
    if error is not None:
        raise ValueError(f"{error.json_path}: {error.message}")


METHODOLOGY_TOPICS = ("scope", "techniques", "verification", "risk_areas")


def methodology_gaps(presentation):
    covered = {entry.get("topic") for section in presentation.get("sections", [])
               if section.get("purpose") == "methodology" for entry in section.get("entries", [])}
    return [topic for topic in METHODOLOGY_TOPICS if topic not in covered]


def threat_vector_badges(entry):
    """Render explicit state, confidence and impact dimensions without conflating them."""
    status = entry["status"]
    status_class = (
        "b-vector-hypothesis"
        if status == "HYPOTHESIS - NOT TESTED"
        else "b-vector-confirmed"
        if status == "CONFIRMED MECHANISM"
        else "b-status"
    )
    severity = entry["current_severity"]
    potential = entry["potential_severity"]
    return "".join([
        f'<span class="badge {status_class}">{escape(status)}</span>',
        f'<span class="badge b-status">Evidence confidence: {escape(entry["evidence_confidence"])}</span>',
        (
            f'<span class="badge b-{severity.lower()}">Current severity: {escape(severity)}</span>'
            if severity != "NOT RATED"
            else '<span class="badge b-status">Current severity: NOT RATED</span>'
        ),
        (
            f'<span class="badge b-{potential.lower()}">Potential severity: {escape(potential)}</span>'
            if potential != "NOT RATED"
            else '<span class="badge b-status">Potential severity: NOT RATED</span>'
        ),
    ])


def render_threat_vector(entry):
    """Render a structured threat hypothesis without presenting it as a finding."""
    links = " ".join(
        f'<a class="id-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>'
        for ident in entry.get("findings", [])
    )
    intro = "".join(
        f"<p>{escape(line)}</p>"
        for line in entry["text"].splitlines()
        if line
    )
    scalar_fields = (
        "established",
        "unresolved",
        "potential_consequence",
        "prerequisites",
        "security_boundary",
        "evidence_required",
        "validation_approach",
        "confirms",
        "refutes",
    )
    values = {field: escape(entry[field]) for field in scalar_fields}
    return template(
        "threat-vector-entry.html",
        vector_id=escape(entry["vector_id"]),
        status=escape(entry["status"]),
        current_severity=escape(entry["current_severity"]),
        potential_severity=escape(entry["potential_severity"]),
        badges=threat_vector_badges(entry),
        heading=escape(entry["heading"]),
        intro=intro,
        links=(
            '<p class="threat-vector-links"><strong>Related findings</strong> '
            f"{links}</p>"
            if links
            else '<p class="threat-vector-links"><strong>Related findings:</strong> none yet</p>'
        ),
        **values,
    )


def render_known_vulnerability(entry):
    """Render a vendor advisory match; presence stays potential until version evidence exists."""
    applicability = entry["applicability"]
    badge_class = {"CONFIRMED PRESENT": "b-vector-confirmed",
                   "POTENTIAL - VERSION UNVERIFIED": "b-vector-hypothesis"}.get(applicability, "b-status")
    badges = (f'<span class="badge {badge_class}">{escape(applicability)}</span>'
              f'<span class="badge b-status">{escape(entry["advisory_id"])}</span>'
              f'<span class="badge b-status">Evidence source: {escape(entry["source_copy"])}</span>')
    links = " ".join(f'<a class="id-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>'
                     for ident in entry.get("findings", []))
    source = entry["vendor_source"]
    vendor_link = (f'<a href="{escape(source)}" rel="noopener noreferrer">{escape(source)}</a>'
                   if source.startswith("https://") else escape(source))
    intro = "".join(f"<p>{escape(line)}</p>" for line in entry.get("text", "").splitlines() if line)
    values = {f: escape(entry[f]) for f in ("advisory_id", "applicability", "source_copy", "heading", "component",
              "component_family", "affected_versions", "vendor_severity", "deployed_version_evidence", "exposure",
              "potential_consequence", "validation_approach", "remediation")}
    return template("known-vulnerability-entry.html", badges=badges, intro=intro, vendor_link=vendor_link,
                    links=('<p class="known-vuln-links"><strong>Related findings</strong> '
                           f"{links}</p>" if links else ""), **values)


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
            links = " ".join(f'<a class="id-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>' for ident in ids)
            if section.get("purpose") == "threat_vectors":
                entries.append(render_threat_vector(entry))
                continue
            if section.get("purpose") == "known_vulnerabilities":
                entries.append(render_known_vulnerability(entry))
                continue
            paragraphs = "".join(f"<p>{escape(line)}</p>" for line in entry["text"].splitlines() if line)
            entries.append(template("presentation-entry.html", heading=escape(entry["heading"]),
                                    paragraphs=paragraphs, links=f"<p>{links}</p>" if links else ""))
        sections.append(template("presentation-section.html", heading=escape(section["heading"]),
                                 entries="".join(entries)))
    return "".join(sections)


def render_methodology(presentation):
    """Plain-language method panel: presentation `methodology` sections, else the default text."""
    sections = [s for s in (presentation or {}).get("sections", []) if s.get("purpose") == "methodology"]
    if not sections:
        return template("methodology-default.html")
    rendered = []
    for section in sections:
        order = {topic: i for i, topic in enumerate(METHODOLOGY_TOPICS)}
        entries = "".join(
            template("presentation-entry.html", heading=escape(entry["heading"]), severity="", badge="",
                     paragraphs="".join(f"<p>{escape(line)}</p>" for line in entry["text"].splitlines() if line),
                     links="")
            for entry in sorted(section["entries"], key=lambda e: order.get(e.get("topic"), len(order))))
        rendered.append(template("presentation-section.html", heading=escape(section["heading"]), entries=entries)
                        .replace('<section class="card-section">', '<section class="card-section methodology">', 1))
    return "".join(rendered)


def risk_summary_map(presentation):
    if not presentation:
        return {}
    mapping = {}
    for section in presentation["sections"]:
        if section.get("purpose") == "risk_summaries":
            for entry in section["entries"]:
                for ident in entry.get("findings", []):
                    mapping[ident] = entry["text"]
    return mapping


def render_kpis(findings):
    if not findings:
        return ""
    counts = {s: sum(1 for f in findings if f["evidence_status"] == s) for s in (*ACTIVE, "REFUTED")}
    cards = [
        ("", len(findings), "Total findings"),
        ("CONFIRMED", counts["CONFIRMED"], "Confirmed"),
        ("SUSPECTED", counts["SUSPECTED"], "Suspected"),
        ("NON LIQUET", counts["NON LIQUET"], "Unresolved (NON LIQUET)"),
        ("REFUTED", counts["REFUTED"], "Refuted"),
    ]
    return '<div class="kpi-grid">' + "".join(
        f'<button type="button" class="kpi-btn" data-filter-status="{escape(status)}">'
        f'<span class="kpi-num">{num}</span><span class="kpi-lbl">{escape(label)}</span></button>'
        for status, num, label in cards
    ) + '</div>'


def render_filters(findings):
    if not findings:
        return ""
    categories = sorted({f["category"] for f in findings if f.get("category")})
    sev_opts = "".join(f'<option value="{s}">{s}</option>' for s in SEVERITIES)
    stat_opts = "".join(f'<option value="{s}">{s}</option>' for s in (*ACTIVE, "REFUTED"))
    cat_opts = "".join(f'<option value="{escape(c)}">{escape(c)}</option>' for c in categories)
    topics = ("authentication", "authorization", "password", "role", "menu")
    chips = "".join(
        f'<button type="button" class="chip" data-topic="{t}" aria-pressed="false">{t.title()}</button>'
        for t in topics
    )
    total = len(findings)
    return (
        '<div class="filters" role="region" aria-label="Filter findings">'
        '<label>Severity<select id="f-sev"><option value="">All</option>' + sev_opts + '</select></label>'
        '<label>Evidence<select id="f-stat"><option value="">All</option>' + stat_opts + '</select></label>'
        '<label>Category<select id="f-cat"><option value="">All</option>' + cat_opts + '</select></label>'
        '<label>Sort<select id="f-sort">'
        '<option value="default">Default order</option>'
        '<option value="severity">Severity (Critical → Low)</option>'
        '<option value="status">Evidence (Confirmed first)</option>'
        '<option value="id">Finding ID</option>'
        '</select></label>'
        '<label>Search / query<input id="f-kw" type="search" placeholder="e.g. authentication, password, severity:high"></label>'
        '<div class="filter-chips">' + chips + '<button type="button" class="chip" id="f-reset">Reset</button></div>'
        f'<div class="filter-meta"><p id="f-count" class="filter-count" aria-live="polite">Showing {total} of {total} findings</p>'
        '<div class="bulk-actions"><button type="button" class="chip" id="f-expand">Expand all</button>'
        '<button type="button" class="chip" id="f-collapse">Collapse all</button></div></div>'
        '</div>'
    )


def render_views(presentation, findings):
    nav_items = [
        '<button type="button" class="nav-btn" role="tab" aria-selected="true" data-view="view-overview">Overview &amp; Heat Map</button>',
        f'<button type="button" class="nav-btn" role="tab" aria-selected="false" data-view="view-findings">Findings Explorer <span class="nav-count">{len(findings)}</span></button>',
    ]
    overview_narrative = ""
    extra_panels = []
    if presentation:
        by_id = {finding["id"]: finding for finding in findings}
        known_ids = set(by_id)
        sev_order = {s: i for i, s in enumerate(SEVERITIES)}
        risk_sections = [s for s in presentation["sections"] if s.get("purpose") == "risk_summaries"]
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
        narrative_sections = [s for s in presentation["sections"] if s.get("purpose") != "methodology"]
        for idx, section in enumerate(narrative_sections):
            entries = []
            for entry in section["entries"]:
                ids = entry.get("findings", [])
                unknown = set(ids) - known_ids
                if unknown:
                    raise ValueError(f"Unknown finding IDs: {', '.join(sorted(unknown))}")
                max_sev = ""
                badge_html = ""
                if ids:
                    linked = [by_id[ident] for ident in ids]
                    max_sev = min((f["severity"] for f in linked), key=lambda s: sev_order.get(s, 99))
                    statuses = sorted({f["evidence_status"] for f in linked})
                    question_status = entry.get("question_status") if section.get("purpose") == "questions" else None
                    if question_status:
                        max_sev = ""
                        badge_html = (
                            '<div class="badges"><span class="badge b-status">'
                            + ("OPEN QUESTION" if question_status == "open" else "ANSWERED")
                            + '</span></div>'
                        )
                    else:
                        badge_html = (
                            f'<div class="badges"><span class="badge b-{max_sev.lower()}">{escape(max_sev)}</span>'
                            + "".join(f'<span class="badge b-status">{escape(st)}</span>' for st in statuses)
                            + '</div>'
                        )
                links = " ".join(f'<a class="id-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>' for ident in ids)
                if section.get("purpose") == "threat_vectors":
                    entries.append(render_threat_vector(entry))
                    continue
                if section.get("purpose") == "known_vulnerabilities":
                    entries.append(render_known_vulnerability(entry))
                    continue
                paragraphs = "".join(f"<p>{escape(line)}</p>" for line in entry["text"].splitlines() if line)
                entries.append(template("presentation-entry.html", heading=escape(entry["heading"]),
                                        severity=escape(max_sev), badge=badge_html,
                                        paragraphs=paragraphs, links=f"<p>{links}</p>" if links else ""))
            rendered_sec = template("presentation-section.html", heading=escape(section["heading"]),
                                    entries="".join(entries))
            if idx == 0:
                overview_narrative = rendered_sec
            else:
                vid = f"view-sec-{idx}"
                nav_items.append(
                    f'<button type="button" class="nav-btn" role="tab" aria-selected="false" data-view="{vid}">'
                    f'{escape(section["heading"])} <span class="nav-count">{len(section["entries"])}</span></button>'
                )
                extra_panels.append(f'<div id="{vid}" class="view-panel" role="tabpanel" hidden>{rendered_sec}</div>')
    return "".join(nav_items), overview_narrative, "".join(extra_panels)


def render(report, *, title="Security assessment", design_assets=None, presentation=None):
    if report["schema_version"] != 2:
        raise ValueError("Expected schema version 2")
    if presentation:
        consistency_errors = validate_presentation_consistency(presentation, report["findings"])
        if consistency_errors:
            raise ValueError("; ".join(consistency_errors))
    summaries = risk_summary_map(presentation)
    nav, overview_narrative, narrative_panels = render_views(presentation, report["findings"])
    counts = Counter(finding["evidence_status"] for finding in report["findings"])
    count_data = json.dumps({
        "total": len(report["findings"]),
        **{status: counts[status] for status in (*ACTIVE, "REFUTED")},
    }, separators=(",", ":")).replace("<", "\\u003c")
    snapshot = report.get("source_snapshot", {})
    handling = report.get("handling", {})
    metadata = []
    if handling:
        metadata.append(
            '<span class="status-pill">Handling: '
            + escape(handling.get("marking", ""))
            + ' — '
            + escape(handling.get("distribution", ""))
            + '</span>'
        )
    if snapshot:
        metadata.append(
            '<span class="status-pill">Source snapshot: '
            + escape(snapshot.get("id", ""))
            + '</span>'
        )
    return template("page.html", title=escape(title), **design_theme(design_assets),
                    assurance=escape(report["assurance"]),
                    conclusion=escape(report["conclusion"]),
                    metadata="".join(metadata),
                    count_data=count_data,
                    nav=nav,
                    kpis=render_kpis(report["findings"]),
                    methodology=render_methodology(presentation),
                    ai_limits=template("ai-limits-notice.html"),
                    dashboard=heatmap(report["findings"]),
                    overview_narrative=overview_narrative,
                    narrative_panels=narrative_panels,
                    filters=render_filters(report["findings"]),
                    details="\n".join(finding_detail(f, summaries.get(f["id"]), i) for i, f in enumerate(report["findings"])) or "<p>No findings recorded.</p>")


def validate_presentation_consistency(presentation, findings):
    from validate_assessment import validate_presentation

    errors = validate_presentation(
        presentation,
        {"findings": findings},
        check_risk_coverage=False,
    )
    return errors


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
