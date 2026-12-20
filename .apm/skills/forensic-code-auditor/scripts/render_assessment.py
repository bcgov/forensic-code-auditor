#!/usr/bin/env python3
"""Render an offline assessment from a validated schema-v2 report.

Key Input Dependencies:
    - Canonical schema-v2 report JSON (positional report argument)
    - HTML templates under assets/assessment/ and assets/templates/assessment-presentation.schema.json
    - Optional presentation JSON (--presentation) and B.C. Design System assets (--design-assets)
    - jsonschema package

Usage:
    python3 scripts/render_assessment.py WORKSPACE/report.json WORKSPACE/assessment.html --presentation WORKSPACE/assessment.json

Index:
    template, heatmap, finding_detail, design_theme, validate_presentation,
    methodology_gaps, threat_vector_badges, render_threat_vector,
    render_known_vulnerability, combine_reports, _validate_risk_summaries,
    render_presentation, render_methodology, risk_summary_map, render_kpis,
    render_filters, _entry_badge_html, render_views, render,
    validate_presentation_consistency, main
"""

import argparse
import base64
from collections import Counter
from html import escape
import json
from pathlib import Path
import re
from string import Template
from typing import Any
from urllib.parse import quote

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "assessment"
VENDOR_D3 = Path(__file__).resolve().parents[1] / "assets" / "vendor" / "d3" / "d3.v7.9.0.min.js"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_ORDER = {severity: index for index, severity in enumerate(SEVERITIES)}
ACTIVE = ("CONFIRMED", "SUSPECTED", "NON LIQUET")
METHODOLOGY_TOPICS = ("scope", "techniques", "verification", "risk_areas")


# Load and substitute an HTML template fragment from assets/assessment.
def template(name: str, **fields: Any) -> str:
    """Render a string.Template file from assets/assessment with provided fields.

    Args:
        name (str): Template filename under assets/assessment.
        **fields (Any): Template substitution keyword arguments.

    Returns:
        str: Rendered HTML fragment.
    """
    return Template((ASSETS / name).read_text(encoding="utf-8")).substitute(fields)


# Build a self-contained inline SVG 4-quadrant Likelihood x Criticality matrix.
def _extract_cvss(finding: dict[str, Any], summary: str | dict[str, Any] | None) -> float | None:
    """Extract numeric CVSS score from a finding or linked risk summary text/dict."""
    raw = finding.get("cvss_score")
    if isinstance(raw, (int, float)):
        return max(0.0, min(10.0, float(raw)))
    if isinstance(summary, str):
        hay = summary
    elif isinstance(summary, dict):
        hay = f"{summary.get('heading', '')} {summary.get('text', '')}"
    else:
        return None
    match = re.search(r"CVSS\s+([0-9]+(?:\.[0-9]+)?)", hay, re.IGNORECASE)
    return max(0.0, min(10.0, float(match.group(1)))) if match else None


def _pack_matrix_point(
    target_x: float,
    target_y: float,
    min_x: float,
    max_x: float,
    min_y: float,
    max_y: float,
    placed: list[tuple[float, float]],
    min_dist: float = 24.0,
) -> tuple[float, float]:
    """Find a deterministic non-overlapping coordinate strictly inside column and band bounds."""
    for dy_step in range(0, 12):
        dy_options = [0.0] if dy_step == 0 else [dy_step * 24.0, -dy_step * 24.0]
        for dy in dy_options:
            cy = target_y + dy
            if cy < min_y or cy > max_y:
                continue
            for dx_step in range(0, 10):
                dx_options = [0.0] if dx_step == 0 else [dx_step * 24.0, -dx_step * 24.0]
                for dx in dx_options:
                    cx = target_x + dx
                    if cx < min_x or cx > max_x:
                        continue
                    if all((cx - px) ** 2 + (cy - py) ** 2 >= min_dist ** 2 for px, py in placed):
                        return cx, cy
    return max(min_x, min(max_x, target_x)), max(min_y, min(max_y, target_y))


def risk_matrix(
    findings: list[dict[str, Any]],
    summaries: dict[str, str | dict[str, Any]] | None = None,
) -> str:
    """Plot active findings linearly by CVSS 0-10 score across 3 evidence-certainty columns.

    Args:
        findings (list[dict[str, Any]]): Report findings list.
        summaries (dict[str, str | dict[str, Any]] | None): Optional finding-id summary map.

    Returns:
        str: Rendered 3-column inline SVG risk matrix HTML section.
    """
    sev_fallback = {"CRITICAL": 9.5, "HIGH": 8.0, "MEDIUM": 5.5, "LOW": 2.0}
    x_bounds = {
        "NON LIQUET": (91.0, 275.0),
        "SUSPECTED": (301.0, 485.0),
        "CONFIRMED": (511.0, 695.0),
    }
    color_map = {"CRITICAL": "#9b1c1c", "HIGH": "#b91c1c", "MEDIUM": "#b45309", "LOW": "#1d4ed8"}
    summary_map = summaries or {}

    placed: list[tuple[float, float]] = []
    nodes: list[dict[str, Any]] = []
    all_numeric = True
    for finding in findings:
        status = finding.get("evidence_status", "")
        severity = finding.get("severity", "")
        if status not in x_bounds or severity not in sev_fallback:
            continue
        score = _extract_cvss(finding, summary_map.get(finding["id"]))
        if score is None:
            all_numeric = False
        plot_score = round(score if score is not None else sev_fallback[severity], 1)
        nodes.append({"finding": finding, "score": score, "plot_score": plot_score, "status": status})

    nodes.sort(key=lambda n: (-n["plot_score"], n["status"], n["finding"]["id"]))
    points: list[str] = []
    for node in nodes:
        finding = node["finding"]
        score = node["score"]
        status = node["status"]
        min_x, max_x = x_bounds[status]
        base_x = (min_x + max_x) / 2.0
        # Exact linear scale: CVSS 10.0 -> y=56, CVSS 7.0 -> y=146, CVSS 0.0 -> y=356.
        target_y = 356.0 - node["plot_score"] * 30.0
        # Keep nodes strictly on their side of the CVSS 7.0 divider (y=146).
        if node["plot_score"] >= 7.0:
            min_y, max_y = 56.0, 145.0
        else:
            min_y, max_y = 158.0, 344.0
        cx, cy = _pack_matrix_point(base_x, target_y, min_x, max_x, min_y, max_y, placed)
        placed.append((cx, cy))
        ident = finding["id"]
        sev = finding["severity"]
        score_txt = f"{score:.1f}" if score is not None else sev[0]
        score_label = f"CVSS {score:.1f}" if score is not None else f"{sev} (no CVSS)"
        title = f'{ident} — {score_label} ({sev}) — {status} ({finding.get("verification", "NOT_VERIFIED")})'
        points.append(
            f'<a href="#{quote(ident, safe="")}">'
            f'<g class="matrix-dot">'
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="11" '
            f'fill="{color_map[sev]}" stroke="#ffffff" stroke-width="1.5"/>'
            f'<text x="{cx:.1f}" y="{cy + 3.2:.1f}" text-anchor="middle" '
            f'font-size="7.5" font-weight="700" fill="#ffffff">{escape(score_txt)}</text>'
            f'<title>{escape(title)}</title></g></a>'
        )
    plotted = len(nodes)

    basis = "exact CVSS score" if all_numeric else "CVSS score or severity midpoint"
    summary = (
        f"{plotted} active finding{'s' if plotted != 1 else ''} plotted by {basis} (hover for CVE, click to inspect)."
        if plotted
        else "No active findings to plot in this scope."
    )
    return template("risk-matrix.html", points="\n".join(points), summary=summary)


# Build the severity x evidence-status heat map linking active findings.
def heatmap(findings: list[dict[str, Any]], *, note: str = "") -> str:
    """Link active findings to matching detail IDs in the containing document.

    Args:
        findings (list[dict[str, Any]]): Report findings list.
        note (str): Optional plain-language note displayed above the matrix.

    Returns:
        str: Rendered heatmap HTML table.

    Raises:
        ValueError: On unknown classification or missing/duplicate finding ID.
    """
    groups: dict[tuple[str, str], list[str]] = {}
    seen: set[str] = set()
    for finding in findings:
        severity, status, ident = (finding[k] for k in ("severity", "evidence_status", "id"))
        if severity not in SEVERITIES or status not in (*ACTIVE, "REFUTED"):
            raise ValueError(f"Unknown finding classification for {ident}")
        if not ident or ident in seen:
            raise ValueError(f"Missing or duplicate finding ID: {ident}")
        seen.add(ident)
        link = f'<a class="hm-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>'
        groups.setdefault((severity, status), []).append(link)

    rows: list[str] = []
    for severity in SEVERITIES:
        cells: list[str] = []
        for status in ACTIVE:
            links = groups.get((severity, status), [])
            shade = f' class="hm-{severity.lower()}"' if links else ' class="hm-none"'
            cells.append(f'<td{shade}>{" ".join(links) or "None"}</td>')
        rows.append(f'<tr><th scope="row">{severity.title()}</th>{"".join(cells)}</tr>')
    note_html = f'<div class="plain-box"><strong>Note</strong>{escape(note)}</div>\n' if note else ""
    return template("heatmap.html", rows="\n".join(rows), note=note_html)


def _cvss_badge(score: float | None) -> str:
    """Return a high-contrast colored CVSS pill badge when a numeric score exists."""
    if score is None:
        return ""
    cls = "b-cvss-crit" if score >= 9.0 else "b-cvss-high" if score >= 7.0 else "b-cvss-med" if score >= 4.0 else "b-cvss-low"
    return f'<span class="badge {cls}">CVSS {score:.1f}</span>'


def _urgency_badge(priority: str | None) -> str:
    """Return a colored remediation urgency pill badge."""
    if not priority:
        return ""
    cls_map = {
        "EMERGENCY_ACTION": "b-urgency-emergency",
        "CRITICAL_REMEDIATION": "b-urgency-critical",
        "EXPEDITED_REMEDIATION": "b-urgency-expedited",
        "SCHEDULED_REMEDIATION": "b-urgency-scheduled",
    }
    cls = cls_map.get(priority, "b-status")
    return f'<span class="badge {cls}">{escape(priority.replace("_", " "))}</span>'


# Render a single collapsible finding detail card with evidence and path metadata.
def finding_detail(
    finding: dict[str, Any],
    summary: str | None = None,
    order: int = 0,
    decision: dict[str, Any] | None = None,
) -> str:
    """Render an HTML detail article card for one canonical finding.

    Args:
        finding (dict[str, Any]): Finding dictionary.
        summary (str | None): Optional plain-language risk summary text.
        order (int): Zero-based display order attribute.
        decision (dict[str, Any] | None): Optional canonical remediation decision.

    Returns:
        str: Rendered finding detail HTML string.
    """
    ident = escape(finding["id"])
    category = finding.get("category", "")
    sev = escape(finding["severity"])
    stat = escape(finding["evidence_status"])
    stat_display = "HOST CHECK PENDING" if finding["evidence_status"] == "NON LIQUET" else stat
    verif = escape(finding["verification"])
    score = decision.get("cvss_score") if decision else _extract_cvss(finding, summary)
    urgency = decision.get("remediation_priority") if decision else None
    attrs = (
        f'id="{ident}" class="finding-card" data-order="{order}" '
        f'data-severity="{sev}" data-status="{stat}" data-category="{escape(category)}"'
    )
    badges = (
        f'<div class="badges">{_cvss_badge(score)}<span class="badge b-{finding["severity"].lower()}">{sev}</span>'
        f'{_urgency_badge(urgency)}'
        f'<span class="badge b-status">{stat_display}</span><span class="badge b-status">{verif}</span>'
        + (f'<span class="badge b-status">{escape(category)}</span>' if category else "")
        + "</div>"
    )
    parts = [f'<article {attrs}><div class="finding-head"><h3>{ident} · {escape(finding["operation_id"])}</h3>{badges}</div>']
    if summary:
        parts.append(f'<div class="plain-box"><strong>Plain-language summary</strong>{escape(summary)}</div>')
    parts.append('<details class="tech-details"><summary>Technical evidence &amp; decision path</summary><dl>')
    for key, label in (("severity", "Severity"), ("evidence_status", "Evidence"), ("verification", "Verification")):
        parts.append(f"<dt>{label}</dt><dd>{escape(finding[key])}</dd>")
    if category:
        parts.append(f"<dt>Category</dt><dd>{escape(category)}</dd>")
    if summary:
        parts.append(f"<dt>Plain-language summary</dt><dd>{escape(summary)}</dd>")
    for path in finding.get("paths", []):
        parts.append(f'<dt>Entry point</dt><dd>{escape(path["entry_point"])}</dd>')
        for edge in path["edges"]:
            description = f'{edge["from"]} → {edge["to"]} ({edge["status"]}). {edge["kind"]}'
            parts.append(f"<dt>Decision path</dt><dd>{escape(description)}</dd>")
    for ref in finding.get("proof", []):
        location = ref["path"] + (f' (line {ref["line"]})' if "line" in ref else "")
        parts.append(f"<dt>Evidence location</dt><dd>{escape(location)}</dd>")
    for item in finding.get("candidate_models", []):
        parts.append(f"<dt>Competing explanation</dt><dd>{escape(item)}</dd>")
    for item in finding.get("unresolved", []):
        parts.append(f"<dt>Evidence needed</dt><dd>{escape(item)}</dd>")
    return "".join(parts) + "</dl></details></article>"


# Embed offline fonts, colors, logo, and footer from a B.C. Design System directory.
def design_theme(assets: Path | None) -> dict[str, str]:
    """Embed fonts and palette from a trusted local B.C. Design System skill.

    Args:
        assets (Path | None): Local B.C. Design System assets directory or None.

    Returns:
        dict[str, str]: Dictionary with theme CSS, header HTML, and footer HTML.
    """
    if assets is None:
        return {"theme": "", "header": "", "footer": ""}

    def embed(name: str) -> str:
        return base64.b64encode((assets / name).read_bytes()).decode("ascii")

    css = (assets / "colors_and_type.css").read_text(encoding="utf-8")
    rules = re.findall(r":root\s*\{[^}]*\}", css)
    for weight, name in ((400, "Regular"), (700, "Bold")):
        encoded = embed(f"fonts/BCSans-{name}.woff2")
        rules.append(
            f"@font-face{{font-family:'BC Sans';font-display:swap;font-weight:{weight};"
            f"src:url(data:font/woff2;base64,{encoded}) format('woff2')}}"
        )
    logo = embed("icons/bc-logo.png")
    header = f'<header><img alt="Government of British Columbia" src="data:image/png;base64,{logo}"></header>'
    licence = (assets / "fonts/LICENSE").read_text(encoding="utf-8")
    return {"theme": "\n".join(rules), "header": header, "footer": template("bc-footer.html", licence=escape(licence))}


# Validate presentation JSON against assessment-presentation.schema.json.
def validate_presentation(presentation: dict[str, Any]) -> None:
    """Validate presentation JSON against schema and required methodology topics.

    Args:
        presentation (dict[str, Any]): Parsed presentation JSON dictionary.

    Raises:
        ValueError: If jsonschema is missing, methodology has gaps, or schema fails.
    """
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


# Return required methodology topics not yet covered in presentation sections.
def methodology_gaps(presentation: dict[str, Any]) -> list[str]:
    """List required methodology topics missing from presentation.

    Args:
        presentation (dict[str, Any]): Presentation JSON dictionary.

    Returns:
        list[str]: Missing methodology topic names.
    """
    covered = {
        entry.get("topic")
        for section in presentation.get("sections", [])
        if section.get("purpose") == "methodology"
        for entry in section.get("entries", [])
    }
    return [topic for topic in METHODOLOGY_TOPICS if topic not in covered]


# Render badge HTML for a threat vector card.
def threat_vector_badges(entry: dict[str, Any]) -> str:
    """Render explicit state, confidence and impact dimensions without conflating them.

    Args:
        entry (dict[str, Any]): Threat-vector entry dictionary.

    Returns:
        str: Concatenated badge HTML spans.
    """
    status = entry["status"]
    status_class = (
        "b-vector-hypothesis" if status == "HYPOTHESIS - NOT TESTED"
        else "b-vector-confirmed" if status == "CONFIRMED MECHANISM"
        else "b-status"
    )
    severity = entry["current_severity"]
    potential = entry["potential_severity"]
    return "".join([
        f'<span class="badge {status_class}">{escape(status)}</span>',
        f'<span class="badge b-status">Evidence confidence: {escape(entry["evidence_confidence"])}</span>',
        f'<span class="badge b-{severity.lower()}">Current severity: {escape(severity)}</span>' if severity != "NOT RATED" else '<span class="badge b-status">Current severity: NOT RATED</span>',
        f'<span class="badge b-{potential.lower()}">Potential severity: {escape(potential)}</span>' if potential != "NOT RATED" else '<span class="badge b-status">Potential severity: NOT RATED</span>',
    ])


# Render a structured threat-vector hypothesis card.
def render_threat_vector(entry: dict[str, Any]) -> str:
    """Render a structured threat hypothesis without presenting it as a finding.

    Args:
        entry (dict[str, Any]): Threat-vector entry dictionary.

    Returns:
        str: Rendered threat-vector HTML card.
    """
    links = " ".join(f'<a class="id-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>' for ident in entry.get("findings", []))
    intro = "".join(f"<p>{escape(line)}</p>" for line in entry["text"].splitlines() if line)
    scalar_fields = (
        "established", "unresolved", "potential_consequence", "prerequisites",
        "security_boundary", "evidence_required", "validation_approach", "confirms", "refutes",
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
        links=f'<p class="threat-vector-links"><strong>Related findings</strong> {links}</p>' if links else '<p class="threat-vector-links"><strong>Related findings:</strong> none yet</p>',
        **values,
    )


# Render a known-vulnerability advisory card.
def render_known_vulnerability(entry: dict[str, Any]) -> str:
    """Render a vendor advisory match; presence stays potential until version evidence exists.

    Args:
        entry (dict[str, Any]): Known-vulnerability entry dictionary.

    Returns:
        str: Rendered known-vulnerability HTML card.
    """
    applicability = entry["applicability"]
    badge_class = {"CONFIRMED PRESENT": "b-vector-confirmed", "POTENTIAL - VERSION UNVERIFIED": "b-vector-hypothesis"}.get(applicability, "b-status")
    badges = (
        f'<span class="badge {badge_class}">{escape(applicability)}</span>'
        f'<span class="badge b-status">{escape(entry["advisory_id"])}</span>'
        f'<span class="badge b-status">Evidence source: {escape(entry["source_copy"])}</span>'
    )
    links = " ".join(f'<a class="id-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>' for ident in entry.get("findings", []))
    source = entry["vendor_source"]
    vendor_link = f'<a href="{escape(source)}" rel="noopener noreferrer">{escape(source)}</a>' if source.startswith("https://") else escape(source)
    intro = "".join(f"<p>{escape(line)}</p>" for line in entry.get("text", "").splitlines() if line)
    fields = (
        "advisory_id", "applicability", "source_copy", "heading", "component",
        "component_family", "affected_versions", "vendor_severity",
        "deployed_version_evidence", "exposure", "potential_consequence",
        "validation_approach", "remediation",
    )
    values = {f: escape(entry[f]) for f in fields}
    verdict = entry.get("version_assessment")
    if verdict:
        version_line = f'{escape(entry.get("deployed_version", "version not stated"))}: {escape(verdict)}'
        if entry.get("version_assessment_reason"):
            version_line += f' ({escape(entry["version_assessment_reason"])})'
    else:
        version_line = "Not assessed: no version assessment recorded for this advisory."
    return template(
        "known-vulnerability-entry.html",
        badges=badges,
        version_line=version_line,
        intro=intro,
        vendor_link=vendor_link,
        links=f'<p class="known-vuln-links"><strong>Related findings</strong> {links}</p>' if links else "",
        **values,
    )


# Merge findings across compatible schema-v2 reports.
def combine_reports(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a display view of separately validated reports with the same verdict.

    Args:
        reports (list[dict[str, Any]]): List of compatible report dictionaries.

    Returns:
        dict[str, Any]: Combined report dictionary.

    Raises:
        ValueError: If reports disagree on schema_version, assurance, or conclusion.
    """
    primary, *additional = reports
    for report in additional:
        if any(report[key] != primary[key] for key in ("schema_version", "assurance", "conclusion")):
            raise ValueError("Additional reports must share the schema, assurance and conclusion")
    return dict(primary, findings=[finding for report in reports for finding in report["findings"]])


# Validate unique 1:1 coverage between risk_summaries entries and known finding IDs.
def _validate_risk_summaries(presentation: dict[str, Any], known_ids: set[str]) -> None:
    """Ensure risk_summaries sections cover every finding ID exactly once.

    Args:
        presentation (dict[str, Any]): Presentation JSON dictionary.
        known_ids (set[str]): Set of finding IDs from report.json.

    Raises:
        ValueError: If a summary links != 1 finding, duplicates an ID, or omits a finding.
    """
    risk_sections = [s for s in presentation["sections"] if s.get("purpose") == "risk_summaries"]
    if not risk_sections:
        return
    summarized: list[str] = []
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


# Render all presentation sections into HTML section blocks.
def render_presentation(presentation: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """Render presentation sections into HTML cards after verifying finding IDs.

    Args:
        presentation (dict[str, Any]): Presentation JSON dictionary.
        findings (list[dict[str, Any]]): Report findings list.

    Returns:
        str: Concatenated HTML sections.

    Raises:
        ValueError: On risk-summary coverage errors or unknown finding IDs.
    """
    by_id = {finding["id"]: finding for finding in findings}
    _validate_risk_summaries(presentation, set(by_id))
    return "".join(_render_section(section, by_id) for section in presentation["sections"])



# Render the methodology panel from presentation or default template.
def render_methodology(presentation: dict[str, Any] | None) -> str:
    """Plain-language method panel: presentation `methodology` sections, else default text.

    Args:
        presentation (dict[str, Any] | None): Optional presentation JSON dictionary.

    Returns:
        str: Rendered methodology HTML section.
    """
    sections = [s for s in (presentation or {}).get("sections", []) if s.get("purpose") == "methodology"]
    if not sections:
        workflow = (ASSETS.parent / "templates" / "methodology-default.html").read_text(encoding="utf-8")
        return template("methodology-default.html", workflow=workflow)
    rendered: list[str] = []
    order = {topic: i for i, topic in enumerate(METHODOLOGY_TOPICS)}
    for section in sections:
        entries = "".join(
            template(
                "presentation-entry.html",
                heading=escape(entry["heading"]),
                severity="",
                badge="",
                paragraphs="".join(f"<p>{escape(line)}</p>" for line in entry["text"].splitlines() if line),
                links="",
            )
            for entry in sorted(section["entries"], key=lambda e: order.get(e.get("topic"), len(order)))
        )
        rendered.append(
            f'<details class="bc-accordion methodology"><summary><span>{escape(section["heading"])}</span></summary>'
            f'<div class="bc-accordion-body"><div class="card-grid">{entries}</div></div></details>'
        )
    return "".join(rendered)


# Build a finding-ID to plain-language summary text lookup.
def risk_summary_map(presentation: dict[str, Any] | None) -> dict[str, str]:
    """Map finding IDs to plain-language risk summary text from presentation.

    Args:
        presentation (dict[str, Any] | None): Optional presentation dictionary.

    Returns:
        dict[str, str]: Finding ID to summary text mapping.
    """
    if not presentation:
        return {}
    mapping: dict[str, str] = {}
    for section in presentation["sections"]:
        if section.get("purpose") == "risk_summaries":
            for entry in section["entries"]:
                for ident in entry.get("findings", []):
                    mapping[ident] = entry["text"]
    return mapping


# Render interactive KPI summary buttons by evidence status.
def render_kpis(findings: list[dict[str, Any]]) -> str:
    """Render status KPI filter buttons for the findings explorer.

    Args:
        findings (list[dict[str, Any]]): Report findings list.

    Returns:
        str: Rendered KPI grid HTML or empty string when there are no findings.
    """
    if not findings:
        return ""
    counts = {s: sum(1 for f in findings if f["evidence_status"] == s) for s in (*ACTIVE, "REFUTED")}
    cards = [
        ("", len(findings), "Total findings"),
        ("CONFIRMED", counts["CONFIRMED"], "Confirmed"),
        ("SUSPECTED", counts["SUSPECTED"], "Suspected"),
        ("NON LIQUET", counts["NON LIQUET"], "Known — Host Check Pending"),
        ("REFUTED", counts["REFUTED"], "Refuted"),
    ]
    return '<div class="kpi-grid">' + "".join(
        f'<button type="button" class="kpi-btn" data-filter-status="{escape(status)}">'
        f'<span class="kpi-num">{num}</span><span class="kpi-lbl">{escape(label)}</span></button>'
        for status, num, label in cards
    ) + "</div>"


# Render severity/status/category/keyword filter controls for findings.
def render_filters(findings: list[dict[str, Any]]) -> str:
    """Render filter controls and topic chips for the findings explorer.

    Args:
        findings (list[dict[str, Any]]): Report findings list.

    Returns:
        str: Rendered filter toolbar HTML or empty string when there are no findings.
    """
    if not findings:
        return ""
    categories = sorted({f["category"] for f in findings if f.get("category")})
    sev_opts = "".join(f'<option value="{s}">{s}</option>' for s in SEVERITIES)
    stat_opts = "".join(f'<option value="{s}">{s}</option>' for s in (*ACTIVE, "REFUTED"))
    cat_opts = "".join(f'<option value="{escape(c)}">{escape(c)}</option>' for c in categories)
    topics = ("authentication", "authorization", "password", "role", "menu")
    chips = "".join(f'<button type="button" class="chip" data-topic="{t}" aria-pressed="false">{t.title()}</button>' for t in topics)
    total = len(findings)
    return (
        '<div class="filters" role="region" aria-label="Filter findings">'
        f'<label>Severity<select id="f-sev"><option value="">All</option>{sev_opts}</select></label>'
        f'<label>Evidence<select id="f-stat"><option value="">All</option>{stat_opts}</select></label>'
        f'<label>Category<select id="f-cat"><option value="">All</option>{cat_opts}</select></label>'
        '<label>Sort<select id="f-sort"><option value="default">Default order</option>'
        '<option value="severity">Severity (Critical → Low)</option>'
        '<option value="status">Evidence (Confirmed first)</option><option value="id">Finding ID</option></select></label>'
        '<label>Search / query<input id="f-kw" type="search" placeholder="e.g. authentication, password, severity:high"></label>'
        f'<div class="filter-chips">{chips}<button type="button" class="chip" id="f-reset">Reset</button></div>'
        f'<div class="filter-meta"><p id="f-count" class="filter-count" aria-live="polite">Showing {total} of {total} findings</p>'
        '<div class="bulk-actions"><button type="button" class="chip" id="f-expand">Expand all</button>'
        '<button type="button" class="chip" id="f-collapse">Collapse all</button></div></div></div>'
    )


# Compute max_sev and badge HTML for a narrative entry linked to findings.
def _entry_badge_html(
    entry: dict[str, Any],
    section: dict[str, Any],
    by_id: dict[str, dict[str, Any]],
) -> tuple[str, str]:
    """Build severity/status badge HTML for a narrative entry.

    Args:
        entry (dict[str, Any]): Presentation entry dictionary.
        section (dict[str, Any]): Parent section dictionary.
        by_id (dict[str, dict[str, Any]]): Finding lookup map.

    Returns:
        tuple[str, str]: (max_severity, badge_html) tuple.
    """
    if section.get("purpose") == "recommendations":
        labels = [
            f'<span class="badge b-status">{key.title()}: {escape(entry[key])}</span>'
            for key in ("priority", "timeframe") if key in entry
        ]
        return "", '<div class="badges">' + "".join(labels) + "</div>" if labels else ""
    ids = entry.get("findings", [])
    if not ids:
        return "", ""
    linked = [by_id[ident] for ident in ids]
    max_sev = min((f["severity"] for f in linked), key=lambda severity: SEVERITY_ORDER.get(severity, 99))
    statuses = sorted({f["evidence_status"] for f in linked})
    question_status = entry.get("question_status") if section.get("purpose") == "questions" else None
    if question_status:
        label = "OPEN QUESTION" if question_status == "open" else "ANSWERED"
        return "", f'<div class="badges"><span class="badge b-status">{label}</span></div>'
    badge_html = (
        f'<div class="badges"><span class="badge b-{max_sev.lower()}">{escape(max_sev)}</span>'
        + "".join(f'<span class="badge b-status">{escape(st)}</span>' for st in statuses)
        + "</div>"
    )
    return max_sev, badge_html


def _technical_details(value: str | list[str]) -> str:
    """Render optional engineering notes as a collapsed list.

    Args:
        value: A note or a list of individual notes.

    Returns:
        Escaped disclosure markup, or an empty string when there are no notes.
    """
    notes = [value] if isinstance(value, str) else value
    if not notes:
        return ""
    items = "".join(f"<li>{escape(note)}</li>" for note in notes)
    return f'<details class="tech-details"><summary>Technical details</summary><ul>{items}</ul></details>'


def _render_section(section: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> str:
    """Render one narrative section, resolving links against the report.

    Args:
        section: Presentation section containing the cards to render.
        by_id: Canonical findings indexed by ID.

    Returns:
        Section markup with one card per entry.
    """
    purpose = section.get("purpose")
    cards = []
    for entry in section["entries"]:
        ids = entry.get("findings", [])
        unknown = set(ids) - by_id.keys()
        if unknown:
            raise ValueError(f"Unknown finding IDs: {', '.join(sorted(unknown))}")
        if purpose == "threat_vectors":
            cards.append(render_threat_vector(entry))
            continue
        if purpose == "known_vulnerabilities":
            cards.append(render_known_vulnerability(entry))
            continue
        severity, badges = _entry_badge_html(entry, section, by_id)
        links = " ".join(f'<a class="id-pill" href="#{quote(ident, safe="")}">{escape(ident)}</a>' for ident in ids)
        paragraphs = "".join(f"<p>{escape(line)}</p>" for line in entry["text"].splitlines() if line)
        field = "technical_steps" if purpose == "recommendations" else "technical_details"
        cards.append(template(
            "presentation-entry.html", heading=escape(entry["heading"]), severity=escape(severity),
            badge=badges, paragraphs=paragraphs + _technical_details(entry.get(field, [])),
            links=f"<p>{links}</p>" if links else "",
        ))
    return template("presentation-section.html", heading=escape(section["heading"]), entries="".join(cards))


def _nav_label(section: dict[str, Any]) -> str:
    """Return a concise single-row navigation label for a presentation section."""
    purpose = section.get("purpose", "")
    heading = section["heading"]
    short_map = {
        "known_vulnerabilities": "Known CVEs",
        "questions": "Questions",
        "actions": "Actions",
        "recommendations": "Actions",
        "limits": "Limits",
        "risk_summaries": "Risk Summaries",
    }
    if purpose in short_map:
        return short_map[purpose]
    return heading if len(heading) <= 22 else heading[:20] + "…"


# Render tabbed navigation buttons, overview narrative, and secondary view panels.
def render_views(
    presentation: dict[str, Any] | None,
    findings: list[dict[str, Any]],
    *,
    report_evidence_html: str = "",
) -> tuple[str, str, str, str]:
    """Render top primary view tabs, left-rail outline, overview narrative, and secondary panels.

    Args:
        presentation (dict[str, Any] | None): Optional presentation dictionary.
        findings (list[dict[str, Any]]): Report findings list.

    Returns:
        tuple[str, str, str, str]: (top_nav_html, rail_nav_html, overview_narrative_html, extra_panels_html).
    """
    has_d3 = bool(presentation and "remediation_assessment" in presentation)
    top_items = [
        '<button type="button" class="top-tab" role="tab" aria-selected="true" data-view="view-overview">Overview</button>',
        f'<button type="button" class="top-tab" role="tab" aria-selected="false" data-view="view-findings">Findings <span class="nav-count">{len(findings)}</span></button>',
    ]
    if has_d3:
        rail_items = [
            '<button type="button" class="nav-btn" role="tab" aria-selected="true" data-jump="acc-overview">Overview &amp; Summary</button>',
            '<button type="button" class="nav-btn" role="tab" aria-selected="false" data-jump="acc-matrix">A. Remediation Matrix</button>',
            '<button type="button" class="nav-btn" role="tab" aria-selected="false" data-jump="acc-cvss">B. CVSS Distribution</button>',
            '<button type="button" class="nav-btn" role="tab" aria-selected="false" data-jump="acc-components">C. Component Coverage</button>',
            '<button type="button" class="nav-btn" role="tab" aria-selected="false" data-jump="acc-flow">D. Decision Flow</button>',
            '<button type="button" class="nav-btn" role="tab" aria-selected="false" data-jump="acc-historical">E. Historical Research</button>',
            '<button type="button" class="nav-btn" role="tab" aria-selected="false" data-jump="acc-index">Active Findings Index</button>',
        ]
    else:
        rail_items = [
            '<button type="button" class="nav-btn" role="tab" aria-selected="true" data-view="view-overview">Overview &amp; Heat Map</button>',
            f'<button type="button" class="nav-btn" role="tab" aria-selected="false" data-view="view-findings">Findings Explorer <span class="nav-count">{len(findings)}</span></button>',
        ]
    overview_narrative = ""
    extra_panels: list[str] = []
    if not presentation:
        return "".join(top_items), "".join(rail_items), overview_narrative, ""

    by_id = {finding["id"]: finding for finding in findings}
    known_ids = set(by_id)
    _validate_risk_summaries(presentation, known_ids)

    narrative_sections = [s for s in presentation["sections"] if s.get("purpose") != "methodology"]
    for idx, section in enumerate(narrative_sections):
        rendered_sec = _render_section(section, by_id)
        if idx == 0:
            inner_grid = re.sub(r'^<section class="card-section"><h2>.*?</h2>', "", rendered_sec, count=1)
            inner_grid = re.sub(r"</section>\s*$", "", inner_grid, count=1)
            overview_narrative = (
                f'<details id="acc-overview" class="bc-accordion" open><summary><span>{escape(section["heading"])}</span></summary>'
                f'<div class="bc-accordion-body">{inner_grid}</div></details>'
            )
        else:
            vid = f"view-sec-{idx}"
            lbl = escape(_nav_label(section))
            cnt = len(section["entries"])
            top_items.append(f'<button type="button" class="top-tab" role="tab" aria-selected="false" data-view="{vid}">{lbl} <span class="nav-count">{cnt}</span></button>')
            if not has_d3:
                rail_items.append(f'<button type="button" class="nav-btn" role="tab" aria-selected="false" data-view="{vid}">{lbl} <span class="nav-count">{cnt}</span></button>')
            extra_panels.append(f'<div id="{vid}" class="view-panel" role="tabpanel" hidden>{rendered_sec}</div>')
    if report_evidence_html:
        top_items.append('<button type="button" class="top-tab" role="tab" aria-selected="false" data-view="view-evidence">Evidence &amp; Coverage</button>')
        if not has_d3:
            rail_items.append('<button type="button" class="nav-btn" role="tab" aria-selected="false" data-view="view-evidence">Evidence &amp; Coverage</button>')
        extra_panels.append(f'<div id="view-evidence" class="view-panel" role="tabpanel" hidden>{report_evidence_html}</div>')
    return "".join(top_items), "".join(rail_items), overview_narrative, "".join(extra_panels)


def render_d3_dashboard(presentation: dict[str, Any] | None) -> tuple[str, str]:
    """Render offline D3.js 5-visual dashboard HTML and inline vendor scripts.

    Args:
        presentation (dict[str, Any] | None): Optional presentation dictionary.

    Returns:
        tuple[str, str]: (dashboard_html, inline_scripts_html).
    """
    if not presentation or "remediation_assessment" not in presentation:
        return "", ""
    remediation_json = json.dumps(
        presentation["remediation_assessment"], separators=(",", ":")
    ).replace("<", "\\u003c")
    dashboard_html = template("d3-dashboard.html", remediation_json=remediation_json)
    d3_src = VENDOR_D3.read_text(encoding="utf-8").replace("</script>", "<\\/script>")
    dash_js = (ASSETS / "dashboard-d3.js").read_text(encoding="utf-8").replace("</script>", "<\\/script>")
    scripts_html = f'<script type="text/javascript">{d3_src}</script><script type="text/javascript">{dash_js}</script>'
    return dashboard_html, scripts_html


# Render a complete self-contained offline HTML assessment page.
# Collect normalized scanner observation rows from referenced JSON artifacts.
def _collect_observations(report: dict[str, Any], evidence_root: Path | None) -> list[dict[str, str]]:
    """Load Semgrep, Gitleaks, and Trivy observations from evidence_root without exposing secrets.

    Args:
        report (dict[str, Any]): Validated schema-v2 report dictionary.
        evidence_root (Path | None): Directory containing referenced scanner JSON artifacts.

    Returns:
        list[dict[str, str]]: Normalized observation rows.
    """
    if evidence_root is None or not evidence_root.is_dir():
        return []
    rows: list[dict[str, str]] = []
    seen_paths: set[Path] = set()
    seen_rows: set[tuple[str, str, str]] = set()
    candidates: list[tuple[str, Path]] = []
    for tool in report.get("tools_executed") or []:
        name = str(tool.get("tool", "")).lower()
        rel = (tool.get("output_ref") or {}).get("path")
        if rel:
            candidates.append((name, (evidence_root / rel).resolve()))
    full_sg = (evidence_root / "observations/semgrep.json").resolve()
    if full_sg.is_file():
        candidates.append(("semgrep", full_sg))
    for name, path in candidates:
        if path in seen_paths or not path.is_file() or not path.is_relative_to(evidence_root.resolve()):
            continue
        seen_paths.add(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if "semgrep" in name and isinstance(data, dict):
            for hit in data.get("results") or []:
                rel_p = str(hit.get("path", "")).split("juice-shop/")[-1]
                line = (hit.get("start") or {}).get("line", "")
                extra = hit.get("extra") or {}
                rows.append({
                    "source": "semgrep",
                    "severity": str(extra.get("severity", "INFO")).upper(),
                    "rule": str(hit.get("check_id", "")).split(".")[-1],
                    "location": f"{rel_p}:{line}" if line else rel_p,
                    "detail": str(extra.get("message", "")).replace("\n", " ")[:220],
                })
        elif "gitleaks" in name and isinstance(data, list):
            for hit in data:
                f = str(hit.get("File", "")).split("juice-shop/")[-1]
                line = hit.get("StartLine", "")
                rows.append({
                    "source": "gitleaks",
                    "severity": "HIGH",
                    "rule": str(hit.get("RuleID", "secret")),
                    "location": f"{f}:{line}" if line else f,
                    "detail": f"Redacted secret match ({hit.get('Description', 'potential secret')})"[:220],
                })
        elif "trivy" in name and isinstance(data, dict):
            for res in data.get("Results") or []:
                target = str(res.get("Target", ""))
                for v in res.get("Vulnerabilities") or []:
                    fixed = v.get("FixedVersion", "none")
                    rows.append({
                        "source": "trivy-vuln",
                        "severity": str(v.get("Severity", "UNKNOWN")).upper(),
                        "rule": str(v.get("VulnerabilityID", "")),
                        "location": f"{target} ({v.get('PkgName', '')} {v.get('InstalledVersion', '')})",
                        "detail": f"{v.get('Title') or v.get('PkgName', '')} — fixed: {fixed}"[:220],
                    })
                for m in res.get("Misconfigurations") or []:
                    rows.append({
                        "source": "trivy-misconfig",
                        "severity": str(m.get("Severity", "UNKNOWN")).upper(),
                        "rule": str(m.get("ID", "")),
                        "location": target,
                        "detail": str(m.get("Title", "")).replace("\n", " ")[:220],
                    })
    deduped: list[dict[str, str]] = []
    for row in rows:
        key = (row["source"], row["rule"], row["location"])
        if key not in seen_rows:
            seen_rows.add(key)
            deduped.append(row)
    return deduped


# Render offline filterable Observations table with vanilla JS controls.
def _render_observations_table(rows: list[dict[str, str]]) -> str:
    """Render a filterable HTML table for scanner observations with source/severity/text filters.

    Args:
        rows (list[dict[str, str]]): Normalized observation rows.

    Returns:
        str: HTML markup for the filterable Observations table and inline filter script.
    """
    if not rows:
        return ""
    sources = sorted({r["source"] for r in rows})
    severities = [s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "WARNING", "ERROR", "UNKNOWN") if any(r["severity"] == s for r in rows)]
    src_opts = "".join(f'<option value="{escape(s)}">{escape(s)}</option>' for s in sources)
    sev_opts = "".join(f'<option value="{escape(s)}">{escape(s)}</option>' for s in severities)
    body_rows = "".join(
        f'<tr data-src="{escape(r["source"])}" data-sev="{escape(r["severity"])}">'
        f'<td><code>{escape(r["source"])}</code></td>'
        f'<td><span class="status-pill">{escape(r["severity"])}</span></td>'
        f'<td><code>{escape(r["rule"])}</code></td>'
        f'<td><code>{escape(r["location"])}</code></td>'
        f'<td>{escape(r["detail"])}</td>'
        "</tr>"
        for r in rows
    )
    return (
        "<h3>Scanner Observations (Filterable)</h3>"
        '<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:10px 0">'
        f'<label>Source <select id="obs-src"><option value="">All ({len(rows)})</option>{src_opts}</select></label>'
        f'<label>Severity <select id="obs-sev"><option value="">All</option>{sev_opts}</select></label>'
        '<label>Search <input id="obs-q" type="search" placeholder="Rule, file, package, text…" style="min-width:220px"></label>'
        f'<span id="obs-count" style="font-weight:600">Showing {len(rows)} of {len(rows)}</span>'
        "</div>"
        '<div class="table-wrap"><table id="obs-table"><thead><tr>'
        "<th>Source</th><th>Severity</th><th>Rule / ID</th><th>Location / Target</th><th>Detail</th>"
        f"</tr></thead><tbody>{body_rows}</tbody></table></div>"
        "<script>(function(){var s=document.getElementById('obs-src'),v=document.getElementById('obs-sev'),"
        "q=document.getElementById('obs-q'),c=document.getElementById('obs-count'),"
        "rows=[].slice.call(document.querySelectorAll('#obs-table tbody tr'));"
        "function f(){var sv=s.value,vv=v.value,qv=(q.value||'').toLowerCase(),n=0;"
        "rows.forEach(function(r){var ok=(!sv||r.dataset.src===sv)&&(!vv||r.dataset.sev===vv)&&"
        "(!qv||r.textContent.toLowerCase().indexOf(qv)>=0);r.style.display=ok?'':'none';if(ok)n++;});"
        "c.textContent='Showing '+n+' of '+rows.length;}[s,v].forEach(function(el){el.addEventListener('change',f);});"
        "q.addEventListener('input',f);})();</script>"
    )


# Render report-level tools_executed, operations dossiers, and scope limitations.
def render_report_evidence(report: dict[str, Any], *, evidence_root: Path | None = None) -> str:
    """Render deterministic tables for tools, operations, discovery, and scope limits.

    Args:
        report (dict[str, Any]): Validated schema-v2 report dictionary.

    Returns:
        str: HTML section markup, or empty string when none of those fields are populated.
    """
    parts: list[str] = []
    tools = report.get("tools_executed") or []
    if tools:
        rows = []
        for tool in tools:
            out_ref = tool.get("output_ref") or {}
            out_path = escape(str(out_ref.get("path", "")))
            out_sha = escape(str(out_ref.get("sha256", ""))[:12])
            rows.append(
                "<tr>"
                f"<td><code>{escape(str(tool.get('tool', '')))}</code></td>"
                f"<td>{escape(str(tool.get('version', '')))}</td>"
                f"<td>{escape(str(tool.get('exit_code', '')))}</td>"
                f"<td><code>{escape(str(tool.get('outcome', '')))}</code></td>"
                f"<td><code>{out_path}</code> ({out_sha})</td>"
                "</tr>"
            )
        parts.append(
            '<details class="bc-accordion" open><summary><span>Tools Executed '
            f'({len(tools)})</span></summary><div class="bc-accordion-body">'
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Tool</th><th>Version</th><th>Exit Code</th><th>Outcome</th><th>Output Evidence</th>"
            f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div></div></details>"
        )
    operations = report.get("operations") or []
    if operations:
        rows = []
        for op in operations:
            completion = op.get("completion") or {}
            unresolved_items = [
                f"{key}: {item.get('needed', 'unresolved')}"
                for key, item in completion.items()
                if isinstance(item, dict) and item.get("status") != "complete"
            ]
            rows.append(
                "<tr>"
                f"<td><code>{escape(str(op.get('id', '')))}</code></td>"
                f"<td><code>{escape(str(op.get('class', '')))}</code></td>"
                f"<td><code>{escape(str(op.get('status', '')))}</code></td>"
                f"<td>{escape('; '.join(unresolved_items) if unresolved_items else 'All 9 complete')}</td>"
                "</tr>"
            )
        parts.append(
            '<details class="bc-accordion"><summary><span>Operations Coverage '
            f'({len(operations)})</span></summary><div class="bc-accordion-body">'
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Operation</th><th>Class</th><th>Status</th><th>Unresolved Dossier Items</th>"
            f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div></div></details>"
        )
    scope_limits: list[str] = []
    discovery = report.get("discovery") or {}
    if discovery.get("path"):
        scope_limits.append(
            f"<li>Discovery manifest: <code>{escape(str(discovery['path']))}</code> "
            f"(<code>{escape(str(discovery.get('sha256', ''))[:12])}</code>)</li>"
        )
    for cat in (report.get("scope") or {}).get("categories") or []:
        for lim in cat.get("limitations") or []:
            scope_limits.append(
                f"<li><strong>{escape(str(cat.get('category', '')))}</strong> "
                f"({escape(str(cat.get('status', '')))}): {escape(str(lim))}</li>"
            )
    if scope_limits:
        parts.append(
            '<details class="bc-accordion"><summary><span>Discovery &amp; Scope Limitations '
            f'({len(scope_limits)})</span></summary><div class="bc-accordion-body">'
            f"<ul>{''.join(scope_limits)}</ul></div></details>"
        )
    obs_rows = _collect_observations(report, evidence_root)
    obs_html = _render_observations_table(obs_rows)
    if obs_html:
        obs_body = obs_html.replace("<h3>Scanner Observations (Filterable)</h3>", "", 1)
        parts.append(
            '<details class="bc-accordion"><summary><span>Scanner Observations '
            f'({len(obs_rows)})</span></summary><div class="bc-accordion-body">'
            f"{obs_body}</div></details>"
        )
    if not parts:
        return ""
    return (
        '<section id="report-evidence" class="card-section">'
        "<h2>Execution Evidence &amp; Coverage</h2>"
        f"{''.join(parts)}</section>"
    )


def render(
    report: dict[str, Any],
    *,
    title: str = "Security assessment",
    design_assets: Path | None = None,
    presentation: dict[str, Any] | None = None,
    evidence_root: Path | None = None,
) -> str:
    """Render an offline single-file HTML assessment from a schema-v2 report.

    Args:
        report (dict[str, Any]): Validated schema-v2 report dictionary.
        title (str): Page title.
        design_assets (Path | None): Optional B.C. Design System assets directory.
        presentation (dict[str, Any] | None): Optional presentation JSON dictionary.

    Returns:
        str: Complete HTML document string.

    Raises:
        ValueError: If schema_version != 2 or presentation consistency fails.
    """
    if report["schema_version"] != 2:
        raise ValueError("Expected schema version 2")
    if presentation:
        consistency_errors = validate_presentation_consistency(presentation, report["findings"])
        if consistency_errors:
            raise ValueError("; ".join(consistency_errors))
    summaries = risk_summary_map(presentation)
    report_evidence_html = render_report_evidence(report, evidence_root=evidence_root)
    top_nav, nav, overview_narrative, narrative_panels = render_views(
        presentation,
        report["findings"],
        report_evidence_html=report_evidence_html,
    )
    counts = Counter(finding["evidence_status"] for finding in report["findings"])
    count_data = json.dumps(
        {"total": len(report["findings"]), **{status: counts[status] for status in (*ACTIVE, "REFUTED")}},
        separators=(",", ":"),
    ).replace("<", "\\u003c")
    snapshot = report.get("source_snapshot", {})
    handling = report.get("handling", {})
    metadata: list[str] = []
    if handling:
        metadata.append(f'<span class="status-pill">Handling: {escape(handling.get("marking", ""))} — {escape(handling.get("distribution", ""))}</span>')
    if snapshot:
        metadata.append(f'<span class="status-pill">Source snapshot: {escape(snapshot.get("id", ""))}</span>')
    hm_note = ""
    if not report["findings"] and presentation:
        kv_count = sum(
            len(s.get("entries", []))
            for s in presentation.get("sections", [])
            if s.get("purpose") == "known_vulnerabilities"
        )
        if kv_count:
            hm_note = (
                f"No code-level findings were recorded in this scope. "
                f"{kv_count} platform advisory entries are listed under Known Vulnerabilities."
            )
    cvss_context: dict[str, str | dict[str, Any]] = dict(summaries)
    if presentation:
        for sec in presentation.get("sections", []):
            if sec.get("purpose") == "risk_summaries":
                for entry in sec.get("entries", []):
                    for fid in entry.get("findings", []):
                        cvss_context[fid] = f"{entry.get('heading', '')} {entry.get('text', '')}"
    d3_dashboard_html, d3_scripts_html = render_d3_dashboard(presentation)
    if d3_dashboard_html:
        rm_summary = (presentation or {}).get("remediation_assessment", {}).get("summary", {})
        if rm_summary.get("emergency_action_required", 0) > 0:
            metadata.insert(0, '<span class="status-pill" style="background:#fde8e8;color:#9b1c1c;border-color:#f8b4b4">Operational Urgency: EMERGENCY ACTION</span>')
        elif rm_summary.get("critical_remediation_required", 0) > 0:
            metadata.insert(0, '<span class="status-pill" style="background:#fde8e8;color:#9b1c1c;border-color:#f8b4b4">Operational Urgency: CRITICAL</span>')
        matrix_html = d3_dashboard_html
        inner_hm = re.sub(r'^<section class="card-section"[^>]*>\s*<h2[^>]*>.*?</h2>\s*', "", heatmap(report["findings"], note=hm_note), count=1)
        inner_hm = re.sub(r"</section>\s*$", "", inner_hm, count=1)
        dashboard_html = (
            '<details id="acc-index" class="bc-accordion"><summary><span>Active findings quick index</span></summary>'
            f'<div class="bc-accordion-body">{inner_hm}</div></details>'
        )
        rail_title = "On This Page"
    else:
        matrix_html = risk_matrix(report["findings"], cvss_context)
        dashboard_html = heatmap(report["findings"], note=hm_note)
        rail_title = "Assessment Views"
    decisions_by_id = {
        d["id"]: d
        for d in (presentation or {}).get("remediation_assessment", {}).get("decisions", [])
        if "id" in d
    }
    return template(
        "page.html",
        title=escape(title),
        **design_theme(design_assets),
        assurance=escape(report["assurance"]),
        conclusion=escape(report["conclusion"]),
        metadata="".join(metadata),
        count_data=count_data,
        top_nav=top_nav,
        rail_title=rail_title,
        nav=nav,
        kpis="" if d3_dashboard_html else render_kpis(report["findings"]),
        methodology=render_methodology(presentation),
        ai_limits=template("ai-limits-notice.html"),
        dashboard=dashboard_html,
        matrix=matrix_html,
        d3_scripts=d3_scripts_html,
        overview_narrative=overview_narrative,
        narrative_panels=narrative_panels,
        filters=render_filters(report["findings"]),
        details="\n".join(
            finding_detail(f, summaries.get(f["id"]), i, decisions_by_id.get(f["id"]))
            for i, f in enumerate(report["findings"])
        ) or "<p>No findings recorded.</p>",
    )


# Check presentation consistency against findings without requiring full risk coverage.
def validate_presentation_consistency(presentation: dict[str, Any], findings: list[dict[str, Any]]) -> list[str]:
    """Validate presentation consistency against report findings.

    Args:
        presentation (dict[str, Any]): Presentation dictionary.
        findings (list[dict[str, Any]]): Report findings list.

    Returns:
        list[str]: List of validation error messages.
    """
    from validate_assessment import validate_presentation as _validate_pres

    return _validate_pres(presentation, {"findings": findings}, check_risk_coverage=False)


# CLI entrypoint for rendering an offline HTML assessment.
def main() -> None:
    """Parse CLI arguments, validate presentation, combine reports, and write HTML."""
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
        page = render(
            report,
            title=args.title,
            design_assets=args.design_assets,
            presentation=presentation,
            evidence_root=args.report.parent,
        )
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))
    args.output.write_bytes(page.encode("utf-8"))


if __name__ == "__main__":
    main()
