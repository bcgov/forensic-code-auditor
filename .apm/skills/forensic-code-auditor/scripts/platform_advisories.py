#!/usr/bin/env python3
"""Maintain and query a workspace-local multi-source platform advisory inventory.

Key Input Dependencies:
    - WORKSPACE/platform.json (output of scripts/inventory_platform.py)
    - WORKSPACE/platform-advisories.json (output/ledger, never stored in skill repo)
    - Optional WORKSPACE/advisory-sources.json (--sources-config) for audit-specific feeds
    - Optional HTTPS feeds: NVD API v2 and CISA KEV (product/version strings only)

Usage:
    python3 scripts/platform_advisories.py init --platform WORKSPACE/platform.json --inventory WORKSPACE/platform-advisories.json --sources-config WORKSPACE/advisory-sources.json
    python3 scripts/platform_advisories.py enumerate --inventory WORKSPACE/platform-advisories.json --sources-config WORKSPACE/advisory-sources.json
    python3 scripts/platform_advisories.py add --inventory WORKSPACE/platform-advisories.json --advisory-id CVE-2026-83108 --component "Oracle Forms" --source nvd_api_v2 --cvss-score 9.8
    python3 scripts/platform_advisories.py query --inventory WORKSPACE/platform-advisories.json --min-cvss 9.0

Index:
    _utc_now, _empty_inventory, load_inventory, save_inventory, _severity_from_cvss,
    _load_custom_sources, _product_aliases, _recommended_sources_for,
    _find_or_create_component, record_source_query, _append_unique,
    _merge_existing_advisory, merge_advisory, init_from_platform, _fetch_json,
    _extract_nvd_cvss, _extract_nvd_summary, _nvd_items_to_records, query_nvd,
    _matches_aliases, query_cisa_kev, _apply_custom_sources, enumerate_inventory,
    query_local_inventory, _build_parser, _print_query_table, main
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_TIMEOUT = 15
MAX_FEED_BYTES = 20_000_000
MAX_NVD_PAGES = 10
VALID_APPLICABILITY = (
    "CONFIRMED PRESENT",
    "POTENTIAL - VERSION UNVERIFIED",
    "NOT APPLICABLE",
)
FOUNDATION_SOURCES = ("nvd_api_v2", "cisa_kev")
SOURCE_COPY_VALUES = ("PRODUCTION", "OWNER STATEMENT", "LAB IMAGE", "REPOSITORY FILE", "UNKNOWN")
ROLE_VALUES = ("deployed", "workbench")
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
# NVD lists vendor-evaluated (supported) versions as exact CPEs. Absence of an older version from that
# list means "not evaluated", never "not affected", so these verdicts must never become NOT APPLICABLE.
PRESUMED_VERDICTS = (
    "LISTED_AFFECTED",
    "LISTED_AFFECTED_RANGE",
    "PRESUMED_AFFECTED_EARLIER_THAN_LISTED",
    "PRESUMED_AFFECTED_WITHIN_LISTED_SPAN",
)
# Runtime stack that hosts Forms/Reports; each member needs its own version and enumeration.
STACK_DEPENDENCIES: dict[str, list[str]] = {
    "oracle forms": ["Oracle Fusion Middleware", "Oracle WebLogic Server", "Oracle HTTP Server", "Oracle JDK"],
    "oracle reports": ["Oracle Fusion Middleware", "Oracle WebLogic Server", "Oracle HTTP Server", "Oracle JDK"],
}
# Product-level CPE prefixes: finds every CVE carrying any CPE for the product, whatever its versions.
NVD_CPE_HINTS: dict[str, str] = {
    "oracle forms": "cpe:2.3:a:oracle:forms",
    "oracle weblogic server": "cpe:2.3:a:oracle:weblogic_server",
    "oracle fusion middleware": "cpe:2.3:a:oracle:fusion_middleware",
    "oracle http server": "cpe:2.3:a:oracle:http_server",
    "oracle jdk": "cpe:2.3:a:oracle:jdk",
    "oracle jre": "cpe:2.3:a:oracle:jre",
}
_VERSION_RE = re.compile(r"\d+(?:\.\d+)*")
PRODUCT_ALIASES: dict[str, list[str]] = {
    "OpenShift / Kubernetes": ["OpenShift", "Kubernetes"],
    ".NET / ASP.NET Core": [".NET", "ASP.NET Core"],
    "PHP / Laravel": ["PHP", "Laravel"],
    "MariaDB / MySQL": ["MariaDB", "MySQL"],
    "Java launcher (JNLP / Web Start)": ["Java Web Start", "Oracle JRE", "Oracle Forms"],
    "Oracle Access/Identity Manager": ["Oracle Access Manager", "Oracle Identity Manager"],
    "Oracle Database listener": ["Oracle Database"],
}
PLATFORM_SOURCE_HINTS: dict[str, list[dict[str, str]]] = {
    "oracle": [
        {
            "source": "oracle_cpu_and_monthly_alerts",
            "kind": "web_advisory",
            "url": "https://www.oracle.com/security-alerts/",
            "query": "Oracle Critical Patch Update monthly security alert",
        },
    ],
    ".net": [
        {
            "source": "microsoft_msrc",
            "kind": "web_advisory",
            "url": "https://msrc.microsoft.com/update-guide/vulnerability",
            "query": "ASP.NET Core .NET MSRC security update",
        },
    ],
    "openshift": [
        {
            "source": "redhat_security_data",
            "kind": "web_advisory",
            "url": "https://access.redhat.com/security/security-updates/",
            "query": "Red Hat OpenShift Kubernetes CVE",
        },
    ],
    "kubernetes": [
        {
            "source": "kubernetes_cve_feed",
            "kind": "web_advisory",
            "url": "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/",
            "query": "Kubernetes official CVE feed",
        },
    ],
    "keycloak": [
        {
            "source": "keycloak_ghsa",
            "kind": "web_advisory",
            "url": "https://github.com/keycloak/keycloak/security/advisories",
            "query": "Keycloak GitHub Security Advisories",
        },
    ],
    "spring": [
        {
            "source": "spring_security_advisories",
            "kind": "web_advisory",
            "url": "https://spring.io/security",
            "query": "Spring Boot security advisories",
        },
    ],
    "postgresql": [
        {
            "source": "postgresql_security",
            "kind": "web_advisory",
            "url": "https://www.postgresql.org/support/security/",
            "query": "PostgreSQL security information",
        },
    ],
}


# Return current UTC timestamp in ISO-8601 Z format.
def _utc_now() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 with Z suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Build a fresh empty advisory inventory structure.
def _empty_inventory() -> dict:
    """Create a blank workspace advisory inventory dictionary.

    Returns:
        dict: Schema-v1 inventory with empty components and advisories lists.
    """
    return {
        "schema_version": 1,
        "generated_at": _utc_now(),
        "components": [],
        "advisories": [],
    }


# Load an existing workspace advisory inventory or initialize a blank one.
def load_inventory(path: Path) -> dict:
    """Load an existing workspace advisory inventory or return a blank structure.

    Args:
        path (Path): Path to WORKSPACE/platform-advisories.json.

    Returns:
        dict: Parsed inventory dictionary with required top-level keys.
    """
    if not path.exists():
        return _empty_inventory()
    data = json.loads(path.read_text(encoding="utf-8"))
    data.setdefault("schema_version", 1)
    data.setdefault("generated_at", _utc_now())
    data.setdefault("components", [])
    data.setdefault("advisories", [])
    return data


# Persist the advisory inventory to the external audit workspace.
def save_inventory(path: Path, data: dict) -> None:
    """Write the advisory inventory JSON to the workspace path.

    Args:
        path (Path): Destination file path inside WORKSPACE.
        data (dict): Advisory inventory dictionary to serialize.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    data["generated_at"] = _utc_now()
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


# Map numeric CVSS base score to qualitative severity label.
def _severity_from_cvss(score: float | None) -> str:
    """Map a numeric CVSS base score to a qualitative severity string.

    Args:
        score (float | None): CVSS base score or None.

    Returns:
        str: Qualitative severity label.
    """
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


# Parse the first dotted numeric run of a version string into an integer tuple.
def parse_version(value: object) -> tuple[int, ...] | None:
    """Parse a version string such as ``12.2.1.3.0`` into a comparable tuple.

    Args:
        value (object): Version text; ``unknown``/empty values yield None.

    Returns:
        tuple[int, ...] | None: Integer segments, or None when no numeric version exists.
    """
    text = re.sub(r"(?<=\d)_(?=\d)", ".", str(value or ""))  # Java style 1.8.0_291 -> 1.8.0.291
    match = _VERSION_RE.search(text)
    if not match:
        return None
    return tuple(int(part) for part in match.group(0).split("."))


# Drop trailing zero segments (keeping three) so 12.2.1.3.0 equals 12.2.1.3.
def _norm_version(version: tuple[int, ...]) -> tuple[int, ...]:
    """Normalize a version tuple by trimming trailing zero segments beyond the third."""
    parts = list(version)
    while len(parts) < 3:
        parts.append(0)
    while len(parts) > 3 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


# Decide whether a deployed version is affected, presumed affected, or unresolved for one advisory.
def assess_version(
    deployed: object,
    listed_versions: list[str],
    ranges: list[dict] | None = None,
    line_depth: int | None = None,
) -> tuple[str, str]:
    """Assess a deployed version against vendor-listed affected versions (any product).

    The vendor list covers only evaluated (supported) releases. A deployed release that is earlier
    than every listed release in the same product line (first three segments) is presumed affected
    because the vulnerable code usually predates the listed fix line; this stays a presumption until
    evidence shows the flaw was introduced later. No path returns "not applicable".

    Args:
        deployed (object): Deployed version string.
        listed_versions (list[str]): Exact affected versions printed by the source.
        ranges (list[dict] | None): Optional ``{start,start_inclusive,end,end_inclusive}`` bounds.

    Returns:
        tuple[str, str]: Verdict code and a one-line reason.
    """
    dep_raw = parse_version(deployed)
    if dep_raw is None or len(dep_raw) < 2:
        return "UNKNOWN_DEPLOYED_VERSION", "deployed version is missing or has fewer than two segments"
    # Product line = leading segments. Four-or-more-segment schemes (Oracle 12.2.1.3.0) use three; semver-style use two.
    depth = line_depth or (3 if len(dep_raw) >= 4 else 2)
    dep = _norm_version(dep_raw)
    candidates: list[tuple[int, ...]] = []
    for text in listed_versions:
        parsed = parse_version(text)
        if parsed is not None:
            candidates.append(_norm_version(parsed))
    for rng in ranges or []:
        lo = parse_version(rng.get("start"))
        hi = parse_version(rng.get("end"))
        lo_n = _norm_version(lo) if lo else None
        hi_n = _norm_version(hi) if hi else None
        above = lo_n is None or dep > lo_n or (dep == lo_n and rng.get("start_inclusive", True))
        below = hi_n is None or dep < hi_n or (dep == hi_n and rng.get("end_inclusive", False))
        if above and below and (lo_n or hi_n):
            return "LISTED_AFFECTED_RANGE", "deployed version falls inside a source-listed affected range"
        candidates.extend(b for b in (lo_n, hi_n) if b)
    if dep in candidates:
        return "LISTED_AFFECTED", "deployed version is listed as affected"
    if not candidates:
        return "UNKNOWN_NO_AFFECTED_VERSIONS_PARSED", "source listed no parseable affected versions; check the vendor advisory"
    same_line = [c for c in candidates if c[:depth] == dep[:depth]]
    if same_line:
        if len(dep) < max(len(c) for c in same_line):
            return (
                "UNKNOWN_PATCH_LEVEL_NEEDED",
                "deployed version lacks the update/patch precision the source lists (for example 1.8 versus 1.8.0 update 291); obtain the exact build",
            )
        if dep < min(same_line):
            return (
                "PRESUMED_AFFECTED_EARLIER_THAN_LISTED",
                "same product line and earlier than every listed version; vendor lists evaluated releases only, "
                "so never cleared by omission—grade applicability via remediation_policy.py (inferred/potential until feature lineage is verified)",
            )
        if dep <= max(same_line):
            return "PRESUMED_AFFECTED_WITHIN_LISTED_SPAN", "between listed releases of the same product line and not itself evaluated; grade applicability via remediation_policy.py"
        return "UNKNOWN_NEWER_THAN_LISTED", "newer than every listed release of its line; check applied patch level"
    if dep[:depth] < min(c[:depth] for c in candidates):
        return "UNKNOWN_OLDER_PRODUCT_LINE", "older product line than any listed; not evaluated, never cleared by omission—grade applicability via remediation_policy.py"
    return "UNKNOWN_DIFFERENT_PRODUCT_LINE", "different product line from every listed version; determine from vendor advisory"


# Recompute and store the version assessment on an advisory entry.
def _refresh_assessment(entry: dict) -> None:
    """Attach ``version_assessment`` to an advisory from its queried version and listed versions."""
    verdict, reason = assess_version(
        entry.get("queried_version"), entry.get("affected_versions", []), entry.get("affected_ranges", []),
        line_depth=entry.get("version_line_depth"),
    )
    entry["version_assessment"] = {
        "deployed_version": entry.get("queried_version") or "",
        "verdict": verdict,
        "reason": reason,
        "listed_affected_versions": list(entry.get("affected_versions", [])),
    }


# Load optional audit-specific platform source definitions from WORKSPACE JSON.
def _load_custom_sources(sources_config: Path | None) -> dict[str, list[dict[str, str]]]:
    """Load custom platform_sources mapping from an audit-specific JSON file.

    Args:
        sources_config (Path | None): Optional path to WORKSPACE/advisory-sources.json.

    Returns:
        dict[str, list[dict[str, str]]]: Product-name-to-source-list mapping.
    """
    if sources_config is None:
        return {}
    payload = json.loads(sources_config.read_text(encoding="utf-8"))
    return payload.get("platform_sources", {})


# Read one optional dict section (cpe_hints, stack_dependencies) from the sources config.
def _load_config_section(sources_config: Path | None, key: str) -> dict:
    """Return a top-level mapping from advisory-sources.json, or {} when absent."""
    if sources_config is None:
        return {}
    section = json.loads(sources_config.read_text(encoding="utf-8")).get(key, {})
    return section if isinstance(section, dict) else {}


# Return canonical search aliases for composite or generic product display labels.
def _product_aliases(product: str) -> list[str]:
    """Expand a component display name into canonical vendor/product search terms.

    Args:
        product (str): Component display name from inventory_platform.py.

    Returns:
        list[str]: Canonical product search strings.
    """
    return PRODUCT_ALIASES.get(product, [product])


# Collect built-in platform hints and audit-specific custom sources for a product.
def _recommended_sources_for(product: str, custom_sources: dict[str, list[dict[str, str]]]) -> list[dict[str, str]]:
    """Build deduplicated platform-specific advisory sources for a product.

    Args:
        product (str): Component product name.
        custom_sources (dict[str, list[dict[str, str]]]): Audit-specific source overrides.

    Returns:
        list[dict[str, str]]: Recommended platform-specific source descriptors.
    """
    recs: list[dict[str, str]] = []
    seen: set[str] = set()
    lowered = product.lower()
    for token, entries in PLATFORM_SOURCE_HINTS.items():
        if token in lowered:
            for entry in entries:
                if entry["source"] not in seen:
                    seen.add(entry["source"])
                    recs.append(dict(entry))
    for key, entries in custom_sources.items():
        if key.lower() in lowered or lowered in key.lower():
            for entry in entries:
                if entry["source"] not in seen:
                    seen.add(entry["source"])
                    recs.append(dict(entry))
    return recs


# Locate or create a component entry keyed by (product, version).
def _find_or_create_component(
    inventory: dict,
    product: str,
    version: str | None,
    custom_sources: dict[str, list[dict[str, str]]] | None = None,
) -> dict:
    """Find an existing component entry or append a new incomplete entry.

    Args:
        inventory (dict): Loaded advisory inventory dictionary.
        product (str): Component product name.
        version (str | None): Component version string or None.
        custom_sources (dict | None): Optional audit-specific source mapping.

    Returns:
        dict: Matching or newly created component dictionary.
    """
    ver = version or "unknown"
    recs = _recommended_sources_for(product, custom_sources or {})
    for comp in inventory["components"]:
        if comp["product"].lower() == product.lower() and (comp.get("version") or "unknown") == ver:
            existing_srcs = {r["source"] for r in comp.setdefault("recommended_sources", [])}
            for rec in recs:
                if rec["source"] not in existing_srcs:
                    comp["recommended_sources"].append(rec)
                    existing_srcs.add(rec["source"])
            return comp
    comp = {
        "product": product,
        "version": ver,
        "patch_level": "unknown",
        "enumeration_status": "ENUMERATION_INCOMPLETE",
        "recommended_sources": recs,
        "sources_queried": [],
    }
    inventory["components"].append(comp)
    return comp


# Record source query metadata and recompute coverage-based completion status.
def record_source_query(
    comp: dict,
    source: str,
    query: str,
    status: str,
    candidate_count: int,
    queried_at: str | None = None,
) -> None:
    """Record a source-query entry and mark COMPLETE only when all required sources are OK.

    Args:
        comp (dict): Component dictionary from the inventory.
        source (str): Source identifier (e.g. nvd_api_v2, cisa_kev, oracle_cpu).
        query (str): Product/version query string sent to the source.
        status (str): Outcome status (OK, PARTIAL_MANUAL, INVALID_RESPONSE, HTTP_*, etc.).
        candidate_count (int): Number of candidate advisories returned.
        queried_at (str | None): Optional ISO-8601 UTC timestamp override.
    """
    ts = queried_at or _utc_now()
    for entry in comp.setdefault("sources_queried", []):
        if entry["source"] == source and entry["query"] == query:
            entry["queried_at"] = ts
            entry["status"] = status
            entry["candidate_count"] = candidate_count
            break
    else:
        comp["sources_queried"].append({
            "source": source,
            "query": query,
            "queried_at": ts,
            "status": status,
            "candidate_count": candidate_count,
        })
    latest_by_source: dict[str, str] = {}
    for entry in comp["sources_queried"]:
        latest_by_source[entry["source"]] = entry.get("status", "UNKNOWN")
    ok_sources = {src for src, st in latest_by_source.items() if st == "OK"}
    required = set(FOUNDATION_SOURCES) | {r["source"] for r in comp.get("recommended_sources", [])}
    complete = required.issubset(ok_sources)
    comp.pop("enumeration_note", None)
    # CISA KEV lists exploited CVEs only, so it never stands in for a full enumeration.
    if comp.get("recommended_sources"):
        nvd_counts = [e.get("candidate_count", 0) for e in comp["sources_queried"] if e["source"] == "nvd_api_v2" and e.get("status") == "OK"]
        if nvd_counts and sum(nvd_counts) == 0:
            complete = False
            comp["enumeration_note"] = "NVD returned zero candidates for a vendor-tracked product; zero hits is suspect, confirm with the vendor advisory pages"
    if comp.get("role") and parse_version(comp.get("version")) is None:
        complete = False
        comp["enumeration_note"] = "declared system has no version; obtain the deployed version from the owner"
    comp["enumeration_status"] = "ENUMERATION_COMPLETE" if complete else "ENUMERATION_INCOMPLETE"


# Append items from src into target list without duplicates.
def _append_unique(target: list, items: list) -> None:
    """Append unique items from items into target in order.

    Args:
        target (list): Destination list mutated in place.
        items (list): Candidate items to append if not already present.
    """
    for item in items:
        if item and item not in target:
            target.append(item)


# Merge new source provenance and metadata into an existing advisory record.
def _merge_existing_advisory(
    existing: dict,
    record: dict,
    now: str,
    allow_adjudicate: bool = False,
) -> dict:
    """Update an existing advisory entry while preserving analyst adjudication and score/vector pairing.

    Args:
        existing (dict): Existing advisory dictionary in inventory.
        record (dict): Incoming advisory dictionary to merge.
        now (str): Current UTC ISO-8601 timestamp.
        allow_adjudicate (bool): Only True when an explicit analyst adjudication is passed.

    Returns:
        dict: Updated existing advisory entry.
    """
    _append_unique(existing["sources"], record.get("sources", []))
    _append_unique(existing["urls"], record.get("urls", []))
    _append_unique(existing["affected_versions"], record.get("affected_versions", []))
    _append_unique(existing.setdefault("affected_ranges", []), record.get("affected_ranges", []))
    if record.get("not_applicable_evidence"):
        existing["not_applicable_evidence"] = record["not_applicable_evidence"]
    score = record.get("cvss_score")
    if score is not None and (existing.get("cvss_score") is None or score > existing["cvss_score"]):
        existing["cvss_score"] = score
        existing["severity"] = _severity_from_cvss(score)
        existing["cvss_vector"] = record.get("cvss_vector") or ""
    if record.get("summary") and not existing.get("summary"):
        existing["summary"] = record["summary"]
    if allow_adjudicate and record.get("applicability"):
        existing["applicability"] = record["applicability"]
    if record.get("notes"):
        existing["notes"] = (existing.get("notes", "") + " " + record["notes"]).strip()
    existing["last_seen_at"] = now
    _refresh_assessment(existing)
    return existing


# Insert or merge an advisory keyed by (advisory_id, component).
def merge_advisory(
    inventory: dict,
    record: dict,
    *,
    allow_adjudicate: bool = False,
) -> tuple[dict, bool]:
    """Insert or merge an advisory by (advisory_id, component).

    Args:
        inventory (dict): Loaded advisory inventory dictionary.
        record (dict): Advisory record to insert or merge.
        allow_adjudicate (bool): Whether caller is authorized to set/override applicability.

    Returns:
        tuple[dict, bool]: Tuple of (advisory entry, True if newly created).
    """
    now = _utc_now()
    adv_id = record["advisory_id"].strip().upper()
    component = record["component"].strip()
    q_ver = str(record.get("queried_version") or "").strip()
    for existing in inventory["advisories"]:
        if (
            existing["advisory_id"].upper() == adv_id
            and existing["component"].lower() == component.lower()
            and str(existing.get("queried_version") or "").strip() == q_ver
        ):
            return _merge_existing_advisory(existing, record, now, allow_adjudicate=allow_adjudicate), False

    score = record.get("cvss_score")
    applicability = record.get("applicability") if allow_adjudicate else "POTENTIAL - VERSION UNVERIFIED"
    entry = {
        "advisory_id": adv_id,
        "component": component,
        "queried_version": record.get("queried_version") or "",
        "affected_versions": [v for v in record.get("affected_versions", []) if v],
        "affected_ranges": list(record.get("affected_ranges", [])),
        "not_applicable_evidence": record.get("not_applicable_evidence") or "",
        "cvss_score": score,
        "cvss_vector": record.get("cvss_vector") or "",
        "severity": record.get("severity") or _severity_from_cvss(score),
        "sources": [s for s in record.get("sources", []) if s],
        "urls": [u for u in record.get("urls", []) if u],
        "summary": record.get("summary") or "",
        "applicability": applicability or "POTENTIAL - VERSION UNVERIFIED",
        "first_seen_at": now,
        "last_seen_at": now,
        "notes": record.get("notes") or "",
    }
    _refresh_assessment(entry)
    inventory["advisories"].append(entry)
    return entry, True


# Seed component entries from WORKSPACE/platform.json without dropping prior advisories.
def init_from_platform(
    platform_path: Path,
    inventory_path: Path,
    sources_config: Path | None = None,
) -> dict:
    """Seed component entries from WORKSPACE/platform.json without overwriting advisories.

    Args:
        platform_path (Path): Path to WORKSPACE/platform.json.
        inventory_path (Path): Path to WORKSPACE/platform-advisories.json.
        sources_config (Path | None): Optional WORKSPACE/advisory-sources.json path.

    Returns:
        dict: Updated inventory dictionary written to disk.
    """
    platform = json.loads(platform_path.read_text(encoding="utf-8"))
    custom_sources = _load_custom_sources(sources_config)
    inventory = load_inventory(inventory_path)
    seen: set[tuple[str, str]] = set()
    for comp in platform.get("components", []):
        key = (comp["product"].lower(), comp.get("version") or "unknown")
        if key not in seen:
            seen.add(key)
            _find_or_create_component(inventory, comp["product"], comp.get("version"), custom_sources)
    save_inventory(inventory_path, inventory)
    return inventory


# Fetch and parse a bounded JSON response from an HTTPS (or localhost test) endpoint.
def _fetch_json(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_FEED_BYTES,
    headers: dict[str, str] | None = None,
) -> dict:
    """Fetch and parse a bounded JSON payload from an approved feed URL.

    Args:
        url (str): HTTPS URL (or http://127.0.0.1 / http://localhost for local tests).
        timeout (int): Socket timeout in seconds.
        max_bytes (int): Maximum response bytes to read.

    Returns:
        dict: Parsed JSON payload.

    Raises:
        ValueError: If URL scheme is non-HTTPS remote or response exceeds max_bytes.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost")):
        raise ValueError(f"unsupported feed URL scheme: {parsed.scheme}")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "forensic-code-auditor/1.0 (+https://github.com/bcgov/forensic-code-auditor)", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("feed response exceeds byte limit")
        return json.loads(raw.decode("utf-8"))


# Extract the highest-precedence CVSS score and vector from an NVD CVE object.
def _extract_nvd_cvss(cve: dict) -> tuple[float | None, str]:
    """Extract CVSS base score and vector string from an NVD CVE record.

    Args:
        cve (dict): NVD CVE dictionary.

    Returns:
        tuple[float | None, str]: Base score (or None) and vector string.
    """
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        items = metrics.get(key) or []
        if items:
            cvss = items[0].get("cvssData", {})
            return cvss.get("baseScore"), cvss.get("vectorString", "")
    return None, ""


# Extract the English description from an NVD CVE object.
def _extract_nvd_summary(cve: dict) -> str:
    """Return the English summary description from an NVD CVE record.

    Args:
        cve (dict): NVD CVE dictionary.

    Returns:
        str: English description or empty string.
    """
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            return desc.get("value", "")
    return ""


# Collect affected versions and ranges from an NVD CVE's CPE configurations for one product.
def _extract_nvd_affected(cve: dict, aliases: list[str]) -> tuple[list[str], list[dict]]:
    """Read vulnerable CPE matches whose vendor/product match any alias.

    Args:
        cve (dict): NVD CVE dictionary.
        aliases (list[str]): Product alias strings for the component.

    Returns:
        tuple[list[str], list[dict]]: Exact affected versions and ``{start,end,...}`` range dicts.
    """
    versions: list[str] = []
    ranges: list[dict] = []
    token_sets = [[t.lower() for t in alias.split() if len(t) > 2] for alias in aliases]
    for config in cve.get("configurations") or []:
        for node in (config.get("nodes") or []) if isinstance(config, dict) else []:
            for match in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                if not isinstance(match, dict) or not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria", "")).split(":")
                if len(parts) < 6:
                    continue
                haystack = f"{parts[3]} {parts[4]}".replace("_", " ").lower()
                if not any(tokens and all(tok in haystack for tok in tokens) for tokens in token_sets):
                    continue
                if parts[5] not in ("*", "-", ""):
                    version_text = parts[5]
                    update = re.fullmatch(r"update_?(\d+)", parts[6]) if len(parts) > 6 else None
                    if update:
                        version_text = f"{version_text}.{update.group(1)}"  # Java CPEs carry the update in the next field
                    if version_text not in versions:
                        versions.append(version_text)
                    continue
                start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                end = match.get("versionEndIncluding") or match.get("versionEndExcluding")
                if start or end:
                    rng = {
                        "start": start,
                        "start_inclusive": bool(match.get("versionStartIncluding")),
                        "end": end,
                        "end_inclusive": bool(match.get("versionEndIncluding")),
                    }
                    if rng not in ranges:
                        ranges.append(rng)
    return versions, ranges


# Convert validated NVD vulnerability items into candidate advisory dicts.
def _nvd_items_to_records(items: list[dict], product: str, version: str | None) -> list[dict]:
    """Convert raw NVD vulnerability list items into candidate advisory records.

    Args:
        items (list[dict]): Validated `vulnerabilities` list from NVD API v2.
        product (str): Component display name.
        version (str | None): Queried component version string.

    Returns:
        list[dict]: Candidate advisory dictionaries.
    """
    records: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("invalid NVD vulnerability item")
        cve = item.get("cve")
        if not isinstance(cve, dict):
            raise ValueError("invalid NVD cve object")
        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not cve_id.strip():
            continue
        score, vector = _extract_nvd_cvss(cve)
        affected, ranges = _extract_nvd_affected(cve, _product_aliases(product))
        records.append({
            "advisory_id": cve_id,
            "component": product,
            "queried_version": version or "",
            "affected_versions": affected,
            "affected_ranges": ranges,
            "cvss_score": score,
            "cvss_vector": vector,
            "sources": ["nvd_api_v2"],
            "urls": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            "summary": _extract_nvd_summary(cve),
        })
    return records


# Query NVD API v2 across aliases and pages, validating response structure.
def query_nvd(
    product: str,
    version: str | None,
    nvd_url: str = NVD_API_URL,
    timeout: int = DEFAULT_TIMEOUT,
    cpe_hints: dict[str, str] | None = None,
) -> tuple[str, list[dict]]:
    """Query NVD API v2 with pagination and response validation across product aliases.

    Args:
        product (str): Component product name.
        version (str | None): Component version string (stored as queried_version).
        nvd_url (str): NVD API v2 base URL.
        timeout (int): HTTP timeout in seconds.
        cpe_hints (dict[str, str] | None): Lower-case alias to ``cpe:2.3:a:vendor:product`` prefix,
            merged over the built-in hints so any technology can add a product-level CPE query.

    Returns:
        tuple[str, list[dict]]: Outcome status (OK, PARTIAL, INVALID_RESPONSE, HTTP_*, NETWORK_ERROR) and records.
    """
    results: list[dict] = []
    seen_ids: set[str] = set()
    partial = False
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else None
    local = urllib.parse.urlparse(nvd_url).hostname in ("127.0.0.1", "localhost")
    queries = [("keywordSearch", alias) for alias in _product_aliases(product)]
    hints = {**NVD_CPE_HINTS, **{k.lower(): v for k, v in (cpe_hints or {}).items()}}
    queries += [("virtualMatchString", hints[a.lower()]) for a in _product_aliases(product) if a.lower() in hints]
    first_request = True
    for param, value in queries:
        start_index = 0
        for _ in range(MAX_NVD_PAGES):
            sep = "&" if "?" in nvd_url else "?"
            url = f"{nvd_url}{sep}{param}={urllib.parse.quote(value, safe='')}&startIndex={start_index}"
            if not local and not first_request:
                time.sleep(0.7 if api_key else 6.5)  # NVD public rate limit: 5 requests / 30 s without a key
            first_request = False
            try:
                payload = _fetch_json(url, timeout=timeout, headers=headers)
            except urllib.error.HTTPError as exc:
                return (f"PARTIAL_HTTP_{exc.code}" if results else f"HTTP_{exc.code}"), results
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
                return ("PARTIAL" if results else "NETWORK_ERROR"), results

            if not isinstance(payload, dict):
                return "INVALID_RESPONSE", results
            vulns = payload.get("vulnerabilities")
            total = payload.get("totalResults")
            if not isinstance(vulns, list) or not isinstance(total, int) or isinstance(total, bool) or total < 0:
                return "INVALID_RESPONSE", results
            try:
                batch = _nvd_items_to_records(vulns, product, version)
            except ValueError:
                return "INVALID_RESPONSE", results
            for rec in batch:
                if rec["advisory_id"] not in seen_ids:
                    seen_ids.add(rec["advisory_id"])
                    results.append(rec)
            start_index += len(vulns)
            if not vulns and start_index < total:
                return "PARTIAL", results
            if start_index >= total:
                break
        else:
            partial = True
    return ("PARTIAL" if partial else "OK"), results


# Check whether a CISA KEV vulnerability entry matches any canonical product alias.
def _matches_aliases(vuln: dict, aliases: list[str]) -> bool:
    """Return True if all tokens of at least one product alias appear in the KEV record.

    Args:
        vuln (dict): Single vulnerability entry from CISA KEV.
        aliases (list[str]): Canonical product aliases.

    Returns:
        bool: True when any alias matches vendor, product, or description.
    """
    haystack = f"{vuln.get('vendorProject', '')} {vuln.get('product', '')} {vuln.get('shortDescription', '')}".lower()
    for alias in aliases:
        tokens = [t.lower() for t in alias.split() if len(t) > 2]
        if tokens and all(tok in haystack for tok in tokens):
            return True
    return False


# Query CISA KEV catalog for matching product aliases with schema validation.
def query_cisa_kev(
    product: str,
    kev_url: str = CISA_KEV_URL,
    timeout: int = DEFAULT_TIMEOUT,
    cached_feed: dict | None = None,
) -> tuple[str, list[dict], dict | None]:
    """Match product aliases against the CISA KEV JSON catalog.

    Args:
        product (str): Component product name.
        kev_url (str): CISA KEV JSON feed URL.
        timeout (int): HTTP timeout in seconds.
        cached_feed (dict | None): Previously fetched KEV payload to reuse.

    Returns:
        tuple[str, list[dict], dict | None]: Status, matched advisories, and cached feed.
    """
    feed = cached_feed
    if feed is None:
        try:
            feed = _fetch_json(kev_url, timeout=timeout)
        except urllib.error.HTTPError as exc:
            return f"HTTP_{exc.code}", [], None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError):
            return "NETWORK_ERROR", [], None

    if not isinstance(feed, dict):
        return "INVALID_RESPONSE", [], None
    vulns = feed.get("vulnerabilities")
    if not isinstance(vulns, list) or any(not isinstance(v, dict) for v in vulns):
        return "INVALID_RESPONSE", [], None

    aliases = _product_aliases(product)
    results: list[dict] = []
    for vuln in vulns:
        cve_id = vuln.get("cveID")
        if cve_id and _matches_aliases(vuln, aliases):
            results.append({
                "advisory_id": cve_id,
                "component": product,
                "affected_versions": [],
                "cvss_score": None,
                "cvss_vector": "",
                "sources": ["cisa_kev"],
                "urls": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                "summary": vuln.get("shortDescription", ""),
                "notes": f"CISA KEV dueDate={vuln.get('dueDate', 'unknown')}",
            })
    return "OK", results, feed


# Attach recommended platform-specific sources and query any custom JSON feeds.
def _apply_custom_sources(
    comp: dict,
    inventory: dict,
    custom_sources: dict[str, list[dict[str, str]]],
    timeout: int,
) -> None:
    """Attach platform-specific source hints and fetch custom json_feed sources.

    Args:
        comp (dict): Component dictionary.
        inventory (dict): Advisory inventory dictionary.
        custom_sources (dict): Audit-specific source mapping.
        timeout (int): HTTP timeout in seconds.
    """
    recs = _recommended_sources_for(comp["product"], custom_sources)
    existing_recs = {r["source"] for r in comp.setdefault("recommended_sources", [])}
    for rec in recs:
        if rec["source"] not in existing_recs:
            comp["recommended_sources"].append(rec)
            existing_recs.add(rec["source"])
    for rec in comp["recommended_sources"]:
        if rec.get("kind") == "json_feed" and rec.get("url"):
            try:
                payload = _fetch_json(rec["url"], timeout=timeout)
                hits = payload.get("advisories") if isinstance(payload, dict) else None
                if not isinstance(hits, list) or any(not isinstance(h, dict) or not str(h.get("advisory_id", "")).strip() for h in hits):
                    record_source_query(comp, rec["source"], rec.get("query", rec["url"]), "INVALID_RESPONSE", 0)
                    continue
                for hit in hits:
                    clean_hit = dict(hit, component=comp["product"], queried_version=comp.get("version") or "", sources=[rec["source"]])
                    merge_advisory(inventory, clean_hit, allow_adjudicate=False)
                record_source_query(comp, rec["source"], rec.get("query", rec["url"]), "OK", len(hits))
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError):
                record_source_query(comp, rec["source"], rec.get("query", rec["url"]), "NETWORK_ERROR", 0)
        else:
            existing_ok = any(
                s["source"] == rec["source"] and s.get("status") == "OK"
                for s in comp.get("sources_queried", [])
            )
            if not existing_ok:
                record_source_query(comp, rec["source"], rec.get("query", rec.get("url", "")), "MANUAL_OR_WEB_SEARCH_REQUIRED", 0)


# Run multi-source NVD + CISA KEV + custom source enumeration across all components.
def enumerate_inventory(
    inventory_path: Path,
    platform_path: Path | None = None,
    nvd_url: str = NVD_API_URL,
    kev_url: str = CISA_KEV_URL,
    timeout: int = DEFAULT_TIMEOUT,
    sources_config: Path | None = None,
    only: str | None = None,
) -> dict:
    """Run multi-source NVD + CISA KEV + custom source enumeration into WORKSPACE.

    Args:
        only (str | None): Case-insensitive product substring; enumerate just that technology.
        inventory_path (Path): Path to WORKSPACE/platform-advisories.json.
        platform_path (Path | None): Optional WORKSPACE/platform.json to seed first.
        nvd_url (str): NVD API v2 endpoint URL.
        kev_url (str): CISA KEV JSON endpoint URL.
        timeout (int): HTTP timeout in seconds.
        sources_config (Path | None): Optional WORKSPACE/advisory-sources.json path.

    Returns:
        dict: Updated advisory inventory dictionary.
    """
    if platform_path is not None:
        init_from_platform(platform_path, inventory_path, sources_config=sources_config)
    custom_sources = _load_custom_sources(sources_config)
    inventory = load_inventory(inventory_path)
    kev_cache = None
    cpe_hints = _load_config_section(sources_config, "cpe_hints")
    for comp in inventory["components"]:
        product = comp["product"]
        if only and only.lower() not in product.lower():
            continue
        version = comp.get("version")
        nvd_query = ", ".join(_product_aliases(product))
        nvd_status, nvd_hits = query_nvd(product, version, nvd_url=nvd_url, timeout=timeout, cpe_hints=cpe_hints)
        for hit in nvd_hits:
            merge_advisory(inventory, hit, allow_adjudicate=False)
        record_source_query(comp, "nvd_api_v2", nvd_query, nvd_status, len(nvd_hits))

        kev_status, kev_hits, kev_cache = query_cisa_kev(
            product, kev_url=kev_url, timeout=timeout, cached_feed=kev_cache
        )
        for hit in kev_hits:
            merge_advisory(inventory, hit, allow_adjudicate=False)
        record_source_query(comp, "cisa_kev", product, kev_status, len(kev_hits))

        _apply_custom_sources(comp, inventory, custom_sources, timeout)

    save_inventory(inventory_path, inventory)
    return inventory


# Filter and sort the workspace advisory inventory for inspection.
def query_local_inventory(
    inventory_path: Path,
    component: str | None = None,
    min_cvss: float | None = None,
    advisory_id: str | None = None,
    applicability: str | None = None,
    incomplete_only: bool = False,
    severities: list[str] | None = None,
    version: str | None = None,
    verdict_prefix: str | None = None,
) -> dict:
    """Filter and sort the local workspace advisory inventory.

    Args:
        inventory_path (Path): Path to WORKSPACE/platform-advisories.json.
        component (str | None): Case-insensitive substring filter on component name.
        min_cvss (float | None): Minimum CVSS score filter.
        advisory_id (str | None): Exact advisory ID filter.
        applicability (str | None): Exact applicability status filter.
        incomplete_only (bool): If True, return only components missing required OK sources.

    Returns:
        dict: Filtered components and CVSS-sorted advisories.
    """
    inventory = load_inventory(inventory_path)
    comp_filter = component.lower() if component else None
    components = [
        c for c in inventory["components"]
        if (not comp_filter or comp_filter in c["product"].lower())
        and (not incomplete_only or c.get("enumeration_status") != "ENUMERATION_COMPLETE")
    ]
    adv_target = advisory_id.strip().upper() if advisory_id else None
    advisories = [
        a for a in inventory["advisories"]
        if (not comp_filter or comp_filter in a["component"].lower())
        and (min_cvss is None or (a.get("cvss_score") or 0.0) >= min_cvss)
        and (not adv_target or a["advisory_id"].upper() == adv_target)
        and (not applicability or a.get("applicability") == applicability)
        and (not severities or a.get("severity") in severities)
        and (not version or str(a.get("queried_version") or "") == version)
        and (not verdict_prefix or str(a.get("version_assessment", {}).get("verdict", "")).startswith(verdict_prefix))
    ]
    advisories.sort(
        key=lambda a: (-(a.get("cvss_score") if a.get("cvss_score") is not None else -1.0), a["advisory_id"]),
    )
    return {"components": components, "advisories": advisories}


# Record an owner-stated system version, plus the dependent stack that hosts it.
def declare_component(
    inventory_path: Path,
    product: str,
    version: str,
    *,
    role: str,
    source_copy: str,
    depends_on: list[str] | None = None,
    stack_versions: dict[str, str] | None = None,
    sources_config: Path | None = None,
    include_stack: bool = True,
) -> dict:
    """Declare a deployed or workbench component and its hosting stack for any technology.

    A deployed system and a workbench copy are separate components even for the same product, so each
    version is enumerated and reported on its own. Stack members default to version ``unknown`` (an
    incomplete enumeration) until the owner supplies versions via ``stack_versions``.

    Args:
        inventory_path (Path): WORKSPACE/platform-advisories.json.
        product (str): Component name, for example ``Oracle Forms`` or ``nginx``.
        version (str): Version as stated by the source named in ``source_copy``.
        role (str): ``deployed`` or ``workbench``.
        source_copy (str): Evidence class from SOURCE_COPY_VALUES.
        depends_on (list[str] | None): Extra component names this one needs or is hosted by.
        stack_versions (dict[str, str] | None): Version per stack member name.
        sources_config (Path | None): Optional config adding ``stack_dependencies`` and sources.
        include_stack (bool): Add the known/configured hosting stack members.

    Returns:
        dict: Updated inventory.

    Raises:
        ValueError: For an unknown role or source_copy value.
    """
    if role not in ROLE_VALUES or source_copy not in SOURCE_COPY_VALUES:
        raise ValueError(f"role must be one of {ROLE_VALUES} and source_copy one of {SOURCE_COPY_VALUES}")
    custom_sources = _load_custom_sources(sources_config)
    stacks = {**STACK_DEPENDENCIES, **{k.lower(): v for k, v in _load_config_section(sources_config, "stack_dependencies").items()}}
    inventory = load_inventory(inventory_path)
    members = list(depends_on or [])
    if include_stack:
        members += [m for m in stacks.get(product.lower(), []) if m not in members]
    comp = _find_or_create_component(inventory, product, version, custom_sources)
    comp.update({"role": role, "source_copy": source_copy, "depends_on": members})
    for name in members:
        member_version = (stack_versions or {}).get(name, "unknown")
        member = _find_or_create_component(inventory, name, member_version, custom_sources)
        member.update({"role": role, "source_copy": source_copy if member_version != "unknown" else "UNKNOWN"})
        required_by = member.setdefault("required_by", [])
        if product not in required_by:
            required_by.append(product)
        record_source_query(member, "declared_version", f"{name} {member_version}", "OK" if member_version != "unknown" else "VERSION_UNKNOWN", 0)
    record_source_query(comp, "declared_version", f"{product} {version}", "OK", 0)
    save_inventory(inventory_path, inventory)
    return inventory


# List problems that make an advisory inventory unfit for a holistic or per-technology conclusion.
def verify_inventory(inventory: dict, *, only: str | None = None, declared_only: bool = False) -> list[str]:
    """Check enumeration completeness and version-scoped adjudication across components.

    Args:
        inventory (dict): Loaded advisory inventory.
        only (str | None): Restrict to products containing this text (single-technology scan).
        declared_only (bool): Skip legacy components that carry no ``role``.

    Returns:
        list[str]: Human-readable errors; empty when the inventory is fit to report from.
    """
    errors: list[str] = []
    comps = [
        c for c in inventory.get("components", [])
        if (not only or only.lower() in c["product"].lower()) and (not declared_only or c.get("role"))
    ]
    roles = {c.get("role") for c in comps if c.get("role")}
    if "workbench" in roles and "deployed" not in roles:
        errors.append("workbench version recorded but no deployed (production/owner-stated) version; enumerate the deployed version too")
    names = {c["product"].lower() for c in inventory.get("components", [])}
    for comp in comps:
        label = f"{comp['product']} {comp.get('version', 'unknown')}"
        if comp.get("enumeration_status") != "ENUMERATION_COMPLETE":
            errors.append(f"{label}: enumeration incomplete ({comp.get('enumeration_note') or 'required sources not OK'})")
        for dep in comp.get("depends_on", []):
            if dep.lower() not in names:
                errors.append(f"{label}: dependency {dep} was never declared or enumerated")
    comp_keys = {(c["product"].lower(), c.get("version") or "unknown") for c in comps}
    for adv in inventory.get("advisories", []):
        if (adv["component"].lower(), adv.get("queried_version") or "unknown") not in comp_keys and (adv["component"].lower(), "unknown") not in comp_keys:
            continue
        label = f"{adv['advisory_id']} ({adv['component']} {adv.get('queried_version') or 'unknown'})"
        if adv.get("severity") in ("CRITICAL", "HIGH") and not adv.get("version_assessment"):
            errors.append(f"{label}: critical/high advisory has no version assessment")
        if adv.get("applicability") == "NOT APPLICABLE" and not str(adv.get("not_applicable_evidence") or "").strip():
            errors.append(f"{label}: NOT APPLICABLE needs evidence that the component is absent; a vendor version list is not evidence")
    return errors


# Roll every component and advisory into one holistic, per-technology table.
def summarize_inventory(inventory: dict, *, only: str | None = None) -> list[dict]:
    """Summarize advisories per component and verdict for a multi-technology assessment.

    Args:
        inventory (dict): Loaded advisory inventory.
        only (str | None): Restrict to products containing this text.

    Returns:
        list[dict]: One row per component with severity counts, presumed-affected counts and status.
    """
    rows: list[dict] = []
    for comp in inventory.get("components", []):
        if only and only.lower() not in comp["product"].lower():
            continue
        advs = [
            a for a in inventory.get("advisories", [])
            if a["component"].lower() == comp["product"].lower()
            and (a.get("queried_version") or "unknown") == (comp.get("version") or "unknown")
        ]
        crit_high = [a for a in advs if a.get("severity") in ("CRITICAL", "HIGH")]
        rows.append({
            "product": comp["product"],
            "version": comp.get("version") or "unknown",
            "role": comp.get("role") or "-",
            "status": comp.get("enumeration_status"),
            "advisories": len(advs),
            "critical": sum(1 for a in advs if a.get("severity") == "CRITICAL"),
            "high": sum(1 for a in advs if a.get("severity") == "HIGH"),
            "critical_high_presumed_or_listed": sum(
                1 for a in crit_high if a.get("version_assessment", {}).get("verdict") in PRESUMED_VERDICTS
            ),
            "critical_high_unresolved": sum(
                1 for a in crit_high if a.get("version_assessment", {}).get("verdict") not in PRESUMED_VERDICTS
            ),
        })
    return rows


# Construct the CLI argument parser for init, enumerate, add, and query commands.
def _build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for platform_advisories.

    Returns:
        argparse.ArgumentParser: Configured parser with subcommands.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Seed WORKSPACE/platform-advisories.json from platform.json")
    p_init.add_argument("--platform", type=Path, required=True)
    p_init.add_argument("--inventory", type=Path, required=True)
    p_init.add_argument("--sources-config", type=Path, default=None)

    p_enum = sub.add_parser("enumerate", help="Query NVD API v2, CISA KEV, and custom sources for components")
    p_enum.add_argument("--inventory", type=Path, required=True)
    p_enum.add_argument("--platform", type=Path, default=None)
    p_enum.add_argument("--sources-config", type=Path, default=None)
    p_enum.add_argument("--nvd-url", default=NVD_API_URL)
    p_enum.add_argument("--kev-url", default=CISA_KEV_URL)
    p_enum.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_enum.add_argument("--only", default=None, help="Enumerate only products containing this text (single-technology scan)")

    p_decl = sub.add_parser("declare", help="Record an owner-stated deployed or workbench version and its hosting stack")
    p_decl.add_argument("--inventory", type=Path, required=True)
    p_decl.add_argument("--product", required=True)
    p_decl.add_argument("--version", required=True)
    p_decl.add_argument("--role", choices=ROLE_VALUES, required=True)
    p_decl.add_argument("--source-copy", choices=SOURCE_COPY_VALUES, required=True)
    p_decl.add_argument("--depends-on", action="append", default=[], help="Extra component this one needs or is hosted by")
    p_decl.add_argument("--with", dest="with_versions", action="append", default=[], help="Stack member version as NAME=VERSION")
    p_decl.add_argument("--sources-config", type=Path, default=None)
    p_decl.add_argument("--no-stack", action="store_true", help="Do not add the known hosting stack for this product")

    p_ver = sub.add_parser("verify", help="Fail when enumeration or version adjudication is incomplete")
    p_ver.add_argument("--inventory", type=Path, required=True)
    p_ver.add_argument("--only", default=None)

    p_sum = sub.add_parser("summary", help="Holistic per-technology rollup across all components")
    p_sum.add_argument("--inventory", type=Path, required=True)
    p_sum.add_argument("--only", default=None)
    p_sum.add_argument("--format", choices=("json", "table"), default="table")

    p_add = sub.add_parser("add", help="Add or merge an advisory found via vendor/OpenCVE/web search")
    p_add.add_argument("--inventory", type=Path, required=True)
    p_add.add_argument("--advisory-id", required=True)
    p_add.add_argument("--component", required=True)
    p_add.add_argument("--component-version", default="unknown")
    p_add.add_argument("--source", required=True, help="e.g. oracle_monthly_cpu_2026_09, oracle_security_alerts, opencve")
    p_add.add_argument("--url", default="")
    p_add.add_argument("--cvss-score", type=float, default=None)
    p_add.add_argument("--cvss-vector", default="")
    p_add.add_argument("--affected-versions", nargs="*", default=[])
    p_add.add_argument("--summary", default="")
    p_add.add_argument("--applicability", choices=VALID_APPLICABILITY, default=None)
    p_add.add_argument("--source-complete", action="store_true", help="Mark full enumeration of this source OK (not just 1 CVE)")
    p_add.add_argument("--notes", default="")
    p_add.add_argument("--not-applicable-evidence", default="", help="Required with --applicability 'NOT APPLICABLE': proof the component is absent")

    p_query = sub.add_parser("query", help="Query already-discovered advisories and enumeration gaps")
    p_query.add_argument("--inventory", type=Path, required=True)
    p_query.add_argument("--component", default=None)
    p_query.add_argument("--min-cvss", type=float, default=None)
    p_query.add_argument("--advisory-id", default=None)
    p_query.add_argument("--applicability", choices=VALID_APPLICABILITY, default=None)
    p_query.add_argument("--incomplete-only", action="store_true")
    p_query.add_argument("--severity", default=None, help="Comma list, for example CRITICAL,HIGH")
    p_query.add_argument("--version", default=None, help="Only advisories enumerated for this exact version")
    p_query.add_argument("--verdict", default=None, help="Verdict prefix, for example PRESUMED or LISTED")
    p_query.add_argument("--format", choices=("json", "table"), default="table")
    return parser


# Print filtered components and advisories as a human-readable summary table.
def _print_query_table(result: dict) -> None:
    """Format and print query results as a concise console summary.

    Args:
        result (dict): Filtered result from query_local_inventory.
    """
    print(f"Components ({len(result['components'])}):")
    for comp in result["components"]:
        srcs = ", ".join(f"{s['source']}:{s['status']}" for s in comp.get("sources_queried", [])) or "none"
        recs = ", ".join(r["source"] for r in comp.get("recommended_sources", [])) or "none"
        print(f"  - {comp['product']} ({comp['version']}) [{comp['enumeration_status']}] sources=[{srcs}] recommended=[{recs}]")
    print(f"Advisories ({len(result['advisories'])}):")
    for adv in result["advisories"]:
        score = adv["cvss_score"] if adv["cvss_score"] is not None else "N/A"
        print(
            f"  - {adv['advisory_id']} | CVSS {score} | {adv['component']} {adv.get('queried_version', '')} "
            f"| {adv.get('version_assessment', {}).get('verdict', 'NOT_ASSESSED')} "
            f"| {adv['applicability']} | sources={','.join(adv['sources'])}"
        )


# CLI entrypoint dispatching init, enumerate, add, and query subcommands.
def main(argv: list[str] | None = None) -> int:
    """Run the platform_advisories CLI.

    Args:
        argv (list[str] | None): Optional CLI argument list for testing.

    Returns:
        int: Process exit code (0 on success).
    """
    args = _build_parser().parse_args(argv)
    if args.command == "init":
        data = init_from_platform(args.platform, args.inventory, sources_config=args.sources_config)
        print(f"Initialized {args.inventory} with {len(data['components'])} components and {len(data['advisories'])} advisories.")
        return 0
    if args.command == "enumerate":
        data = enumerate_inventory(
            args.inventory,
            platform_path=args.platform,
            nvd_url=args.nvd_url,
            kev_url=args.kev_url,
            timeout=args.timeout,
            sources_config=args.sources_config,
            only=args.only,
        )
        print(f"Enumerated {len(data['components'])} components; total advisories: {len(data['advisories'])}.")
        return 0
    if args.command == "declare":
        pairs = dict(item.split("=", 1) for item in args.with_versions if "=" in item)
        data = declare_component(
            args.inventory, args.product, args.version, role=args.role, source_copy=args.source_copy,
            depends_on=args.depends_on, stack_versions=pairs, sources_config=args.sources_config,
            include_stack=not args.no_stack,
        )
        print(f"Declared {args.product} {args.version} ({args.role}); {len(data['components'])} components tracked.")
        return 0
    if args.command == "verify":
        errors = verify_inventory(load_inventory(args.inventory), only=args.only)
        for err in errors:
            print(err)
        print("ADVISORY INVENTORY COMPLETE" if not errors else f"ADVISORY INVENTORY INCOMPLETE ({len(errors)} issue(s))")
        return 0 if not errors else 1
    if args.command == "summary":
        rows = summarize_inventory(load_inventory(args.inventory), only=args.only)
        if args.format == "json":
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print(
                    f"{r['product']} {r['version']} [{r['role']}] {r['status']}: advisories={r['advisories']} "
                    f"critical={r['critical']} high={r['high']} presumed/listed C+H={r['critical_high_presumed_or_listed']} "
                    f"unresolved C+H={r['critical_high_unresolved']}"
                )
        return 0
    if args.command == "add":
        if args.applicability == "NOT APPLICABLE" and not args.not_applicable_evidence.strip():
            print("NOT APPLICABLE requires --not-applicable-evidence proving the component is absent; a vendor version list is not proof.")
            return 2
        inventory = load_inventory(args.inventory)
        comp = _find_or_create_component(inventory, args.component, args.component_version)
        entry, created = merge_advisory(
            inventory,
            {
                "advisory_id": args.advisory_id,
                "component": args.component,
                "queried_version": args.component_version,
                "affected_versions": args.affected_versions,
                "cvss_score": args.cvss_score,
                "cvss_vector": args.cvss_vector,
                "sources": [args.source],
                "urls": [args.url] if args.url else [],
                "summary": args.summary,
                "applicability": args.applicability,
                "notes": args.notes,
                "not_applicable_evidence": args.not_applicable_evidence,
            },
            allow_adjudicate=bool(args.applicability),
        )
        status = "OK" if args.source_complete else "PARTIAL_MANUAL"
        record_source_query(comp, args.source, f"{args.component} {args.component_version}".strip(), status, 1)
        save_inventory(args.inventory, inventory)
        print(f"{'Added' if created else 'Updated'} {entry['advisory_id']} for {entry['component']} ({comp['enumeration_status']}).")
        return 0
    if args.command == "query":
        result = query_local_inventory(
            args.inventory, component=args.component, min_cvss=args.min_cvss,
            advisory_id=args.advisory_id, applicability=args.applicability, incomplete_only=args.incomplete_only,
            severities=[s.strip().upper() for s in args.severity.split(",")] if args.severity else None,
            version=args.version, verdict_prefix=args.verdict,
        )
        print(json.dumps(result, indent=2)) if args.format == "json" else _print_query_table(result)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
