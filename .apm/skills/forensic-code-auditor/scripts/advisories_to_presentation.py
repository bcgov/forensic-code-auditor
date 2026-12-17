#!/usr/bin/env python3
"""Turn WORKSPACE/platform-advisories.json into a ``known_vulnerabilities`` presentation section.

Every Critical and High advisory enumerated for a declared component version becomes one entry with its
version verdict, so the assessment shows presumed-affected releases instead of silently dropping them.
The section is a draft for the auditor to merge into the presentation draft; it never writes
CONFIRMED PRESENT (that needs a linked CONFIRMED finding) and skips NOT APPLICABLE advisories, which need
first-hand deployment evidence and are reviewed through the exclusion gate.

Key Input Dependencies:
    - WORKSPACE/platform-advisories.json (scripts/platform_advisories.py)

Usage:
    python3 scripts/advisories_to_presentation.py --inventory WORKSPACE/platform-advisories.json \\
        --output WORKSPACE/known-vulnerabilities-section.json [--min-severity HIGH] [--only "Oracle Forms"]

Index:
    _verdict_text, build_entry, build_section, main

Exit: 0 success, 2 invalid input.
"""

import argparse
import json
from pathlib import Path
import sys

import platform_advisories as pa

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SOURCE_LABEL = {"LAB IMAGE": "LAB IMAGE", "REPOSITORY FILE": "REPOSITORY FILE", "UNKNOWN": "NOT EVIDENCED"}
CONSEQUENCE_FALLBACK = "Impact as described by the vendor advisory; not established for this deployment."


# Explain what each version verdict means for the owner.
def _verdict_text(verdict: str) -> str:
    """Return the validation approach that resolves a version verdict."""
    if verdict.startswith("PRESUMED_"):
        return (
            "Treated as affected: the vendor lists evaluated releases only and this release is not evaluated. "
            "Owner supplies the installed patch level (for example opatch lsinventory) and the vendor fix "
            "version, or evidence that the vulnerable component or code is absent from this release."
        )
    if verdict.startswith("LISTED_"):
        return "Vendor lists this release as affected. Owner supplies the applied patch level to show whether the fix is installed."
    if verdict == "UNKNOWN_PATCH_LEVEL_NEEDED":
        return "Owner supplies the exact build or update number (for example 1.8.0_291), not only the major version."
    return "Owner supplies the exact installed version and applied patch level; the vendor advisory then decides applicability."


# Build one presentation entry from an advisory and its component.
def build_entry(adv: dict, comp: dict | None) -> dict:
    """Create a ``known_vulnerabilities`` entry for one advisory.

    Args:
        adv (dict): Advisory from platform-advisories.json, with ``version_assessment``.
        comp (dict | None): The matching component (carries ``source_copy`` and ``role``).

    Returns:
        dict: Presentation entry valid against assessment-presentation.schema.json.
    """
    assessment = adv.get("version_assessment") or {}
    verdict = assessment.get("verdict", "UNKNOWN_DEPLOYED_VERSION")
    version = adv.get("queried_version") or "unknown"
    source_copy = SOURCE_LABEL.get((comp or {}).get("source_copy", ""), (comp or {}).get("source_copy") or "NOT EVIDENCED")
    role = (comp or {}).get("role", "unclassified")
    listed = ", ".join(adv.get("affected_versions", [])) or "As listed by the vendor advisory; no versions parsed"
    score = adv.get("cvss_score")
    url = next((u for u in adv.get("urls", []) if u.startswith("https://")), "https://nvd.nist.gov/vuln/detail/" + adv["advisory_id"])
    evidence = (
        f"{adv['component']} {version} ({role}) per {source_copy}."
        if source_copy != "NOT EVIDENCED"
        else f"{adv['component']} {version}: the version is not evidenced; obtain it from the owner."
    )
    return {
        "advisory_id": adv["advisory_id"],
        "heading": f"{adv['advisory_id']} in {adv['component']} {version}",
        "text": adv.get("summary") or "Vendor advisory matched to this component.",
        "component": f"{adv['component']} {version}",
        "component_family": "Platform runtime",
        "affected_versions": listed,
        "vendor_source": url,
        "vendor_severity": f"CVSS {score} ({adv.get('severity', 'UNKNOWN')}) as published by NVD" if score is not None else "Not printed by the source",
        "applicability": "POTENTIAL - VERSION UNVERIFIED",
        "deployed_version": version,
        "version_assessment": verdict,
        "version_assessment_reason": assessment.get("reason") or "No reason recorded.",
        "deployed_version_evidence": evidence,
        "source_copy": source_copy,
        "exposure": "Network reachability not evidenced; owner supplies which networks can reach the affected endpoints.",
        "potential_consequence": adv.get("summary") or CONSEQUENCE_FALLBACK,
        "validation_approach": _verdict_text(verdict),
        "remediation": "Apply the vendor Critical Patch Update that fixes this advisory and confirm the applied patch level; "
                       "upgrade or obtain extended support when the release is out of vendor support.",
    }


# Build the whole known_vulnerabilities section from an inventory.
def build_section(inventory: dict, *, min_severity: str = "HIGH", only: str | None = None) -> tuple[dict, list[str]]:
    """Build the presentation section and a list of advisories left out.

    Args:
        inventory (dict): Loaded advisory inventory.
        min_severity (str): Lowest severity to include (CRITICAL, HIGH, MEDIUM or LOW).
        only (str | None): Product substring filter for a single-technology section.

    Returns:
        tuple[dict, list[str]]: The section and human-readable skip notes.
    """
    cutoff = SEVERITY_RANK[min_severity]
    comps = {(c["product"].lower(), c.get("version") or "unknown"): c for c in inventory.get("components", [])}
    entries: list[dict] = []
    skipped: list[str] = []
    for adv in inventory.get("advisories", []):
        if only and only.lower() not in adv["component"].lower():
            continue
        if SEVERITY_RANK.get(adv.get("severity", ""), 9) > cutoff:
            continue
        if adv.get("applicability") == "NOT APPLICABLE":
            skipped.append(f"{adv['advisory_id']} ({adv['component']} {adv.get('queried_version') or 'unknown'}): NOT APPLICABLE needs the exclusion gate")
            continue
        entries.append(build_entry(adv, comps.get((adv["component"].lower(), adv.get("queried_version") or "unknown"))))
    entries.sort(key=lambda e: (e["component"], e["advisory_id"]))
    section = {
        "heading": "Known vulnerabilities by platform component and version",
        "purpose": "known_vulnerabilities",
        "entries": entries,
    }
    return section, skipped


# Build the CLI parser.
def _build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--min-severity", choices=tuple(SEVERITY_RANK), default="HIGH")
    parser.add_argument("--only", default=None)
    return parser


# CLI entrypoint.
def main(argv: list[str] | None = None) -> int:
    """Write the known_vulnerabilities draft section.

    Args:
        argv (list[str] | None): Optional argument list for testing.

    Returns:
        int: 0 on success, 2 for unreadable input or an output equal to the input.
    """
    args = _build_parser().parse_args(argv)
    if args.output.resolve() == args.inventory.resolve():
        print("error: choose an output separate from the inventory")
        return 2
    try:
        inventory = pa.load_inventory(args.inventory)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}")
        return 2
    section, skipped = build_section(inventory, min_severity=args.min_severity, only=args.only)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(section, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(section['entries'])} known-vulnerability entries to {args.output}.")
    for note in skipped:
        print(f"skipped: {note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
