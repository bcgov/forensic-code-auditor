#!/usr/bin/env python3
"""Deterministic vulnerability remediation policy engine (single source of truth).

Separates vulnerability existence, technical severity (CVSS), exploit maturity,
threat activity, evidence-graded applicability (CONFIRMED_APPLICABLE,
INFERRED_APPLICABLE, POTENTIALLY_APPLICABLE, APPLICABILITY_UNRESOLVED,
VERIFIED_NOT_APPLICABLE), installed patch verification vs. vendor patch
availability, attack surface, compensating controls, business criticality,
lifecycle status, audit assurance, and derived remediation urgency.

Reuses scripts/evidence.py for artifact existence and SHA-256 verification and
performs deterministic content parsing for machine-readable patch/config artifacts.

Key Input Dependencies:
    - scripts/evidence.py (resolve, sha256)
    - Configurable PolicyConfig (thresholds, staleness window, escalation flags)
    - Canonical vulnerability records (assets/templates/remediation-policy.schema.json)

Usage:
    from remediation_policy import evaluate_vulnerability, evaluate_assessment, PolicyConfig

Index:
    PolicyConfig, export_policy_metadata, derive_technical_severity, _parse_version,
    classify_applicability, _is_evidence_fresh, _artifact_proves_patch,
    _verify_closure_artifact, _validate_closure_evidence, _resolve_patch_fields,
    _apply_verified_closure, classify_deployment_bucket, _raise_priority,
    _collect_escalations, _build_parallel_actions, evaluate_vulnerability,
    deduplicate_decisions, summarize_decisions, evaluate_assessment
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

from evidence import resolve as resolve_evidence_ref

PRIORITY_RANK: dict[str, int] = {
    "EMERGENCY_ACTION": 5,
    "CRITICAL_REMEDIATION": 4,
    "EXPEDITED_REMEDIATION": 3,
    "SCHEDULED_REMEDIATION": 2,
    "ROUTINE_INVESTIGATION": 1,
    "APPLICABILITY_NOT_ESTABLISHED": 0,
    "ACCEPTED_RESIDUAL_RISK": 0,
    "VERIFIED_MITIGATED": 0,
    "VERIFIED_REMEDIATED": 0,
    "VERIFIED_NOT_APPLICABLE": 0,
}

URGENCY_COLORS: dict[str, str] = {
    "EMERGENCY_ACTION": "#7f1d1d",
    "CRITICAL_REMEDIATION": "#b91c1c",
    "EXPEDITED_REMEDIATION": "#c2410c",
    "SCHEDULED_REMEDIATION": "#b45309",
    "ROUTINE_INVESTIGATION": "#1d4ed8",
    "VERIFIED_REMEDIATED": "#15803d",
    "VERIFIED_NOT_APPLICABLE": "#166534",
    "VERIFIED_MITIGATED": "#0f766e",
    "APPLICABILITY_NOT_ESTABLISHED": "#4b5563",
    "ACCEPTED_RESIDUAL_RISK": "#6b7280",
}

URGENCY_LABELS: dict[str, str] = {
    "EMERGENCY_ACTION": "Emergency Action",
    "CRITICAL_REMEDIATION": "Critical Remediation",
    "EXPEDITED_REMEDIATION": "Expedited Remediation",
    "SCHEDULED_REMEDIATION": "Scheduled Remediation",
    "ROUTINE_INVESTIGATION": "Routine Investigation",
    "VERIFIED_REMEDIATED": "Verified Remediated",
    "VERIFIED_NOT_APPLICABLE": "Verified Not Applicable",
    "VERIFIED_MITIGATED": "Verified Mitigated",
    "APPLICABILITY_NOT_ESTABLISHED": "Applicability Not Established",
    "ACCEPTED_RESIDUAL_RISK": "Accepted Residual Risk",
}

APPLICABILITY_GRADES = (
    "CONFIRMED_APPLICABLE",
    "INFERRED_APPLICABLE",
    "POTENTIALLY_APPLICABLE",
    "APPLICABILITY_UNRESOLVED",
    "VERIFIED_NOT_APPLICABLE",
)

ACTIVE_BUCKETS = ("VERIFICATION_PENDING", "LIKELY_AFFECTED", "CONFIRMED_AFFECTED")
SEPARATE_BUCKETS = (
    "VERIFIED_REMEDIATED",
    "VERIFIED_NOT_APPLICABLE",
    "VERIFIED_MITIGATED",
    "APPLICABILITY_NOT_ESTABLISHED",
    "ACCEPTED_RESIDUAL_RISK",
)

BASELINE_MATRIX: dict[tuple[str, str], tuple[str, str, str]] = {
    ("CRITICAL", "VERIFICATION_PENDING"): (
        "EMERGENCY_ACTION",
        "Emergency verification and remediation initiation",
        "POL-MATRIX-CRIT-PENDING",
    ),
    ("CRITICAL", "LIKELY_AFFECTED"): (
        "CRITICAL_REMEDIATION",
        "Immediate remediation",
        "POL-MATRIX-CRIT-LIKELY",
    ),
    ("CRITICAL", "CONFIRMED_AFFECTED"): (
        "CRITICAL_REMEDIATION",
        "Immediate remediation",
        "POL-MATRIX-CRIT-CONFIRMED",
    ),
    ("HIGH", "VERIFICATION_PENDING"): (
        "EXPEDITED_REMEDIATION",
        "Urgent verification",
        "POL-MATRIX-HIGH-PENDING",
    ),
    ("HIGH", "LIKELY_AFFECTED"): (
        "EXPEDITED_REMEDIATION",
        "Expedited remediation",
        "POL-MATRIX-HIGH-LIKELY",
    ),
    ("HIGH", "CONFIRMED_AFFECTED"): (
        "EXPEDITED_REMEDIATION",
        "Expedited remediation",
        "POL-MATRIX-HIGH-CONFIRMED",
    ),
    ("MEDIUM", "VERIFICATION_PENDING"): (
        "SCHEDULED_REMEDIATION",
        "Scheduled verification",
        "POL-MATRIX-MED-PENDING",
    ),
    ("MEDIUM", "LIKELY_AFFECTED"): (
        "SCHEDULED_REMEDIATION",
        "Plan remediation",
        "POL-MATRIX-MED-LIKELY",
    ),
    ("MEDIUM", "CONFIRMED_AFFECTED"): (
        "SCHEDULED_REMEDIATION",
        "Scheduled remediation",
        "POL-MATRIX-MED-CONFIRMED",
    ),
    ("LOW", "VERIFICATION_PENDING"): (
        "ROUTINE_INVESTIGATION",
        "Routine verification",
        "POL-MATRIX-LOW-PENDING",
    ),
    ("LOW", "LIKELY_AFFECTED"): (
        "ROUTINE_INVESTIGATION",
        "Track and review",
        "POL-MATRIX-LOW-LIKELY",
    ),
    ("LOW", "CONFIRMED_AFFECTED"): (
        "ROUTINE_INVESTIGATION",
        "Routine remediation",
        "POL-MATRIX-LOW-CONFIRMED",
    ),
}

CLOSURE_PROPOSITION_MAP: dict[str, set[str]] = {
    "VERIFIED_REMEDIATED": {"PATCH_INSTALLED"},
    "VERIFIED_NOT_APPLICABLE": {"NON_APPLICABLE", "COMPONENT_ABSENT", "FEATURE_INTRODUCED_LATER"},
    "VERIFIED_MITIGATED": {"CONTROL_EFFECTIVE"},
    "ACCEPTED_RESIDUAL_RISK": {"RISK_ACCEPTANCE"},
}


@dataclass(frozen=True)
class PolicyConfig:
    """Configurable CVSS thresholds, evidence staleness window, and escalation flags."""

    critical_floor: float = 9.0
    high_floor: float = 7.0
    medium_floor: float = 4.0
    max_evidence_age_days: int = 90
    reference_date: str | None = None
    escalate_kev_to_emergency: bool = True
    escalate_eos_critical_to_emergency: bool = True
    escalate_unauth_remote_critical: bool = True
    require_evidence_for_closure: bool = True


def export_policy_metadata(config: PolicyConfig | None = None) -> dict[str, Any]:
    """Export canonical policy definitions so D3.js never duplicates policy logic."""
    cfg = config or PolicyConfig()
    return {
        "priority_rank": dict(PRIORITY_RANK),
        "urgency_colors": dict(URGENCY_COLORS),
        "urgency_labels": dict(URGENCY_LABELS),
        "applicability_grades": list(APPLICABILITY_GRADES),
        "severity_bands": [
            {"key": "CRITICAL", "label": f"Critical ({cfg.critical_floor:.1f}–10.0)"},
            {"key": "HIGH", "label": f"High ({cfg.high_floor:.1f}–{cfg.critical_floor - 0.1:.1f})"},
            {"key": "MEDIUM", "label": f"Medium ({cfg.medium_floor:.1f}–{cfg.high_floor - 0.1:.1f})"},
            {"key": "LOW", "label": f"Low (0.1–{cfg.medium_floor - 0.1:.1f})"},
        ],
        "deployment_buckets": [
            {"key": "VERIFICATION_PENDING", "label": "Known CVE — Host Check Pending (Act Now)"},
            {"key": "LIKELY_AFFECTED", "label": "Likely Affected"},
            {"key": "CONFIRMED_AFFECTED", "label": "Confirmed Affected"},
        ],
        "matrix_cells": {
            f"{sev}|{bucket}": {"priority": prio, "label": label, "rule": rule}
            for (sev, bucket), (prio, label, rule) in BASELINE_MATRIX.items()
        },
    }


def derive_technical_severity(cvss_score: float | None, config: PolicyConfig) -> str:
    """Derive canonical severity band strictly from published CVSS score (never fabricates)."""
    if cvss_score is None:
        return "UNSCORED"
    score = float(cvss_score)
    if score < 0.0 or score > 10.0:
        raise ValueError(f"CVSS score out of range [0.0, 10.0]: {score}")
    if score >= config.critical_floor:
        return "CRITICAL"
    if score >= config.high_floor:
        return "HIGH"
    if score >= config.medium_floor:
        return "MEDIUM"
    return "LOW"


def _parse_version(ver: str | None) -> tuple[int, ...] | None:
    """Parse dotted numeric version string into comparable integer tuple."""
    if not ver or not isinstance(ver, str):
        return None
    parts = re.findall(r"\d+", ver)
    return tuple(int(p) for p in parts) if parts else None


def classify_applicability(
    record: dict[str, Any],
    rules: list[str],
    *,
    feature_later_verified: bool = False,
) -> tuple[str, str, str]:
    """Deterministically grade platform CVE applicability without unconditional assumptions.

    Distinguishes CONFIRMED_APPLICABLE, INFERRED_APPLICABLE, POTENTIALLY_APPLICABLE,
    APPLICABILITY_UNRESOLVED, and VERIFIED_NOT_APPLICABLE.
    """
    explicit = record.get("applicability_grade")
    basis = record.get("applicability_basis", "")
    rationale = record.get("applicability_rationale", "")
    app_ev = record.get("applicability_evidence") or {}
    deployed = _parse_version(app_ev.get("deployed_version") or record.get("deployed_version"))
    introduced = _parse_version(app_ev.get("feature_introduced_in"))

    if deployed and introduced and deployed < introduced:
        if feature_later_verified:
            rules.append("APP-FEATURE-INTRODUCED-LATER")
            return (
                "VERIFIED_NOT_APPLICABLE",
                "FEATURE_INTRODUCED_LATER",
                rationale
                or f"Verified artifact confirms vulnerable feature introduced in {app_ev['feature_introduced_in']}, after deployed version {app_ev.get('deployed_version') or record.get('deployed_version')}.",
            )
        rules.append("APP-FEATURE-INTRODUCED-LATER-UNVERIFIED")
        return (
            "POTENTIALLY_APPLICABLE",
            "INSUFFICIENT_EVIDENCE",
            rationale
            or "Claim that feature was introduced in a later release lacks integrity-verified artifact evidence.",
        )

    if explicit in APPLICABILITY_GRADES and explicit != "VERIFIED_NOT_APPLICABLE":
        return explicit, basis or explicit, rationale

    if record.get("product_applicability") == "VERIFIED_NOT_APPLICABLE" or record.get("component_applicability") == "VERIFIED_ABSENT":
        return "VERIFIED_NOT_APPLICABLE", basis or "VERIFIED_NOT_APPLICABLE", rationale

    if basis in {"VENDOR_CONFIRMED_VERSION", "DOCUMENTED_VERSION_RANGE"} or record.get("product_applicability") == "CONFIRMED_AFFECTED":
        rules.append("APP-CONFIRMED-VERSION")
        return "CONFIRMED_APPLICABLE", basis or "VENDOR_CONFIRMED_VERSION", rationale or "Authoritative vendor advisory lists deployed version."

    if app_ev.get("shared_component_present") or basis == "SHARED_COMPONENT_INHERITANCE":
        rules.append("APP-INHERITED-SHARED-COMPONENT")
        return (
            "INFERRED_APPLICABLE",
            "CREDIBLE_INHERITED_HYPOTHESIS",
            rationale or "Credible technical evidence confirms vulnerable shared component lineage in deployed release.",
        )

    if basis == "CREDIBLE_INHERITED_HYPOTHESIS":
        rules.append("APP-INFERRED-LINEAGE")
        return "INFERRED_APPLICABLE", basis, rationale or "Credible technical evidence supports inheritance of vulnerable mechanism."

    if record.get("lifecycle_status") == "UNSUPPORTED_EOS" and record.get("product_applicability") == "CREDIBLE_APPLICABILITY":
        rules.append("APP-EOS-OMITTED-POTENTIAL")
        return (
            "POTENTIALLY_APPLICABLE",
            "EOS_OMITTED_FROM_ADVISORY",
            rationale or "Unsupported release omitted from current vendor advisory; plausible exposure requiring verification.",
        )

    if record.get("product_applicability") == "NOT_ESTABLISHED" or record.get("component_applicability") == "NOT_ESTABLISHED":
        rules.append("APP-UNRESOLVED-INSUFFICIENT-EVIDENCE")
        return "APPLICABILITY_UNRESOLVED", "INSUFFICIENT_EVIDENCE", rationale or "Insufficient evidence of product/component applicability."

    return "POTENTIALLY_APPLICABLE", basis or "CREDIBLE_APPLICABILITY", rationale or "Plausible applicability pending version/component verification."


def _is_evidence_fresh(collected_at: str | None, config: PolicyConfig) -> bool:
    """Verify evidence collection date is valid ISO-8601 and within max_evidence_age_days."""
    if not collected_at or not isinstance(collected_at, str):
        return False
    try:
        ev_date = date.fromisoformat(collected_at[:10])
    except ValueError:
        return False
    ref = (
        date.fromisoformat(config.reference_date[:10])
        if config.reference_date
        else datetime.now(timezone.utc).date()
    )
    age_days = (ref - ev_date).days
    return 0 <= age_days <= config.max_evidence_age_days


_NEGATION_RE = re.compile(
    r"(?i)\b(?:not\s+installed|not\s+applied|missing|absent|rolled\s*back|failed|uninstalled|pending|not\s+present|without)\b"
)
_AFFIRMATIVE_INSTALL_RE = re.compile(r"(?i)\b(?:applied|installed|present)\b")


def _artifact_proves_patch(
    artifact_text: str,
    patch_id: str,
    expected_asset: str | None,
) -> tuple[bool, str]:
    """Deterministically parse JSON or opatch-style text for affirmative installation and asset match."""
    if not expected_asset:
        return False, "missing expected asset identity"

    stripped = artifact_text.strip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            return False, "invalid JSON artifact"
        doc_asset = doc.get("asset_id") or doc.get("host")
        if not doc_asset or doc_asset != expected_asset:
            return False, f"artifact asset {doc_asset!r} != {expected_asset!r}"
        neg_patches = {
            str(p)
            for key in ("missing_patches", "uninstalled_patches", "rolled_back_patches")
            for p in (doc.get(key) or [])
        }
        if str(patch_id) in neg_patches:
            return False, f"patch {patch_id} explicitly negated in JSON artifact"
        for entry in (doc.get("installed_patches") or doc.get("patches") or []):
            if isinstance(entry, dict):
                pid = str(entry.get("id") or entry.get("patch_id") or "")
                st = str(entry.get("status", "installed")).lower()
                if pid == str(patch_id):
                    if st in {"installed", "applied", "present"}:
                        return True, "json_patch_match"
                    return False, f"patch {patch_id} has non-installed status {st}"
            elif str(entry) == str(patch_id):
                return True, "json_patch_match"
        return False, f"patch {patch_id} absent from JSON installed patch list"

    asset_match = re.search(r"(?im)^(?:Asset|Host)\s*:\s*(\S+)", artifact_text)
    if not asset_match or asset_match.group(1) != expected_asset:
        return False, "artifact missing or mismatched affirmative Asset/Host line"

    patch_re = re.compile(rf"(?i)\bPatch\s+{re.escape(str(patch_id))}\b")
    found_affirmative = False
    for line in artifact_text.splitlines():
        if not patch_re.search(line):
            continue
        if _NEGATION_RE.search(line):
            return False, f"negated patch statement on line: {line.strip()}"
        if _AFFIRMATIVE_INSTALL_RE.search(line):
            found_affirmative = True
    if found_affirmative:
        return True, "text_patch_match"
    return False, f"no affirmative installation record for Patch {patch_id}"


def _verify_closure_artifact(
    ev: dict[str, Any],
    record: dict[str, Any],
    evidence_root: Path | None,
    rules: list[str],
) -> tuple[bool, str]:
    """Fail-closed verification of physical artifact existence, SHA-256 hash, asset, and content."""
    if evidence_root is None:
        rules.append("INV-3.7-CLOSURE-REJECTED-NO-EVIDENCE-ROOT")
        return False, "UNVERIFIED"

    artifact_rel = ev.get("artifact", "")
    sha = ev.get("sha256", "")
    if not sha:
        rules.append("INV-3.7-CLOSURE-REJECTED-MISSING-SHA256")
        return False, "UNVERIFIED"

    try:
        resolved = resolve_evidence_ref({"path": artifact_rel, "sha256": sha}, evidence_root)
    except ValueError as exc:
        msg = str(exc)
        if "missing" in msg:
            rules.append("INV-3.7-CLOSURE-REJECTED-MISSING-ARTIFACT")
        elif "digest" in msg:
            rules.append("INV-3.7-CLOSURE-REJECTED-HASH-MISMATCH")
        else:
            rules.append("INV-3.7-CLOSURE-REJECTED-INVALID-ARTIFACT")
        return False, "UNVERIFIED"

    content = resolved.read_text(encoding="utf-8", errors="replace")
    if ev.get("verification_mode") == "SEMANTIC_JUDGMENT":
        if not ev.get("reviewer_id") or not str(ev.get("review_rationale", "")).strip():
            rules.append("INV-3.7-CLOSURE-REJECTED-UNREVIEWED-SEMANTIC")
            return False, "UNVERIFIED"
        return True, "SEMANTIC_JUDGMENT_NOT_DETERMINISTIC"

    prop = ev.get("proposition")
    if prop == "PATCH_INSTALLED":
        patch_id = ev.get("patch_id")
        valid_fixes = {str(p) for p in (record.get("fixed_by_patches") or ev.get("authoritative_fix_patches") or [])}
        if not valid_fixes:
            rules.append("INV-3.7-CLOSURE-REJECTED-MISSING-FIX-MAPPING")
            return False, "UNVERIFIED"
        if not patch_id or str(patch_id) not in valid_fixes:
            rules.append("INV-3.7-CLOSURE-REJECTED-UNMAPPED-PATCH")
            return False, "UNVERIFIED"
        ok, _ = _artifact_proves_patch(content, str(patch_id), record.get("asset_id"))
        if not ok:
            rules.append("INV-3.7-CLOSURE-REJECTED-CONTENT-MISMATCH")
            return False, "UNVERIFIED"
        return True, "DETERMINISTIC_ARTIFACT_VERIFIED"

    token = ev.get("expected_content_token")
    if token and token not in content:
        rules.append("INV-3.7-CLOSURE-REJECTED-CONTENT-MISMATCH")
        return False, "UNVERIFIED"
    return True, "DETERMINISTIC_ARTIFACT_VERIFIED"


def _validate_closure_evidence(
    record: dict[str, Any],
    closure_type: str,
    config: PolicyConfig,
    evidence_root: Path | None,
    rules: list[str],
) -> tuple[bool, str]:
    """Validate typed, proposition-specific, fresh, hash-checked closure evidence."""
    if not config.require_evidence_for_closure:
        return True, "POLICY_CLOSURE_CHECK_DISABLED"
    items = record.get("closure_evidence")
    if not isinstance(items, list) or not items:
        rules.append("INV-3.7-CLOSURE-REJECTED-NO-TYPED-EVIDENCE")
        return False, "UNVERIFIED"

    allowed_props = CLOSURE_PROPOSITION_MAP[closure_type]
    cve_id = record.get("id")
    asset_id = record.get("asset_id")
    snapshot_id = record.get("snapshot_id")
    if not asset_id:
        rules.append("INV-3.7-CLOSURE-REJECTED-MISSING-ASSET-IDENTITY")
        return False, "UNVERIFIED"
    has_affirmative = False
    certainty = "UNVERIFIED"

    for ev in items:
        if not isinstance(ev, dict):
            continue
        if ev.get("target_cve") != cve_id:
            continue
        if ev.get("verdict") == "CONTRADICTORY":
            rules.append("INV-3.7-CLOSURE-REJECTED-CONTRADICTORY-EVIDENCE")
            return False, "CONTRADICTORY"
        if ev.get("superseded_by"):
            rules.append("INV-3.7-CLOSURE-REJECTED-SUPERSEDED-EVIDENCE")
            continue
        if ev.get("target_asset") != asset_id:
            rules.append("INV-3.7-CLOSURE-REJECTED-WRONG-ASSET")
            continue
        if snapshot_id and ev.get("snapshot_id") and ev.get("snapshot_id") != snapshot_id:
            rules.append("INV-3.7-CLOSURE-REJECTED-WRONG-SNAPSHOT")
            continue
        if ev.get("proposition") not in allowed_props:
            continue
        if not ev.get("artifact") or not ev.get("provenance"):
            continue
        if not _is_evidence_fresh(ev.get("collected_at"), config):
            rules.append("INV-3.7-CLOSURE-REJECTED-STALE-EVIDENCE")
            continue
        if ev.get("verdict") == "AFFIRMATIVE":
            ok, mode = _verify_closure_artifact(ev, record, evidence_root, rules)
            if ok:
                has_affirmative = True
                certainty = mode

    if not has_affirmative:
        rules.append("INV-3.7-CLOSURE-REJECTED-INSUFFICIENT-EVIDENCE")
    return has_affirmative, certainty


def _resolve_patch_fields(record: dict[str, Any]) -> tuple[str, str]:
    """Separate installed_patch_verification from vendor_patch_availability."""
    legacy = record.get("patch_status")
    installed = record.get("installed_patch_verification")
    vendor = record.get("vendor_patch_availability")

    if not installed:
        installed = legacy if legacy in {"VERIFIED_PATCHED", "CONFIRMED_UNPATCHED", "UNKNOWN"} else "UNKNOWN"
    if not vendor:
        if legacy == "NO_PATCH_AVAILABLE" or record.get("lifecycle_status") == "UNSUPPORTED_EOS":
            vendor = "NO_PATCH_AVAILABLE"
        elif legacy in {"VERIFIED_PATCHED", "CONFIRMED_UNPATCHED"}:
            vendor = "PATCH_AVAILABLE"
        else:
            vendor = "UNKNOWN"
    return installed, vendor


def _apply_verified_closure(
    record: dict[str, Any],
    installed_patch: str,
    applicability_grade: str,
    config: PolicyConfig,
    evidence_root: Path | None,
    rules: list[str],
) -> tuple[str, str, str, str] | None:
    """Return (bucket, priority, label, certainty) only when typed evidence validates."""
    prod_app = record.get("product_applicability", "CREDIBLE_APPLICABILITY")
    comp_app = record.get("component_applicability", "CREDIBLE_APPLICABILITY")
    controls = record.get("compensating_controls", "NONE_VERIFIED")

    if record.get("risk_acceptance_approved"):
        ok, cert = _validate_closure_evidence(record, "ACCEPTED_RESIDUAL_RISK", config, evidence_root, rules)
        if ok:
            rules.append("POL-CLOSURE-ACCEPTED-RESIDUAL-RISK")
            return ("ACCEPTED_RESIDUAL_RISK", "ACCEPTED_RESIDUAL_RISK", "Formally accepted residual risk", cert)
    if installed_patch == "VERIFIED_PATCHED":
        ok, cert = _validate_closure_evidence(record, "VERIFIED_REMEDIATED", config, evidence_root, rules)
        if ok:
            rules.append("POL-CLOSURE-VERIFIED-PATCHED")
            return ("VERIFIED_REMEDIATED", "VERIFIED_REMEDIATED", "Verified remediated", cert)
    if applicability_grade == "VERIFIED_NOT_APPLICABLE" or prod_app == "VERIFIED_NOT_APPLICABLE" or comp_app == "VERIFIED_ABSENT":
        ok, cert = _validate_closure_evidence(record, "VERIFIED_NOT_APPLICABLE", config, evidence_root, rules)
        if ok:
            label = "Excluded — feature introduced in later release" if "APP-FEATURE-INTRODUCED-LATER" in rules else "Excluded with evidence"
            rules.append("POL-CLOSURE-VERIFIED-NON-APPLICABLE")
            return ("VERIFIED_NOT_APPLICABLE", "VERIFIED_NOT_APPLICABLE", label, cert)
    if controls == "VERIFIED_EFFECTIVE" and record.get("verified_mitigation_approved"):
        ok, cert = _validate_closure_evidence(record, "VERIFIED_MITIGATED", config, evidence_root, rules)
        if ok:
            rules.append("POL-CLOSURE-VERIFIED-MITIGATED")
            return ("VERIFIED_MITIGATED", "VERIFIED_MITIGATED", "Verified mitigated", cert)
    return None


def classify_deployment_bucket(
    record: dict[str, Any],
    installed_patch: str,
    vendor_patch: str,
    applicability_grade: str,
) -> str:
    """Classify active deployment applicability & verification column."""
    if applicability_grade == "APPLICABILITY_UNRESOLVED":
        return "APPLICABILITY_NOT_ESTABLISHED"
    if (
        record.get("product_applicability") == "CONFIRMED_AFFECTED"
        and installed_patch == "CONFIRMED_UNPATCHED"
    ):
        return "CONFIRMED_AFFECTED"
    if record.get("product_applicability") == "CONFIRMED_AFFECTED" and vendor_patch == "NO_PATCH_AVAILABLE":
        return "LIKELY_AFFECTED"
    if record.get("likely_affected"):
        return "LIKELY_AFFECTED"
    return "VERIFICATION_PENDING"


def _raise_priority(current: str, target: str) -> str:
    """Monotonically raise priority; never downgrade."""
    return target if PRIORITY_RANK[target] > PRIORITY_RANK[current] else current


def _collect_escalations(
    record: dict[str, Any],
    severity: str,
    priority: str,
    action_label: str,
    vendor_patch: str,
    config: PolicyConfig,
    rules: list[str],
) -> tuple[str, str]:
    """Apply explicit deterministic escalation overrides."""
    known_exp = record.get("known_exploitation", "UNKNOWN")
    exploit_mat = record.get("exploit_maturity", "UNKNOWN")
    lifecycle = record.get("lifecycle_status", "UNKNOWN")
    surface = record.get("attack_surface", "UNKNOWN")
    biz = record.get("business_criticality", "UNKNOWN")
    vector = (record.get("cvss_vector") or "").upper()

    if known_exp in {"CONFIRMED_IN_WILD", "CISA_KEV"} and config.escalate_kev_to_emergency:
        rules.append("ESC-KNOWN-EXPLOITATION-KEV")
        priority = _raise_priority(priority, "EMERGENCY_ACTION")
        action_label = "Emergency action — known exploitation / KEV"

    if exploit_mat == "ACTIVE_EXPLOITATION":
        rules.append("ESC-ACTIVE-EXPLOIT-MATURITY")
        priority = _raise_priority(priority, "EMERGENCY_ACTION")
        action_label = "Emergency action — active exploitation"
    elif exploit_mat == "DEMONSTRATED_POC" and severity in {"CRITICAL", "HIGH"}:
        rules.append("ESC-DEMONSTRATED-EXPLOIT")
        target = "EMERGENCY_ACTION" if severity == "CRITICAL" else "CRITICAL_REMEDIATION"
        priority = _raise_priority(priority, target)
        if severity == "CRITICAL":
            action_label = "Emergency action — demonstrated exploit"

    if (
        (lifecycle == "UNSUPPORTED_EOS" or vendor_patch == "NO_PATCH_AVAILABLE")
        and severity == "CRITICAL"
        and config.escalate_eos_critical_to_emergency
    ):
        rules.append("ESC-UNSUPPORTED-EOS-NO-PATCH")
        priority = _raise_priority(priority, "EMERGENCY_ACTION")
        action_label = "Emergency mitigation and migration planning"

    if (
        config.escalate_unauth_remote_critical
        and severity == "CRITICAL"
        and "AV:N" in vector
        and "PR:N" in vector
    ):
        rules.append("ESC-UNAUTH-REMOTE-CRITICAL")
        priority = _raise_priority(priority, "EMERGENCY_ACTION")

    if surface == "INTERNET_FACING" and severity in {"CRITICAL", "HIGH"}:
        rules.append("ESC-INTERNET-FACING")
        priority = _raise_priority(
            priority, "EMERGENCY_ACTION" if severity == "CRITICAL" else "CRITICAL_REMEDIATION"
        )
    elif surface == "INTERNAL_LATERAL" and severity == "CRITICAL":
        rules.append("ESC-INTERNAL-LATERAL-PATH")
        priority = _raise_priority(priority, "CRITICAL_REMEDIATION")
        if action_label == "Immediate remediation" or "verification" in action_label.lower():
            action_label = "Critical escalation subject to verified controls"

    if biz == "CRITICAL_GOV" and severity in {"CRITICAL", "HIGH"}:
        rules.append("ESC-CRITICAL-GOV-SYSTEM")
        priority = _raise_priority(
            priority, "EMERGENCY_ACTION" if severity == "CRITICAL" else "CRITICAL_REMEDIATION"
        )

    return priority, action_label


def _build_parallel_actions(
    record: dict[str, Any],
    priority: str,
    bucket: str,
    installed_patch: str,
    vendor_patch: str,
) -> list[str]:
    """Generate parallel verification, containment, and remediation preparation actions."""
    if bucket == "VERIFIED_REMEDIATED":
        return ["Retain typed, hash-verified patch artifact for audit record."]
    if bucket == "VERIFIED_NOT_APPLICABLE":
        return ["Retain non-applicability evidence; revisit if deployment topology changes."]
    if bucket == "VERIFIED_MITIGATED":
        return ["Monitor compensating control effectiveness and schedule permanent fix."]
    if bucket == "ACCEPTED_RESIDUAL_RISK":
        return ["Track time-limited risk acceptance expiry and review compensating controls."]
    if bucket == "APPLICABILITY_NOT_ESTABLISHED":
        actions = [
            "Urgently establish component installation and version applicability without claiming confirmed exposure.",
            "Do not close or downgrade until component absence is affirmatively verified.",
        ]
        if priority == "EMERGENCY_ACTION":
            actions.append("Address independent unsupported-platform lifecycle risk via containment and migration planning.")
        return actions

    actions = []
    if priority in {"EMERGENCY_ACTION", "CRITICAL_REMEDIATION"}:
        actions.append("Escalate immediately to security leadership and system owner.")
    if installed_patch == "UNKNOWN":
        actions.append("Run host verification (e.g., opatch lsinventory, version & config export) in parallel.")
    if record.get("lifecycle_status") == "UNSUPPORTED_EOS" or vendor_patch == "NO_PATCH_AVAILABLE":
        actions.append(
            "Initiate immediate network containment (segmentation, VPN/WAF/reverse-proxy, block admin/T3/IIOP ports) "
            "and emergency upgrade/migration planning off unsupported software."
        )
    else:
        actions.append("Obtain vendor security patch/SPB and prepare emergency change request in parallel.")
    if record.get("attack_surface") in {"INTERNAL_LATERAL", "RESTRICTED_INTERNAL", "UNKNOWN"}:
        actions.append("Verify network reachability and internal/lateral movement paths; do not assume internal hosting is safe.")
    return actions


def evaluate_vulnerability(
    record: dict[str, Any],
    config: PolicyConfig | None = None,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate a single vulnerability record into a canonical decision."""
    cfg = config or PolicyConfig()
    rules: list[str] = ["INV-3.1-SEVERITY-PRESERVED", "INV-3.9-ASSURANCE-INDEPENDENT"]
    cvss_raw = record.get("cvss_score")
    cvss_score = float(cvss_raw) if cvss_raw is not None else None
    severity = derive_technical_severity(cvss_score, cfg)
    evidence_refs = list(record.get("evidence_references") or [])
    installed_patch, vendor_patch = _resolve_patch_fields(record)
    app_ev = record.get("applicability_evidence") or {}
    deployed = _parse_version(app_ev.get("deployed_version") or record.get("deployed_version"))
    introduced = _parse_version(app_ev.get("feature_introduced_in"))
    feature_later_verified = False
    if deployed and introduced and deployed < introduced:
        check_rules: list[str] = []
        ok_later, _ = _validate_closure_evidence(record, "VERIFIED_NOT_APPLICABLE", cfg, evidence_root, check_rules)
        feature_later_verified = ok_later
        if not ok_later:
            rules.extend(r for r in check_rules if r not in rules)
    applicability_grade, applicability_basis, applicability_rationale = classify_applicability(
        record, rules, feature_later_verified=feature_later_verified
    )
    closure_certainty = "OPEN_ACTIVE"

    closure = _apply_verified_closure(record, installed_patch, applicability_grade, cfg, evidence_root, rules)
    if closure is not None:
        bucket, priority, action_label, closure_certainty = closure
    else:
        bucket = classify_deployment_bucket(record, installed_patch, vendor_patch, applicability_grade)
        if bucket == "APPLICABILITY_NOT_ESTABLISHED":
            rules.append("POL-APPLICABILITY-NOT-ESTABLISHED")
            priority = "APPLICABILITY_NOT_ESTABLISHED"
            action_label = "Urgently establish applicability without claiming confirmed exposure"
            if (
                record.get("lifecycle_status") == "UNSUPPORTED_EOS"
                and severity == "CRITICAL"
                and cfg.escalate_eos_critical_to_emergency
            ):
                rules.append("ESC-INDEPENDENT-LIFECYCLE-RISK")
                priority = "EMERGENCY_ACTION"
                action_label = "Emergency lifecycle containment while establishing applicability"
        elif severity == "UNSCORED":
            rules.append("POL-UNSCORED-NO-FABRICATION")
            priority = (
                "EXPEDITED_REMEDIATION"
                if record.get("known_exploitation") in {"CONFIRMED_IN_WILD", "CISA_KEV"}
                else "SCHEDULED_REMEDIATION"
            )
            action_label = "Unscored — assess using exploit, lifecycle, and exposure evidence"
            priority, action_label = _collect_escalations(
                record, severity, priority, action_label, vendor_patch, cfg, rules
            )
        else:
            priority, action_label, matrix_rule = BASELINE_MATRIX[(severity, bucket)]
            rules.append(matrix_rule)
            if installed_patch == "UNKNOWN":
                rules.append("INV-3.2-ABSENCE-OF-EVIDENCE-NOT-SAFE")
            priority, action_label = _collect_escalations(
                record, severity, priority, action_label, vendor_patch, cfg, rules
            )

    actions = _build_parallel_actions(record, priority, bucket, installed_patch, vendor_patch)
    rationale = (
        f"{record.get('id', 'UNKNOWN')}: technical severity {severity}"
        f"{f' (CVSS {cvss_score:.1f})' if cvss_score is not None else ' (CVSS unavailable)'}; "
        f"applicability {applicability_grade} ({applicability_basis}); installed patch {installed_patch}; "
        f"vendor patch {vendor_patch}; lifecycle {record.get('lifecycle_status', 'UNKNOWN')}; "
        f"derived priority {priority} ({action_label}) via {', '.join(rules)}."
    )

    return {
        "id": record["id"],
        "asset_id": record.get("asset_id"),
        "product": record.get("product", "Unknown product"),
        "component": record.get("component", "Unknown component"),
        "affected_versions": list(record.get("affected_versions") or []),
        "summary": record.get("summary", ""),
        "cvss_score": cvss_score,
        "cvss_version": record.get("cvss_version") or ("3.1" if cvss_score is not None else "UNAVAILABLE"),
        "cvss_vector": record.get("cvss_vector"),
        "technical_severity": severity,
        "vulnerability_evidence": record.get("vulnerability_evidence", "CONFIRMED"),
        "exploit_maturity": record.get("exploit_maturity", "UNKNOWN"),
        "known_exploitation": record.get("known_exploitation", "UNKNOWN"),
        "product_applicability": record.get("product_applicability", "CREDIBLE_APPLICABILITY"),
        "component_applicability": record.get("component_applicability", "CREDIBLE_APPLICABILITY"),
        "applicability_grade": applicability_grade,
        "applicability_basis": applicability_basis,
        "applicability_rationale": applicability_rationale,
        "installed_patch_verification": installed_patch,
        "vendor_patch_availability": vendor_patch,
        "patch_status": installed_patch,
        "attack_surface": record.get("attack_surface", "UNKNOWN"),
        "business_criticality": record.get("business_criticality", "UNKNOWN"),
        "compensating_controls": record.get("compensating_controls", "NONE_VERIFIED"),
        "lifecycle_status": record.get("lifecycle_status", "UNKNOWN"),
        "audit_assurance": record.get("audit_assurance", "PARTIAL"),
        "closure_certainty": closure_certainty,
        "deployment_bucket": bucket,
        "remediation_priority": priority,
        "remediation_action_label": action_label,
        "remediation_actions": actions,
        "decision_rationale": rationale,
        "triggered_policy_rules": rules,
        "evidence_references": evidence_refs,
    }


def deduplicate_decisions(decisions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate CVE decisions across overlapping product families, keeping highest urgency."""
    by_key: dict[tuple[str, str | None], dict[str, Any]] = {}
    duplicates_removed = 0
    for dec in decisions:
        key = (dec["id"], dec.get("asset_id"))
        if key not in by_key:
            by_key[key] = dec
            continue
        duplicates_removed += 1
        existing = by_key[key]
        if PRIORITY_RANK[dec["remediation_priority"]] > PRIORITY_RANK[existing["remediation_priority"]]:
            by_key[key] = dec
    return list(by_key.values()), duplicates_removed


def summarize_decisions(decisions: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute canonical executive summary metrics with accurate host-verification reconciliation."""
    active = [d for d in decisions if d["deployment_bucket"] in ACTIVE_BUCKETS]
    return {
        "total_evaluated": len(decisions),
        "total_active": len(active),
        "emergency_action_required": sum(1 for d in decisions if d["remediation_priority"] == "EMERGENCY_ACTION"),
        "critical_remediation_required": sum(1 for d in decisions if d["remediation_priority"] == "CRITICAL_REMEDIATION"),
        "expedited_remediation_required": sum(1 for d in decisions if d["remediation_priority"] == "EXPEDITED_REMEDIATION"),
        "scheduled_remediation_required": sum(1 for d in decisions if d["remediation_priority"] == "SCHEDULED_REMEDIATION"),
        "routine_investigation_required": sum(1 for d in decisions if d["remediation_priority"] == "ROUTINE_INVESTIGATION"),
        "awaiting_host_verification": sum(
            1 for d in active if d["installed_patch_verification"] == "UNKNOWN"
        ),
        "no_vendor_patch_available": sum(
            1 for d in active if d["vendor_patch_availability"] == "NO_PATCH_AVAILABLE"
        ),
        "known_exploited_vulnerabilities": sum(
            1 for d in decisions if d["known_exploitation"] in {"CONFIRMED_IN_WILD", "CISA_KEV"}
        ),
        "unsupported_component_findings": sum(
            1 for d in active if d["lifecycle_status"] == "UNSUPPORTED_EOS"
        ),
        "unscored_findings": sum(1 for d in decisions if d["cvss_score"] is None),
        "verified_remediated": sum(1 for d in decisions if d["deployment_bucket"] == "VERIFIED_REMEDIATED"),
        "verified_not_applicable": sum(1 for d in decisions if d["deployment_bucket"] == "VERIFIED_NOT_APPLICABLE"),
        "verified_mitigated": sum(1 for d in decisions if d["deployment_bucket"] == "VERIFIED_MITIGATED"),
        "applicability_not_established": sum(
            1 for d in decisions if d["deployment_bucket"] == "APPLICABILITY_NOT_ESTABLISHED"
        ),
        "accepted_residual_risk": sum(1 for d in decisions if d["deployment_bucket"] == "ACCEPTED_RESIDUAL_RISK"),
        "overlap_note": (
            "Categories such as 'Awaiting host verification', 'No vendor patch available', "
            "'Known exploited', and 'Unsupported components' overlap with remediation priority "
            "buckets and are not mutually exclusive; do not sum them."
        ),
    }


def evaluate_assessment(
    records: list[dict[str, Any]],
    components: list[dict[str, Any]] | None = None,
    populations: dict[str, Any] | None = None,
    historical_research: list[dict[str, Any]] | None = None,
    config: PolicyConfig | None = None,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    """Evaluate and deduplicate vulnerability records into a canonical policy payload."""
    raw_decisions = [evaluate_vulnerability(r, config=config, evidence_root=evidence_root) for r in records]
    decisions, dup_count = deduplicate_decisions(raw_decisions)
    return {
        "schema_version": 2,
        "policy_metadata": export_policy_metadata(config),
        "summary": summarize_decisions(decisions),
        "populations": populations or {
            "raw_discovery_candidates": len(raw_decisions),
            "validated_product_matches": len(decisions),
            "version_applicable": sum(1 for d in decisions if d["applicability_grade"] == "CONFIRMED_APPLICABLE"),
            "credibly_inferred": sum(1 for d in decisions if d["applicability_grade"] == "INFERRED_APPLICABLE"),
            "deployment_confirmed": sum(1 for d in decisions if d["deployment_bucket"] == "CONFIRMED_AFFECTED"),
            "verified_closed": sum(1 for d in decisions if d["deployment_bucket"] in {"VERIFIED_REMEDIATED", "VERIFIED_NOT_APPLICABLE", "VERIFIED_MITIGATED"}),
            "deduplication_note": f"Deduplicated by (CVE, asset_id); removed {dup_count} duplicate cross-family entries.",
        },
        "decisions": decisions,
        "components": list(components or []),
        "historical_research": list(historical_research or []),
    }
