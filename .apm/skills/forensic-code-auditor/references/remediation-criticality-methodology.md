# Remediation Criticality Methodology & Policy Invariants

**Governing principle:** *Epistemic caution must not become operational complacency.*

Security assessments must separate what is proven, what remains unknown, and what protective/remediation action must start now. Missing host-level verification (for example, `opatch lsinventory` or configuration exports) never downgrades published CVSS severity or delays emergency containment and remediation preparation for credibly applicable critical vulnerabilities.

## 1. Thirteen Independent Assessment Dimensions

Do not collapse these dimensions into a single "evidence certainty" column:

1. **Vulnerability existence** (`CONFIRMED` / `DISPUTED` / `CANDIDATE`)
2. **Technical severity** (published CVSS score, version, vector; `UNSCORED` when unavailable—never fabricate a midpoint)
3. **Exploit maturity** (`ACTIVE_EXPLOITATION` / `DEMONSTRATED_POC` / `THEORETICAL` / `UNKNOWN`)
4. **Threat activity** (`CONFIRMED_IN_WILD` / `CISA_KEV` / `NONE_KNOWN` / `UNKNOWN`)
5. **Product applicability** (`CONFIRMED_AFFECTED` / `CREDIBLE_APPLICABILITY` / `NOT_ESTABLISHED` / `VERIFIED_NOT_APPLICABLE`)
6. **Component applicability** (`CONFIRMED_INSTALLED` / `CREDIBLE_APPLICABILITY` / `NOT_ESTABLISHED` / `VERIFIED_ABSENT`)
7. **Patch verification** (`CONFIRMED_UNPATCHED` / `UNKNOWN` / `NO_PATCH_AVAILABLE` / `VERIFIED_PATCHED`)
8. **Attack surface** (`INTERNET_FACING` / `INTERNAL_LATERAL` / `RESTRICTED_INTERNAL` / `LOCAL_ONLY` / `UNKNOWN`)
9. **Compensating controls** (`VERIFIED_EFFECTIVE` / `PARTIAL` / `NONE_VERIFIED`)
10. **Business criticality** (`CRITICAL_GOV` / `HIGH` / `MODERATE` / `LOW` / `UNKNOWN`)
11. **Lifecycle status** (`SUPPORTED` / `EXTENDED_ONLY` / `UNSUPPORTED_EOS` / `UNKNOWN`)
12. **Remediation urgency** (`EMERGENCY_ACTION` → `CRITICAL_REMEDIATION` → `EXPEDITED_REMEDIATION` → `SCHEDULED_REMEDIATION` → `ROUTINE_INVESTIGATION`, plus separate closure/non-active states)
13. **Audit assurance** (`VERIFIED_SCOPE` / `PARTIAL` / `INSUFFICIENT_EVIDENCE` / `NOT_ASSESSED`)

`NON LIQUET` applies **only** to the specific proposition that remains unproven (for example, installed patch status or network reachability), never to the existence or severity of an authoritatively published vulnerability.

## 2. Deterministic Remediation Policy Matrix

Implemented in `scripts/remediation_policy.py` and validated by `assets/templates/remediation-policy.schema.json`. The HTML renderer and D3.js dashboard consume these pre-computed decisions directly and never recalculate them in JavaScript.

| Technical Severity | Credible applicability — verification pending | Likely affected | Confirmed affected |
|---|---|---|---|
| **Critical (9.0–10.0)** | Emergency verification and remediation initiation (`EMERGENCY_ACTION`) | Immediate remediation (`CRITICAL_REMEDIATION`) | Immediate remediation (`CRITICAL_REMEDIATION`) |
| **High (7.0–8.9)** | Urgent verification (`EXPEDITED_REMEDIATION`) | Expedited remediation (`EXPEDITED_REMEDIATION`) | Expedited remediation (`EXPEDITED_REMEDIATION`) |
| **Medium (4.0–6.9)** | Scheduled verification (`SCHEDULED_REMEDIATION`) | Plan remediation (`SCHEDULED_REMEDIATION`) | Scheduled remediation (`SCHEDULED_REMEDIATION`) |
| **Low (0.1–3.9)** | Routine verification (`ROUTINE_INVESTIGATION`) | Track and review (`ROUTINE_INVESTIGATION`) | Routine remediation (`ROUTINE_INVESTIGATION`) |

Separate non-active states (never mixed silently into the active population, and requiring affirmative evidence for closure):
- `VERIFIED_REMEDIATED`
- `VERIFIED_NOT_APPLICABLE`
- `VERIFIED_MITIGATED`
- `APPLICABILITY_NOT_ESTABLISHED`
- `ACCEPTED_RESIDUAL_RISK`

### Escalation Overrides (Conservative Policy)

Monotonic escalation rules in `scripts/remediation_policy.py` raise priority (never downgrade) for:
- CISA KEV inclusion or confirmed exploitation in the wild (`ESC-KNOWN-EXPLOITATION-KEV`)
- Active exploitation or demonstrated PoC on Critical/High (`ESC-ACTIVE-EXPLOIT-MATURITY`, `ESC-DEMONSTRATED-EXPLOIT`)
- Unsupported / end-of-error-correction software with no available patch (`ESC-UNSUPPORTED-EOS-NO-PATCH`)
- Unauthenticated remote network exploitation (`AV:N` + `PR:N`) on Critical (`ESC-UNAUTH-REMOTE-CRITICAL`)
- Internet-facing services or credible internal/lateral movement paths (`ESC-INTERNET-FACING`, `ESC-INTERNAL-LATERAL-PATH`)
- Business-critical government information systems (`ESC-CRITICAL-GOV-SYSTEM`)

## 3. Evidence-Graded Applicability & Deterministic Closure

### Five Applicability Grades (Separated from Remediation Urgency)

Do not assume unsupported releases are safe because they are omitted from vendor advisories, and do not blindly assume every vulnerability in a newer release existed in an older release:

- `CONFIRMED_APPLICABLE`: authoritative vendor advisory or version range matches the deployed build.
- `INFERRED_APPLICABLE`: credible technical evidence supports inheritance (e.g., shared component lineage, pre-existing vulnerable feature).
- `POTENTIALLY_APPLICABLE`: unsupported release omitted from current advisories with plausible exposure requiring investigation.
- `APPLICABILITY_UNRESOLVED`: insufficient evidence (independent EoS lifecycle risk still triggers conservative containment).
- `VERIFIED_NOT_APPLICABLE`: affirmative evidence rules out exposure (e.g., feature introduced only in a newer release than the deployed version, or component verified absent).

### Deterministic Artifact Verification for Closure

Validating a JSON metadata claim alone does not prove closure. When `evidence_root` is supplied to `remediation_policy.evaluate_vulnerability()` / `evaluate_assessment()`:

1. `scripts/evidence.py` resolves the physical artifact and verifies its SHA-256 digest (rejecting missing, path-traversed, or tampered files).
2. Deterministic parsers verify machine-readable patch/config artifacts (`opatch lsinventory` text or JSON) actually contain the claimed `patch_id` for the matching `asset_id` and that `patch_id` is mapped to `target_cve` via `fixed_by_patches`.
3. Superseded (`superseded_by`), stale (`collected_at > max_evidence_age_days`), wrong-asset/snapshot, or contradictory (`verdict == "CONTRADICTORY"`) artifacts are rejected and preserve unresolved risk.
4. Where semantic interpretation is unavoidable (`verification_mode == "SEMANTIC_JUDGMENT"`), a `reviewer_id` is required and `closure_certainty` is explicitly recorded as `SEMANTIC_JUDGMENT_NOT_DETERMINISTIC`.

## 4. Standards vs. Organizational Policy

- **Authoritative standards:**
  - **FIRST CVSS v3.1/v4.0** (`https://www.first.org/cvss/user-guide`, `specification-document`): Base scores measure intrinsic technical severity and must be preserved; CVSS Base alone is not a complete prioritization decision.
  - **CISA SSVC** (`https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc`): Prioritization combines exploitation status, exposure, automatable/technical impact, and mission/public well-being.
  - **CISA KEV** (`https://www.cisa.gov/known-exploited-vulnerabilities-catalog`): Known exploited vulnerabilities mandate immediate action.
  - **Vendor lifecycle & fixing policies** (e.g., Oracle CPU FAQ, Security Fixing Policies, FMW Support Lifecycle): Releases past Error Correction Support receive no new CPUs/SPBs; older-than-listed releases are never cleared by omission and are graded `INFERRED_APPLICABLE` or `POTENTIALLY_APPLICABLE` unless affirmative lineage evidence proves the vulnerable feature was introduced later.
- **Conservative organizational policy (this skill's default `PolicyConfig`):**
  - Precautionary escalation of Critical + unknown patch status to `EMERGENCY_ACTION` (parallel verification, containment, and remediation preparation).
  - Affirmative evidence requirement for any closure (`VERIFIED_REMEDIATED`, `VERIFIED_NOT_APPLICABLE`, `VERIFIED_MITIGATED`).
  - Treating unsupported/EoS critical components as `EMERGENCY_ACTION` (containment + migration planning).
