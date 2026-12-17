# Platform runtime exposure

## Contents

- [Required inventory](#required-inventory) • [Advisory enumeration](#advisory-enumeration-mandatory-before-reconciliation) • [Advisory reconciliation](#advisory-reconciliation) • [Verdict rules](#verdict-rules) • [Owner questions](#owner-questions-to-emit) • [Report handling](#report-handling)

Application authorization is only as strong as the runtime that hosts it. A pre-authentication
flaw in the middleware (application server, Forms/Reports server, identity or web-services
manager, web tier, JDK, database listener) bypasses every application, Forms and PL/SQL check, so
the platform layer is a protected boundary in its own right. Treat it as a discovery surface, not a
dependency-CVE appendix. Scoring individual libraries from a lock file stays out of scope; asking
"which runtime executes this authorization logic, at what patch level, reachable from where" does not.

## Required inventory

Run `scripts/inventory_platform.py --source-root TARGET --output WORKSPACE/platform.json` first (pass `--catalog WORKSPACE/custom-products.json` for engagement-specific products). It
lists candidate components with file and line. Complete it manually: an empty result is not a
clean platform, and Dockerfiles, install notes or lab images may describe a lab rather than production.

For each component record:

| Field | Notes |
|---|---|
| Product and version | Exact string and its source path and line; "unknown" is a valid value |
| Patch level | Latest CPU/PSU/one-off evidenced; absent means unknown, never "current" |
| Support status | Premier, Extended, Sustaining or out of support, from the vendor lifecycle page |
| Source copy | Production export, lab image, repository file or owner statement; keep them separate |
| Exposed endpoints | HTTP/HTTPS, T3/T3S, IIOP, REST, admin console, node manager, JMX, listener |
| Network reach | Internet, internal, VPN, jump host or unknown; from a sourced network export only |
| Hosted authority | Which operations rely on this runtime for identity, session or authorization |

Scanner coverage and the tools that fit each evidence type are in
[known-vulnerability scanning](known-vulnerability-scanning.md). Include the Java launcher
(JNLP / Web Start, Forms Standalone Launcher) and client JRE as a separate boundary.

## Advisory enumeration (mandatory, before reconciliation)

Never start from the advisory the requester supplied. A requester-named CVE is one candidate in a set
you must build yourself; auditing it in depth does not cover the component. For **each** platform
component and major version in the inventory (for example Oracle Forms 14.1.2, WebLogic, OWSM, JDK):

1. List every vendor Critical Patch Update and Security Alert from the last 12 months (and any older
   one newer than the evidenced patch level) from the vendor's security-alerts pages.
2. Query multiple independent CVE/advisory sources by vendor, product and version, not by CVE ID:
   NVD API v2, OpenCVE, and CISA KEV, in addition to vendor CPUs and Security Alerts (which often
   omit or split advisories differently from NVD). Send only vendor, product and version strings,
   never source code or hostnames. The vendor site may block automated fetches (HTTP 403); then
   use NVD/OpenCVE/web search as the candidate list and ask the owner for the vendor page, or record
   the gap. Do not skip.
3. Persist every discovered candidate and source-query status in `WORKSPACE/platform-advisories.json`
   (template: [platform-advisories.example.json](../assets/templates/platform-advisories.example.json))
   using `scripts/platform_advisories.py` (`init`, `enumerate`, `add`, `query`). Pass
   `--sources-config WORKSPACE/advisory-sources.json` (template: [advisory-sources.example.json](../assets/templates/advisory-sources.example.json))
   to dynamically augment the generic NVD/CISA KEV foundation with audit-specific or monthly vendor
   sources (e.g., Oracle monthly/quarterly CPUs such as `cspusep2026.html` and `alert-cve-*.html`).
   Query `platform-advisories.json` before and after manual web searches so already-discovered CVEs
   and `recommended_sources` are retained, deduplicated across sources, and never stored inside the
   skill repository. Include candidates in sibling products only to mark them not applicable.
4. Require at least two independent `OK` sources per component (`ENUMERATION_COMPLETE`). If fewer
   than two sources succeeded (offline, blocked), keep the component `ENUMERATION_INCOMPLETE`. That
   is a reported gap, never a clean result.
5. Rank by network reachability and authentication: a pre-authentication network flaw in the
   component that hosts the audited logic outranks a deeper analysis of any single CVE.

The methodology section must say that advisories were enumerated and which CVE database was queried
(the validator rejects a `known_vulnerabilities` section without it).

## Version-scoped enumeration (any technology)

Applies to every platform component, not only Oracle: one application commonly depends on several
technologies, and each is enumerated at its own version. A single-technology scan uses the same
procedure with `--only`.

1. Record each system the owner states (`platform_advisories.py declare --product P --version V --role
   deployed|workbench --source-copy OWNER\ STATEMENT ...`). The hosting stack (for Oracle Forms or Reports:
   Fusion Middleware, WebLogic, HTTP Server, JDK; configurable through `stack_dependencies` in
   `advisory-sources.json`) is added with version `unknown` until the owner supplies versions (`--with
   "Oracle WebLogic Server=12.2.1.3.0"`). Unknown means enumeration stays incomplete.
2. A deployed and a workbench copy of the same product are different components. Enumerate both; the
   workbench never answers for production.
3. `enumerate [--only PRODUCT]` queries NVD by keyword and by product CPE (`cpe_hints`), reads each CVE's
   listed CPE versions and ranges, and stores a `version_assessment` for the deployed version.
4. **Vendors list evaluated releases only.** NVD usually names exact supported versions, with no range
   (for example 12.2.1.19.0 and 14.1.2.0.0). A deployed release in the same product line and earlier than every
   listed release is `PRESUMED_AFFECTED_EARLIER_THAN_LISTED`: absence from the list means not evaluated. It
   stays `POTENTIAL - VERSION UNVERIFIED` until evidence shows the flaw entered the code later. Never mark it
   `NOT APPLICABLE` from the list; `add --applicability "NOT APPLICABLE"` requires `--not-applicable-evidence`
   proving the component is absent.
5. Other verdicts: `LISTED_AFFECTED`, `LISTED_AFFECTED_RANGE`, `PRESUMED_AFFECTED_WITHIN_LISTED_SPAN`,
   `UNKNOWN_NEWER_THAN_LISTED` (check the patch level), `UNKNOWN_OLDER_PRODUCT_LINE`,
   `UNKNOWN_DIFFERENT_PRODUCT_LINE`, `UNKNOWN_PATCH_LEVEL_NEEDED` (for example a JNLP `<j2se version="1.8+">`
   names no update; Java CPEs carry `update_291` and the client JRE build is required) and
   `UNKNOWN_NO_AFFECTED_VERSIONS_PARSED`. None of them is a clearance.
6. `query --severity CRITICAL,HIGH --version V` lists the flagged advisories for one version. `summary` rolls
   every component into one holistic table. `verify` exits non-zero while any declared component is
   incomplete, a dependency was never declared, a workbench is recorded without a deployed version, or a
   Critical/High advisory lacks an assessment. `audit_checklist.py verify` runs the same check.
7. Set `NVD_API_KEY` in the environment for faster NVD paging; without it requests are spaced 6.5 s apart.
   A zero-hit NVD result for a vendor-tracked product is incomplete, not clean, and CISA KEV (exploited
   CVEs only) never substitutes for a full enumeration.

## Advisory reconciliation

1. Name the vendor advisory (Critical Patch Update, Security Alert) with its date and URL. Fetch it
   from the vendor, not from a news summary; secondary sources disagree on counts and scores.
2. Match the component and version to each advisory row. Record the vendor's CVSS version and vector
   as printed. Do not restate a score under another version.
3. Mark each match `ADVISORY-APPLICABLE`, `ADVISORY-NOT-APPLICABLE` or `UNKNOWN-VERSION`. A product
   named in the same suite is not a match; confirm the exact component (for example Identity Manager
   is not Forms). However, **vendor affected-version tables are a starting point, not proof of immunity**:
   if the named component or artifact (for example `opss-rest.war` / OWSM) **is** deployed on an adjacent
   or earlier release (such as `14.1.2.0.0` when the advisory lists `14.1.2.1.0`), do **not** mark it
   `ADVISORY-NOT-APPLICABLE` without inspecting or testing the underlying code/endpoint; mark it
   `UNKNOWN-VERSION` (`POTENTIAL - VERSION UNVERIFIED`), and always let empirical local reproduction
   override vendor version exclusions.
4. Check whether the patch level evidenced is at or after the fix. No evidence means unknown.
5. Preserve the lab/production distinction. A lab image proves nothing about production.

## Verdict rules

- Never mark a platform CVE `CONFIRMED` without version evidence for the deployed component and
  authorized runtime or configuration evidence of exposure. A matching version in a lab image is
  `NON LIQUET` for production.
- Reachability decides priority: pre-auth, network-reachable, unpatched and hosting authorization
  logic is the highest-priority unknown even while every application finding stays conditional.
- Record the blast radius: what an attacker who owns the runtime can read or call, and whether
  independent backend authorization (database grants, row rules) still limits it.
- Do not run exploit code, scan hosts or probe production. Offline inspection and owner-supplied
  version output only.
- Unsupported or out-of-support runtime versions are a finding about patch eligibility even when no
  single CVE is matched.

## Owner questions to emit

Deployed product versions and latest applied CPU for each component; support status; which
endpoints are reachable from which networks; whether administrative and T3/IIOP/REST ports are
restricted; patch cadence and the date of the last quarterly update; whether the lab image matches
production.

## Report handling

Publish matches in a `known_vulnerabilities` presentation section (one entry per advisory ID).
Emit one `PERIMETER-BYPASS` candidate per runtime boundary with `CONTROL-DEPENDENCY-FAILURE` only
when version, reachability and hosted authority are evidenced. Otherwise emit the inventory rows
and the owner questions above, with the assumption stated. Add a plain-language `risk_summaries`
entry for each finding.
