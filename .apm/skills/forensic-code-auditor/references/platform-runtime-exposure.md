# Platform runtime exposure

Application authorization is only as strong as the runtime that hosts it. A pre-authentication
flaw in the middleware (application server, Forms/Reports server, identity or web-services
manager, web tier, JDK, database listener) bypasses every application, Forms and PL/SQL check, so
the platform layer is a protected boundary in its own right. Treat it as a discovery surface, not a
dependency-CVE appendix. Scoring individual libraries from a lock file stays out of scope; asking
"which runtime executes this authorization logic, at what patch level, reachable from where" does not.

## Required inventory

Run `scripts/inventory_platform.py --source-root TARGET --output WORKSPACE/platform.json` first. It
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

## Advisory reconciliation

1. Name the vendor advisory (Critical Patch Update, Security Alert) with its date and URL. Fetch it
   from the vendor, not from a news summary; secondary sources disagree on counts and scores.
2. Match the component and version to each advisory row. Record the vendor's CVSS version and vector
   as printed. Do not restate a score under another version.
3. Mark each match `ADVISORY-APPLICABLE`, `ADVISORY-NOT-APPLICABLE` or `UNKNOWN-VERSION`. A product
   named in the same suite is not a match; confirm the exact component (for example Identity Manager
   is not Forms).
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
