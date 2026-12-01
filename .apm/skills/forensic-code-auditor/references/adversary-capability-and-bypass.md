# Adversary capability and bypass pass

## Contents

- [Why this pass exists](#why-this-pass-exists)
- [Capability inventory](#capability-inventory)
- [Control-placement rule](#control-placement-rule)
- [Bypass primitives](#bypass-primitives)
- [Pivot to the enforcement layer](#pivot-to-the-enforcement-layer)
- [Architecture catalogs](#architecture-catalogs)
- [Bypass matrix and quota](#bypass-matrix-and-quota)
- [Evidence and reporting](#evidence-and-reporting)

## Why this pass exists

Reconstructing the developer's intended path and checking it for defects finds what the developer
already thought about. It does not find what the developer assumed the actor could not do. This pass
asks a different question for every protected operation: **what can an actor do who holds only what
they legitimately hold (their client, their own credentials, a token, a network position) and who is
not obliged to use the developer's UI, launcher, order of calls or build?**

Run it inside Step 3 (competing reconstructions) and Step 5 (trust dynamics), after discovery and
before classification. A bypass that is plausible but unproven is a `SUSPECTED` or `NON LIQUET`
hypothesis with its prerequisite and discriminating test. It is never silently dropped, and never
promoted without the contract's proof bar. Requiring proof before reporting is not a reason to stop
imagining attacks; it is the reason every imagined attack must be written down.

## Capability inventory

For each actor (authenticated low-privilege user, anonymous caller, contractor or insider with source,
CI job, plugin or dependency author, shared/service account, DBA) record, with evidence:

- **Holds:** client binaries and artifacts, launch configuration, credentials (including the user's own
  database login), tokens and claims, session state, build or deploy rights, shell, network reach.
- **Can edit, replace, launch or call:** which files, search paths, parameters, endpoints, protocols and
  lower layers, and in which environments (dev, test, prod share roles, accounts or hosts?).

Deployment topology decides capability: who can write the artifact the runtime actually loads, and
which startup parameters are overridable, differ between a server-hosted runtime and a client-installed
one. Establish the topology from deployment evidence; mark it unknown if absent. Never assume either
direction.

## Control-placement rule

Classify every control by where it executes relative to the actor:

| Class | Where | Meaning |
|---|---|---|
| A | Layer the actor controls: client UI, hidden/disabled/greyed items, client-held or client-reachable binaries and libraries, launch parameters, URLs, local config, client-side validation, claims the actor can mint | **Advisory.** It shapes honest use; it is not enforcement. |
| B | Layer the actor does not control but which trusts inputs produced in A | Only as strong as what it validates; trace its inputs. |
| C | Enforcement boundary: database grants/roles, VPD/RLS, server-side re-authorization, signed server-issued claims, OS/network controls | The real control. |

Hiding is not protection: a hidden menu entry, disabled button, absent link, unadvertised route,
obscure parameter name, internal-only header, obfuscated or compiled code, or "nobody knows that form
name" is class A. A control whose only implementation is class A is established as advisory from its
placement plus a platform or deployment source; no runtime reproduction is needed for that design-level
conclusion. How serious the gap is depends on what class C permits for the same operation. If class C
is not shown, the impact is `NON LIQUET` with an owner question, not an absence of finding.

A check that runs on the server but keys on a value the client supplied or computed is still class A:
a signature or "proof" derived from a public or recoverable formula, a client-reported program/module/
machine/OS-user/user-agent/header, or a value seeded from something the client controls (including the
clock, when the client picks the request time). The check's location does not launder the trust of its
input; trace what the input is derived from, not where the comparison executes.

## Bypass primitives

Apply every primitive to every ranked protected operation; mark N/A only with a reason.

1. **Skip:** reach the operation without the gate (alternate entry point, different client, direct URL,
   older version, other environment, sibling tenant, batch or admin path).
2. **Direct-call:** call the lower layer with the actor's own credentials (SQL, RPC, REST, CLI, queue,
   file share), so upper-layer triggers, validation and UI rules never run.
3. **Replace:** supply or shadow an artifact the runtime loads (client, menu, library, config, script,
   container, action or dependency version, earlier entry on a search path).
4. **Tamper:** modify in place (patch a compiled binary without recompiling, edit config, cached
   policy, token, hidden field, local database, client-held constant).
5. **Forge or escalate context:** alter identity-bearing state (session globals, headers, claims,
   role enablement, shared accounts, default or dev credentials valid elsewhere).
6. **Widen scope:** identifiers, tenants, wildcards, bulk and export, report and search interfaces.
7. **Replay, reorder, race:** stale tokens, repeated messages, check-then-act gaps, revocation lag.
8. **Downgrade or fail open:** errors, timeouts, missing rows or config, fallbacks that grant access.
9. **Out of band:** reports, logs, backups, exports, file or network I/O, links between databases,
   caches, error text and metadata that expose or change the protected effect.
10. **Confused deputy:** a privileged helper acting on actor-controlled input.
11. **Persist:** plant something that runs later with more authority (trigger, job, template, memory,
    shared library, workflow file).
12. **Extract offline:** recover logic, SQL, constants, formulas and secrets from any artifact the actor
    can obtain, without running the real system. A proprietary or compiled format is not secret: its
    framing is recoverable from the vendor's own shipped libraries or public tooling, and literal
    strings, SQL text and constants typically survive compilation. Two independent routes usually exist
    and both must be checked: (a) edit the editable/decompiled source form and rebuild against any
    reachable database the actor can compile against (a personal, dev or shared environment), or
    (b) parse and, if the format allows, patch the compiled artifact directly with no compiler and no
    database connection at all. Proving one route infeasible does not clear the other.
13. **Bring your own client or runtime:** run the actor's own, forged or modified client against the
    real backend using the actor's own legitimate credentials. No access to the production host, no
    vendor compiler and no build against production is required. This makes a server-hosted, read-only
    or "nobody can reach the source" deployment of the official client irrelevant unless the backend can
    reliably authenticate which client is talking to it (see the control-placement rule above).
14. **Pivot after login:** use a legitimate session, or what it leaves behind (a replayable key or token,
    a role password a tool printed to output/log/trace, a session left open), to open a second,
    independent channel with the same effective privileges (a different client, a SQL prompt, any
    driver), then re-run primitives 1 to 13 from there against the next layer down.

## Pivot to the enforcement layer

When every control above the database is class A, the database is the only layer actually enforcing
anything; "defense in depth" is true only if that layer holds on its own against a hostile, credentialed
client, not merely against the developer's own client. After any legitimate login, check whether the
actor can:

- Open a second, independent channel (a SQL prompt, any driver, a rebuilt or forged client) with the
  same account, with or without the first session still open, and reach the same effective privileges.
- Recover or re-derive whatever the first channel needed to reach full privilege (a role password
  surfaced by debug output, a stored or displayed key, a one-call "enable everything" helper granted to
  a wide principal) and replay it from the second channel.
- From there, enumerate what every effectively held role, `PUBLIC` and reachable synonym can read,
  write and execute, independent of any client-side gate; look for `ANY` privileges, policy-exempt
  grants, definer-rights code with unvalidated dynamic input, and writable session/context state.

Report the database-reachable privilege set as the actual boundary for each protected operation, not
the client's intended path. A missing export of that privilege set is an unresolved boundary
(`NON LIQUET` with an owner question), not a cleared finding.

## Architecture catalogs

Conditional prompts. Confirm each against the deployed version and topology before relying on it.

### Oracle Forms and similar thick clients

First establish: web (server-hosted) or client/server runtime; where compiled forms, menus and libraries
reside and who can write to them or to their search path; which startup parameters the launch
configuration lets the caller override; what the end user knows (their own database password).

- **Skip:** list forms callable by name (`CALL_FORM`, `OPEN_FORM`, `NEW_FORM`, `RUN_PRODUCT`, launcher or
  dispatcher items, computed names, launch parameters, custom or preview clients) and compare it with
  the menu-visible set. Menu role security covers menu items, not forms invoked by code. Items hidden
  from a role are still callable if the form checks nothing itself.
- **Direct-call:** the user's own login works in SQL*Plus or any OCI client. Every table, package and
  procedure granted to the role, `PUBLIC` or a reachable synonym is callable without form triggers
  (`WHEN-VALIDATE-*`, `PRE-INSERT/UPDATE`, `ON-ERROR`). Enumerate with the grant exports.
- **Roles:** password-protected or secure application roles whose enable logic or password sits in a
  library, form or callable package can be recovered and enabled outside the form. Look for one-shot
  "enable all roles" helpers, `PUBLIC` execute on security packages and `SET ROLE ALL` paths.
- **Extract offline (two independent routes, check both):** (a) convert the binary design file (`.fmb`,
  `.mmb`, `.olb`, PL/SQL library) to editable text with a matching Forms conversion tool, edit it, and
  recompile against any reachable database (a personal, dev or shared schema, not necessarily
  production); or (b) parse the compiled binary's own framing directly: its page/record layout and
  object/property tables are recoverable from Oracle's own shipped client library by any actor with a
  copy of it, letting objects, properties and PL/SQL source be read, and in formats that allow it,
  patched, without a Forms runtime, a compiler, Java or any database connection. Confirming route (a)
  works is not evidence route (b) is blocked, and vice versa; evaluate each on its own.
- **Bring your own runtime:** a form built or edited by either route above runs in any compatible
  runtime (an installed vendor runtime, a standalone launcher, a third-party or custom reimplementation)
  against the production database using the actor's own valid login. This needs no write access to
  production's forms directories and no compile against production; it only needs the database to
  accept that client's connection, which it does unless it can authenticate which client is really
  talking to it (see the control-placement rule: a client-computed "proof" does not establish that).
- **Replace and tamper (separately, requires write access):** a same-named stub library returning
  "allowed" earlier on the search path; a substituted menu or form; a deployed compiled binary patched
  in place without recompiling (inverted branch, edited property, constant). Each of these, unlike the
  two rows above, needs write access to what the runtime loads: establish who has it, and whether
  deployment is read-only, hashed or signed. Report this as a separate, weaker-prerequisite hypothesis
  from bring-your-own-runtime, not a duplicate of it.
- **Context:** `:GLOBAL`, `PARAMETER` and package state seeded by launch parameters or another form;
  connection-pool reuse; generic connection accounts; dev or test accounts and roles valid in production.
- **Out of band:** report runs under other credentials, `HOST`/`TEXT_IO`/WebUtil file access, database
  links, scheduler jobs, export procedures, synonyms resolving into other schemas, error text.
- **Fail open:** `ON-ERROR` swallowing failures, security functions returning allow in
  `EXCEPTION WHEN OTHERS`, no-row results that fall back to `PUBLIC` permissions.

### Web application and API

Every UI action called directly; disabled or hidden UI; client-supplied role, price, status or owner
fields (mass assignment); object-identifier tampering across tenants; unlinked admin and debug routes;
old API versions; bulk and export endpoints; GraphQL batching and introspection; unsigned webhooks;
token claim editing and algorithm or key confusion; upload leading to execution; server-side request
forgery to metadata services; per-endpoint rather than per-account rate limits.

### CI/CD and supply chain

Secrets reachable by untrusted pull requests (`pull_request_target`, `workflow_run`, forks); script
injection through event fields interpolated into shell; third-party actions or images pinned by
mutable tag; over-broad default tokens; self-hosted runner persistence; cache and artifact poisoning
between jobs; permissive OIDC subject claims; secrets in logs or artifacts; admin or bot bypass of
branch protection; long-lived tokens and deploy keys; dependency confusion; build scripts as code
execution. See also [CI/release authority](prompts/ci-release-trust-audit.md).

### Agents, tools and MCP

Route through [agent runtime threats](agent-runtime-threats.md) and the
[tool-boundary prompt](prompts/agentic-tool-boundary-audit.md); apply the primitives above to every tool
the agent can call.

### Data and administrative paths

Backups, exports, replicas, BI and reporting tools, support consoles, break-glass and shared service
accounts, cron and batch scripts, vendor access. These often hold the same data with weaker controls.

## Bypass matrix and quota

Record one row per hypothesis in [the bypass matrix template](../templates/bypass-matrix.csv):
operation, control and class (A/B/C), what the actor holds, primitive, one-line hypothesis, who must be
able to do what (prerequisite), status (`tested`, `untested`, `refuted`, `needs-owner`) and evidence.
These rows go into the report JSON's optional `bypass_matrix` array (`templates/report.schema.json`),
which `scripts/render_assessment.py` renders as its own "Bypass Matrix" panel, with class/status
color-coded and `finding_id` linking a row to its full finding detail. Use the exact `primitive` slug
below, matching the schema enum, not the bolded prose name:

| # | Primitive (this document) | Schema `primitive` value |
|---|---|---|
| 1 | Skip | `skip` |
| 2 | Direct-call | `direct-call` |
| 3 | Replace | `replace` |
| 4 | Tamper | `tamper` |
| 5 | Forge or escalate context | `forge-or-escalate-context` |
| 6 | Widen scope | `widen-scope` |
| 7 | Replay, reorder, race | `replay-reorder-race` |
| 8 | Downgrade or fail open | `downgrade-or-fail-open` |
| 9 | Out of band | `out-of-band` |
| 10 | Confused deputy | `confused-deputy` |
| 11 | Persist | `persist` |
| 12 | Extract offline | `extract-offline` |
| 13 | Bring your own client or runtime | `bring-your-own-runtime` |
| 14 | Pivot after login | `pivot-after-login` |

Quota for each ranked operation:

- Every applicable primitive among 1 to 5, 9 and 12 to 14 has a hypothesis or a stated reason it is N/A.
  For primitive 12, both the edit-and-recompile and the direct-binary-parsing routes are addressed
  separately; ruling out one is never cited as ruling out the other.
- At least three hypotheses are not the developer's intended path.
- The two or three strongest get a safe discriminating test (authorized disposable local environment,
  synthetic data) or a specific owner or DBA question.
- Finish with two prompts and record the answers: what would a motivated user with this client, their
  own password and a weekend do, and what does the developer assume the user cannot do?

## Evidence and reporting

- **Placement finding:** a control implemented only in class A is reported as its own finding, tagged
  `CONTROL-PLACEMENT-ADVISORY` ([taxonomy](logic-invariants-taxonomy.md)). It may be
  `CONFIRMED` with `STATIC_PROVEN` when the source shows where the control executes, a platform or
  deployment source shows the actor reaches that layer, and the traced path shows no class C check.
  Missing prerequisites keep it `SUSPECTED`. Tag `ARTIFACT-INTEGRITY-BYPASS` for primitives 3/4/12/13
  (replace, tamper, extract-offline, bring-your-own-runtime) and `CREDENTIAL-PIVOT` for primitive 14.
- Keep that finding separate from "unauthorized access demonstrated". Severity uses the contract's
  impact and reachability table from what class C allows, not from whether a particular exploit was run.
- Untested hypotheses remain in the report with the exact test that would settle them.
- One compound chain is one finding with mechanism tags, not several.
- Recommendations move enforcement to class C. Never recommend hiding, renaming or obfuscating as the fix.
- Reproduce only in authorized disposable environments with synthetic data; never probe production.
