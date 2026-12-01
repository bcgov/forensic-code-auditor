# Forensic Code Auditor

`forensic-code-auditor` is a standalone APM package for auditing business logic, state transitions,
authorization data, concurrency, tenant isolation and distributed side effects. It supports modern
applications and legacy Oracle Forms/PL/SQL, Java, .NET and PHP systems. The audit does not stop at
reconstructing the developer's intended path: an [adversary-capability and bypass
pass](.apm/skills/forensic-code-auditor/references/adversary-capability-and-bypass.md) asks what an
actor who controls their own client, launch path and credentials can instead do, and a control
implemented only in that layer is advisory, not enforcement. The package also ships a second, unrelated
skill for Anthropic Cyber Verification Program setup (see below).

The auditor starts with state-changing operations, traces their callers and policy sources, and
separates confirmed findings from unresolved evidence. The hardening adds an offline effective-authority engine, bounded operation graph, artifact-aware schema-v2 validator and actual reproduction records. Correct authorization code can still consume
an incorrect permission row; the workflow compares independently intended, configured and enforced access.
Semgrep and CodeQL supply candidates for investigation, never proof of security.

Install with APM using [INSTALL.md](INSTALL.md). The package has **no Crow, Raven, or MCP dependencies**.
Those tools can be installed separately without becoming part of this package.

- [Architecture and evidence contracts](ARCHITECTURE.md)
- [Skill entrypoint](.apm/skills/forensic-code-auditor/SKILL.md)
- [Testing, benchmark protocol and limitations](.apm/skills/forensic-code-auditor/TESTING.md)
- [GHAS and security reporting guidance](.apm/skills/forensic-code-auditor/references/ghas-security-reporting.md)
- [Contributor instructions](AGENTS.md)

## Repository layout

```text
.apm/skills/forensic-code-auditor/  # Canonical source shipped by APM
  SKILL.md                        # Compact routing and discovery gate
  instructions.md                 # Seven-step doctrine and completion contract
  agents/                         # Forensic analyst persona
  references/                     # Specialist procedures and candidate rules
  templates/                      # Structured report schema and evidence artifacts
  scripts/                        # Validators, isolated demo and rule harnesses
  tests/                          # Synthetic local acceptance cases
  evals/                          # Existing routing and behavioral evaluation cases
.apm/skills/setting-up-cyber-verification/  # Optional CVP setup; unrelated to audit logic
apm.yml                           # Package manifest; includes both skills
```

See [CHANGELOG-hardening.md](CHANGELOG-hardening.md) for actual tests, migrations and remaining limits.

Local `repos/`, `temp/`, `issues/`, runtime downloads, installed harness copies and build outputs
are ignored. Optional checkouts in `repos/` are audit targets or development tools, not package dependencies.
Only authored source belongs in `.apm/`; make changes there and install through APM.

The former skill/package name was `code-logic-auditor`. See the migration instructions in
[INSTALL.md](INSTALL.md). Existing CodeQL pack names and original query IDs remain stable for consumers.

## Cyber Verification Program (optional)

To run audits through an Anthropic Defense Access workspace (separate API billing),
see `.apm/skills/setting-up-cyber-verification/references/setup-guide.md`. It covers
workspace and key setup, the `cvp` shell switch, and how to confirm which credential a
Claude Code session uses via `/status`. Keys and account IDs stay out of the repo.
**Do not run `cvp` + `claude` directly** (uncapped, pay-per-token); use the capped
`headless` command from a Pro session instead.
**Cost caution:** sessions on the API key are billed per token on top of any Pro/Max
subscription; Pro-login sessions are not. Check `/status` before long audits.

## Acknowledgments

The data-lifecycle, resource-budget, messaging and local-authority procedures, incremental revalidation
and challenge-review improvements draw on [Cloudflare's security-audit-skill](https://github.com/cloudflare/security-audit-skill),
reviewed at commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`. They are adapted to this skill's
operation dossiers, independent policy provenance and evidence/verification/assurance contract.
This comparison does not establish a measured detection improvement or imply Cloudflare endorsement.
Cloudflare's MIT copyright and permission notice are preserved in [LICENSE](LICENSE) and the
[notice shipped with the skill](.apm/skills/forensic-code-auditor/assets/cloudflare-security-audit-skill.LICENSE).

## License

Licensed under the [MIT License](LICENSE). Copyright © 2026 Richard Fremmerlid.
