# Security policy

## Supported versions

Security fixes are applied to the latest release line (1.x). Please reproduce on the latest
release before reporting.

## Reporting a vulnerability

Do **not** open a public issue for security problems. Report privately via GitHub Security
Advisories ("Report a vulnerability" on the repository Security tab) or email the
maintainers listed in the repository profile. Include:

- affected version / commit;
- a description of the issue and its impact;
- reproduction steps or a proof of concept against a **local** instance;
- any suggested mitigation.

You can expect an acknowledgement within a few business days. We will coordinate a fix and
disclosure timeline with you; credit is given unless you prefer otherwise.

## Scope

In scope:

- scope-guard bypasses (SSRF, DNS rebinding, redirect escape, port/host policy);
- authentication or rate-limit bypass;
- evidence leakage (secrets surviving redaction in storage, API or reports);
- stored/reflected XSS in the dashboard or generated reports;
- path traversal or arbitrary file access in report download;
- denial-of-service issues caused by crafted target responses;
- container or dependency vulnerabilities reachable in the default deployment.

Out of scope:

- findings produced against deliberately vulnerable demo/lab targets;
- the absence of multi-user accounts or RBAC (documented limitation);
- missing hardening on deployments that deliberately expose the service without a token
  or reverse proxy;
- social engineering and physical attacks.

## Operational guidance

- Set `SENTINELFORGE_API_TOKEN` whenever the service is reachable beyond loopback.
- Put the dashboard behind an authenticating reverse proxy for shared use.
- Treat the data directory (SQLite database and reports) as sensitive evidence.
- Keep the container image and dependencies updated.
- Only enable `SENTINELFORGE_OSV_ENABLED` if sending package metadata to `api.osv.dev` is
  acceptable for your environment.

## Legal

SentinelForge is for authorized security testing. Users are responsible for obtaining
permission for every target they register. The project does not provide exploit
capabilities and intentionally limits traffic to read-only `GET`/`HEAD` requests.
