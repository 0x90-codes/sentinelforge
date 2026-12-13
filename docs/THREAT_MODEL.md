# Threat model

SentinelForge is a security tool, so the most important threats are misuse of the tool
itself, leakage of the evidence it collects, and the dashboard becoming an attack surface.
This model describes the assets, trust boundaries, threats and mitigations in the shipped
code. It is reviewed whenever a plugin, request path or export format changes.

## Assets

| Asset | Why it matters |
| --- | --- |
| Assessment evidence | Captured headers, bodies and endpoints can contain secrets even after redaction. |
| Authorization records | The audit trail proves who authorized an external target and when. |
| Target availability | A misconfigured scan could flood a lab or production system. |
| Host integrity | The application runs with the operator's filesystem and network access. |
| Report artefacts | HTML/Markdown exports may be shared outside the platform. |

## Trust boundaries

1. **Browser ↔ API** — untrusted input (JSON bodies, query parameters, IDs) crosses here.
2. **API ↔ database** — ORM queries must never interpolate caller-controlled SQL.
3. **Guard ↔ network** — all outbound traffic must pass scope validation, including
   redirects and DNS answers.
4. **Target responses ↔ engine** — remote content is hostile: it can contain huge bodies,
   malicious header values, HTML/JS payloads, misleading links or redirect loops.
5. **Engine ↔ reports** — evidence is untrusted text and must be escaped on export.

## Threats and mitigations

### SSRF and scope escape

*Threat:* a target redirects, resolves to, or links to an address outside its authorization
(including cloud metadata at `169.254.169.254`), turning the scanner into an SSRF proxy.

*Mitigations:*
- URL normalization rejects credentials, queries, fragments and traversal in base URLs.
- The guard resolves the host once, validates **every** returned address against the target
  kind policy, blocks link-local/metadata/multicast/reserved ranges unconditionally, and
  pins the validated IP for the connection with explicit Host/SNI headers.
- DNS rebinding is ineffective because the connection does not re-resolve after validation.
- Redirects are limited and each hop is re-validated.
- External targets only resolve to global addresses and may only use their own port plus
  the configured `allowed_ports`.

### Unauthorized scanning

*Threat:* the platform is used against a system without permission.

*Mitigations:*
- External targets require a non-empty authorization reference **and**
  `authorization_confirmed=true` at creation; this is audited.
- The UI surfaces scope status and blocks assessment creation for targets that need
  authorization.
- The default deployment binds to loopback, and the Docker compose file publishes on
  loopback only.

This is a guardrail, not proof of authorization. Operators remain responsible for the
targets they register.

### Denial of service against the target

*Threat:* runaway crawling, plugin loops or redirect chains flood a target.

*Mitigations:*
- Per-assessment request budget, per-host token-bucket rate limit, page cap, depth cap,
  redirect cap, response-size cap, per-plugin timeout and overall assessment timeout.
- Plugins run sequentially and share the same budget.
- HEAD/GET only; no payloads that change state are sent.

### Evidence leakage

*Threat:* authorization headers, cookies, tokens or connection strings are stored and
  later exposed in the UI, API or reports.

*Mitigations:*
- Redaction runs before persistence and again in report context construction.
- `Set-Cookie` values are never persisted; cookie findings store attribute metadata only.
- Misconfiguration checks explicitly avoid persisting sensitive response bodies.
- The HTML report template autoescapes all values and contains no remote assets.
- Downloads resolve only basenames inside the reports directory and reject traversal.

### Stored/reflected XSS in the dashboard or reports

*Threat:* a target returns `<script>` in a title, header or body that is rendered by the
dashboard or an HTML report.

*Mitigations:*
- React renders evidence as text (no `dangerouslySetInnerHTML`).
- Jinja2 autoescaping is enabled for HTML reports; tests assert that script payloads and
  bearer tokens do not appear unescaped.
- Markdown/HTML reports are generated from a normalized context, not raw responses.

### Path traversal in report download

*Threat:* a crafted report filename (`../secret`) reads arbitrary files.

*Mitigations:* the download endpoint validates the stored filename as a basename, resolves
it against the reports directory and rejects anything outside it. This is covered by a
regression test.

### Authentication bypass

*Threat:* the API is exposed on a network without a token.

*Mitigations:* the token is optional but, when set, every `/api/v1` route except the
unauthenticated health probe requires it. The dashboard prompts for a token on `401`. The system
page warns when authentication is disabled. Documentation and compose defaults bind to
loopback.

### Malicious plugin

*Threat:* an installed third-party plugin performs network requests outside the guard or
steals data.

*Mitigations:* plugins receive the shared, guard-bound HTTP client rather than direct
network access, and the plugin contract encourages returning observations only. This is a
code-trust boundary: only install plugins you have reviewed. The built-in registry is
closed unless entry points are explicitly enabled.

### Database and report-at-rest exposure

*Threat:* local users read the SQLite file or reports directory.

*Mitigations:* data lives under a configurable directory; the container runs as a
non-root user with `/data` as the only volume. Full-disk encryption and filesystem
permissions remain deployment responsibilities.

### Malformed or oversized responses

*Threat:* a target returns an enormous body, invalid UTF-8, a redirect loop or a slow
response to exhaust memory/time.

*Mitigations:* response bodies are capped, decoded defensively, redirects are bounded, and
timeouts are enforced by the HTTP client. Only in-scope, budgeted requests are made.

## Out of scope

- Multi-tenant identity and role separation (the bearer token is a deployment gate).
- Protection against a compromised host running SentinelForge.
- Exploit verification, brute force, fuzzing, authenticated crawling with provided
  credentials, and any state-changing request.
- Deep TLS chain/CT analysis, JavaScript execution and browser-based crawling.

## Residual risks

- Redaction is pattern-based; novel secret formats can still reach stored evidence. Treat
  the data directory as sensitive.
- Authorization is self-asserted. Audit records improve accountability but do not verify
  consent.
- A target can lie in its responses (for example, spoofed headers), producing false
  positives. Findings include confidence and verification to make this explicit.
- Local plugins are trusted code.
