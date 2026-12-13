# Architecture

SentinelForge is a single-process FastAPI application with an async assessment engine and
a static React dashboard. SQLite is the only supported database. The design goal is
auditable, bounded assessment runs: every outbound request passes through one HTTP client,
one scope guard and one budget.

## Components

```
Browser ──▶ FastAPI (api/) ──▶ TaskManager ──▶ AssessmentRunner
                                                   │
                                                   ├─ discovery (engine/discovery.py)
                                                   ├─ plugins  (engine/plugins/*)
                                                   ├─ findings (engine/findings.py)
                                                   └─ regression (engine/regression.py)
                                                        │
                                                   SQLAlchemy / SQLite
                                                        │
                                                   reporting (JSON/MD/HTML)
```

### API layer (`sentinelforge/api/`)

- Routers: `targets`, `assessments`, `findings`, `reports`, `dashboard`, `system`.
- `deps.py` converts ORM rows to response schemas and records audit events.
- Errors use a single envelope: `{"error": {"code", "message", "detail"}}`. Validation
  failures are `422 validation_error`; authorization failures are `401` with
  `WWW-Authenticate: Bearer` (when a token is configured). Unknown routes stay JSON 404s;
  the SPA fallback only applies to non-`/api/` GET requests.
- Middleware applies a fixed security-header baseline, request logging with duration, a
  per-client API rate limit, optional bearer/X-API-Key authentication, and CORS for the
  development dashboard origin.

### Assessment lifecycle (`engine/runner.py`)

1. `POST /assessments` validates the target, selected plugins and optional baseline, then
   persists a `queued` assessment. `auto_start` (default true) hands it to `TaskManager`.
2. `TaskManager` runs one asyncio task per assessment, enforcing the assessment timeout.
3. The runner transitions to `running`, resolves the scope guard, crawls up to
   `max_pages`, and executes plugins sequentially with a per-plugin timeout.
4. Each plugin returns `Observation` objects. The runner upserts them through
   `findings.upsert_findings`, which computes fingerprints, updates lifecycle state and
   records a `FindingOccurrence` for the run.
5. Findings absent from the current run are auto-resolved. Findings that reappear after a
   resolved state become recurring.
6. The regression diff is computed against the baseline and stored on the assessment.
7. The assessment becomes `completed` (or `failed`), with summary counts, request count,
   duration and per-plugin run records.

Interrupted `queued`/`running` assessments are marked failed on startup so the UI never
shows a permanently running scan.

### Scope guard (`core/scope.py`)

The guard is the only authority on what may be requested.

- Base URLs are normalized (scheme, host, port, path; credentials, queries and fragments
  are rejected). Targets may add `allowed_hosts`.
- `kind=local` restricts to loopback, `kind=private` to loopback/RFC1918/ULA, and
  `kind=external` to globally routable addresses. External targets require a recorded
  authorization reference and confirmation at target creation time.
- Every hostname resolution is validated against the policy. Blocked ranges include
  link-local, multicast, unspecified/reserved and cloud metadata addresses (for example
  `169.254.169.254`).
- The guard pins the validated IP for the connection and sets the `Host` header and TLS
  SNI explicitly. A second DNS answer cannot redirect the request; this is the
  DNS-rebinding defence.
- Scheme/port constraints are enforced per request. External targets are limited to their
  own port plus `allowed_ports` (default 80/443).

### HTTP client (`core/http_client.py`)

A shared async `httpx` client wrapper that:

- permits only `GET` and `HEAD`;
- acquires the per-host rate limiter and decrements the request budget before sending;
- enforces connect/read timeouts and caps response bodies at `max_response_bytes`;
- follows at most `max_redirects`, re-validating every redirect target through the guard;
- records request counts for the assessment;
- exposes response headers/body to plugins only after size and budget checks.

### Plugins (`engine/plugins/`)

The plugin framework is intentionally small:

- `PluginMetadata` declares id, version, category, description and safe methods.
- `Plugin.run(ctx)` receives a `ScanContext` (target, guard, client, discovery, settings,
  assessment id) and returns a `PluginOutput` of observations.
- `Observation` carries a stable key, severity, confidence, verification, evidence,
  reproduction, remediation and references.
- The registry rejects duplicate ids, validates metadata and supports entry-point loading.
  Built-ins are assembled by `build_default_registry()`.

This repository ships nine plugins: security headers, TLS configuration, cookie security,
CORS policy, CSP analysis, security misconfiguration, passive information disclosure,
directory listing detection and dependency auditing. See [PLUGIN_GUIDE.md](PLUGIN_GUIDE.md).

### Findings and regression (`engine/findings.py`, `engine/regression.py`)

- A fingerprint is `SHA-256(plugin_id, target host, canonical endpoint, observation key,
  discriminator)`. It is the dedupe identity across assessments.
- Each observation creates or updates a finding, increments `seen_count`, refreshes
  first/last-seen timestamps and records an occurrence row with the assessment.
- Status lifecycle: findings start `open`; absence in a later completed run auto-resolves
  them; reappearance flips them back to `open` and the diff classifies them as recurring.
  Manual triage supports `confirmed`, `accepted_risk` and `false_positive`.
- The diff selects an explicit baseline if set and valid, otherwise the most recent other
  completed assessment for the same target. It classifies:
  - **new** — present now, not present in the baseline;
  - **resolved** — present in the baseline, not seen now;
  - **recurring** — present now and previously resolved (or historically seen before the
    baseline);
  - **persisting** — present in both with identical severity/confidence;
  - **changed** — present in both with a severity or confidence change.
- `severity_delta` reports the net movement per severity.

### Reporting (`reporting/`)

`build_report_context` loads the assessment, target, findings, endpoints, plugin runs and
diff into a stable dictionary (`report_version: "1.0"`). Renderers:

- JSON: the context as-is.
- Markdown: Jinja2 template with executive summary, severity/verification tables, finding
  details, endpoints and limitations.
- HTML: Jinja2 with autoescaping, inline styles, print rules and no scripts or external
  assets.

Reports are persisted under `<data_dir>/reports` with a deterministic filename prefix and
a size; downloads join the stored basename to the reports directory and reject anything
that escapes it.

### Database (`db/`)

SQLAlchemy 2.0 async models with a custom `UTCDateTime` that always returns timezone-aware
UTC datetimes. SQLite is configured with WAL mode and `foreign_keys=ON` per connection.
Alembic migrations live inside the Python package (`sentinelforge/migrations`) so an
installed wheel can migrate itself on startup.

Core tables: `targets`, `assessments`, `findings`, `finding_occurrences`, `finding_events`,
`endpoints`, `plugin_runs`, `reports`, `audit_events`. The assessment retains a settings
snapshot and its diff payload.

### Dashboard (`frontend/`)

React 19 + TypeScript + Vite + Tailwind. Pages: overview, targets, assessments, assessment
detail (findings, regression diff, plugins, endpoints, reports), findings inventory with a
detail drawer and triage, audit log and system information. The API client stores an
optional bearer token in `localStorage` and raises typed errors from the API envelope.

## Data flow: one assessment

```
POST /api/v1/assessments
  → validate target (active, authorization complete for external)
  → build scope guard + TaskManager task
  → discovery: fetch base URL, parse links/forms/comments/technologies
  → for each plugin: run under timeout, collect observations
  → findings.upsert_findings: fingerprint, lifecycle, occurrence rows
  → auto-resolve findings not seen
  → regression.compute_diff + persist diff
  → summary + plugin runs + completed status
GET /api/v1/assessments/{id}/diff     → stored diff payload
POST /api/v1/reports                 → render + persist artefacts
```

## Design trade-offs

- **Sequential plugins** keep request budgets predictable and avoid hammering a target.
- **SQLite** keeps deployment trivial; horizontal scaling is out of scope.
- **Stored diff payloads** preserve what was reported at the time, even if findings are
  later triaged.
- **No exploit logic** — plugins only read public responses and compare them with
  expectations.
