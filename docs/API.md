# API

Base path: `/api/v1`. OpenAPI: `/openapi.json`. Interactive docs: `/docs` (disabled only
if you remove the default FastAPI docs routes).

All requests and responses are JSON unless a report artefact is downloaded. When
`SENTINELFORGE_API_TOKEN` is set, add `Authorization: Bearer <token>` (or `X-API-Key`) to
every request. Errors use one envelope:

```json
{
  "error": {
    "code": "validation_error",
    "message": "base_url path must not traverse directories",
    "detail": {}
  }
}
```

Common codes: `validation_error` (422), `not_found` (404), `conflict` (409),
`unauthorized` (401), `rate_limited` (429), `internal_error` (500).

List endpoints return a page envelope:

```json
{ "items": [], "total": 0, "limit": 50, "offset": 0 }
```

## Health and system

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | `{ "status": "ok", "version": "1.0.0", "database": "ok" }` (no token required) |
| GET | `/system/info` | Runtime limits, data directory, auth state and plugin inventory. |
| GET | `/plugins` | Plugin metadata list. |
| GET | `/audit` | Paginated audit events (`action`, `object_type`, `limit`, `offset`). |

## Targets

| Method | Path | Description |
| --- | --- | --- |
| GET | `/targets` | List targets (`q`, `active_only`, `limit`, `offset`). |
| POST | `/targets` | Register a target. |
| GET | `/targets/{id}` | Target detail with assessment and open-finding counts. |
| PATCH | `/targets/{id}` | Update name, hosts, authorization fields, TLS policy or `is_active`. |
| DELETE | `/targets/{id}` | Delete a target **without assessment history** (409 otherwise). |

Create a local lab target:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/targets \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "VulnerableLab",
    "base_url": "http://127.0.0.1:9099/",
    "kind": "local"
  }'
```

Create an external target (authorization mandatory):

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/targets \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Example",
    "base_url": "https://example.com/",
    "kind": "external",
    "authorization_reference": "ENG-2026-014",
    "authorized_by": "Security Team",
    "authorization_confirmed": true
  }'
```

Target response highlights: `id`, `host`, `kind`, `scope_status`
(`authorized`, `needs_authorization`, `lab`), `assessment_count`, `open_findings`.

## Assessments

| Method | Path | Description |
| --- | --- | --- |
| GET | `/assessments` | List runs (`target_id`, comma-separated `status`, `limit`, `offset`). |
| POST | `/assessments` | Create a run (`target_id`, `plugin_ids`, `baseline_id`, `auto_start`). |
| GET | `/assessments/{id}` | Detail: summary, diff, plugin runs, endpoint count, settings snapshot. |
| POST | `/assessments/{id}/start` | Start a queued run. |
| POST | `/assessments/{id}/stop` | Cancel a queued/running run. |
| GET | `/assessments/{id}/plugins` | Per-plugin status, findings, requests, duration, notes. |
| GET | `/assessments/{id}/endpoints` | Discovered endpoints. |
| GET | `/assessments/{id}/findings` | Findings observed in this run. |
| GET | `/assessments/{id}/diff` | Stored regression diff. |

Create and run:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/assessments \
  -H 'Content-Type: application/json' \
  -d '{"target_id": "<target-id>", "name": "Sprint baseline"}'
```

Only one active (`queued`/`running`) assessment per target is allowed; a second returns
`409`. A baseline must belong to the same target and be completed.

Diff shape:

```json
{
  "mode": "comparison",
  "baseline_id": "…",
  "baseline_name": "Before remediation",
  "baseline_finished_at": "2026-12-13T11:08:00Z",
  "counts": {"new": 1, "resolved": 30, "recurring": 2, "persisting": 3, "changed": 0},
  "new": [],
  "resolved": [],
  "recurring": [],
  "persisting": [],
  "changed": [],
  "severity_delta": {"critical": -1, "high": -5, "medium": 0, "low": 1, "info": 0}
}
```

`mode` is `initial` for the first completed assessment of a target.

## Findings

| Method | Path | Description |
| --- | --- | --- |
| GET | `/findings` | List (`target_id`, `severity`, `status`, `verification`, `plugin_id`, `category`, `q`, `sort`, `limit`, `offset`). |
| GET | `/findings/{id}` | Detail with occurrences and lifecycle events. |
| PATCH | `/findings/{id}` | Triage: `{"status": "...", "note": "..."}`. |

Valid statuses: `open`, `confirmed`, `accepted_risk`, `false_positive`, `resolved`.
Severity values: `critical`, `high`, `medium`, `low`, `info`. Verification values:
`confirmed`, `potential`, `informational`. `sort` is `recent`, `severity` or `first_seen`.

Finding detail includes `fingerprint`, `description`, `evidence` (redacted), `reproduction`,
`remediation`, `references`, `first_seen`, `last_seen`, `seen_count`, `resolved_at`,
`occurrences` (per assessment) and `events` (created, resolved, reopened, status changes).

## Reports

| Method | Path | Description |
| --- | --- | --- |
| POST | `/reports` | Generate reports for a completed assessment (`formats` subset). |
| GET | `/reports` | List reports (`assessment_id`, `limit`, `offset`). |
| GET | `/reports/{id}/download` | Download the artefact with `Content-Disposition`. |

Formats: `json`, `markdown`, `html`. Generation returns the created report records with a
`download_url`. Reports require a `completed` assessment (409 otherwise). Downloads reject
path traversal and resolve only stored basenames inside `<data_dir>/reports`.

## Dashboard

| Method | Path | Description |
| --- | --- | --- |
| GET | `/dashboard/summary` | Totals, severity/verification distribution, trend, recent changes, recent assessments/findings, targets. Optional `target_id`. |
| GET | `/dashboard/findings-by-category` | Aggregated finding counts by category. |

## Authentication and rate limits

- With a token configured, a missing or wrong credential returns `401` and
  `WWW-Authenticate: Bearer`. The `/health` route is intentionally unauthenticated so
  container and load-balancer probes work.
- The API applies a per-client request limit (300 requests / 60 s) separate from the
  assessment's per-host scan rate limit; exceeding it returns `429`.
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, CSP for
  the JSON API, etc.) are applied to API responses.
