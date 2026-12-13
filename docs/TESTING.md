# Testing guide

The suite exercises real HTTP against an in-process, deliberately vulnerable lab app. It
does not mock the engine's network boundary; scope validation, discovery, plugins, finding
lifecycle, regression diffing and report rendering all run for real.

## Backend

```bash
cd backend
uv sync --frozen --extra dev
uv run ruff check sentinelforge tests
uv run mypy sentinelforge
uv run pytest -q
uv run pytest --cov=sentinelforge --cov-report=term-missing
```

The current suite contains 80 tests and covers roughly 72% of statements (with branch
coverage enabled). CI runs the same commands.

### Fixtures (`tests/conftest.py`)

| Fixture | Purpose |
| --- | --- |
| `settings` | Isolated `Settings` with a temporary data directory and a per-test SQLite file; auth disabled unless the test sets a token. |
| `database` | Creates the schema through Alembic for the test database. |
| `application` | Builds the app with the isolated settings. |
| `client` | `httpx.AsyncClient` bound to the ASGI app (no network hop). |
| `lab_server` | Starts `demo.vulnerable_app` on an ephemeral loopback port with uvicorn for the duration of the test and returns its base URL. |
| `auth_client` | Client with a configured bearer token, for API security tests. |

Helpers:

- `create_target(client, url, ...)` — registers a target through the API.
- `run_assessment(client, target_id, ...)` — creates and waits for a completed run,
  polling with a timeout.

### What is covered

- **Scope and SSRF** (`test_scope.py`): URL normalization, target-kind policy, blocked
  metadata/link-local ranges, authorization requirements, DNS pinning host header, port
  restrictions.
- **API security** (`test_api_security.py`): auth on/off, error envelope, security headers,
  rate-limit response, validation errors, JSON 404 for unknown API routes.
- **Targets API** (`test_targets_api.py`): create/update/delete, duplicate URL rejection,
  traversal rejection, authorization gating, history-protected deletion.
- **Assessments API** (`test_assessments_api.py`): queueing, duplicate-active conflict,
  cancellation/restart, plugin selection, baseline validation, filtering.
- **Findings and lifecycle** (`test_findings.py`, `test_regression.py`): fingerprinting and
  dedupe, seen counts, auto-resolution, reopening/recurring, severity/confidence changes,
  triage, redaction, baseline selection rules.
- **Reports** (`test_reports.py`): context construction, all three formats, HTML escaping,
  download path-traversal rejection, completed-assessment requirement.
- **Engine units** (`test_engine_units.py`): registry rules, metadata validation, header
  profiles, cookie parsing, semantic versions, CVSS v3 scoring, manifest parsing, redaction,
  observation validation.
- **End-to-end** (`test_integration.py`): full scan of the lab app, expected high-signal
  findings, plugin run statuses, endpoints, diff categories, remediation regression,
  report generation and dashboard aggregates.

### Manual verification against the lab

```bash
# Terminal 1 — lab
cd demo
../backend/.venv/bin/python -m uvicorn vulnerable_app:app --host 127.0.0.1 --port 9099

# Terminal 2 — API
cd backend
uv run sentinelforge serve

# Terminal 3 — drive it
curl -s -X POST http://127.0.0.1:8000/api/v1/targets \
  -H 'Content-Type: application/json' \
  -d '{"name":"Lab","base_url":"http://127.0.0.1:9099/","kind":"local"}'

# Copy the returned id, then:
curl -s -X POST http://127.0.0.1:8000/api/v1/assessments \
  -H 'Content-Type: application/json' \
  -d '{"target_id":"<id>","name":"Before remediation"}'
```

Poll `GET /api/v1/assessments/{id}` until `status` is `completed`, then:

```bash
curl -s "http://127.0.0.1:8000/api/v1/assessments/<id>/diff"
curl -s -X POST http://127.0.0.1:8000/api/v1/reports \
  -H 'Content-Type: application/json' -d '{"assessment_id":"<id>"}'
```

To validate regression tracking, switch the lab to its remediated state and run again:

```bash
curl -s "http://127.0.0.1:9099/lab/toggle?fixed=1"
# create a second assessment for the same target
```

The second diff should report the majority of findings as `resolved` and retain the
historical occurrences under each finding.

### Troubleshooting

- Tests use Alembic for schema creation. If you change models, add a revision first;
  otherwise the test database will lack the new columns.
- Engine globals are disposed between app fixtures. If you add a fixture that builds an
  app, call `dispose_engine()` on teardown.
- The API-level rate limit is 300 requests/60 s per client. Keep long manual scripts under
  that or expect `429`.
- Tests assume loopback networking is available. The lab server binds `127.0.0.1` only.

## Frontend

```bash
cd frontend
npm ci
npm run typecheck   # tsc -b --noEmit
npm test            # vitest run
npm run build       # production bundle in dist/
```

Vitest covers formatting, severity ordering, duration/byte formatting and URL helpers.
Component behavior is verified indirectly through real screenshots captured from a running
instance (see `docs/screenshots/`).

## Container

```bash
docker build -t sentinelforge:test .
docker run -d --rm --name sf-test -p 18000:8000 \
  -e SENTINELFORGE_API_TOKEN=test-token sentinelforge:test
curl -fsS -H 'Authorization: Bearer test-token' http://127.0.0.1:18000/api/v1/health
docker rm -f sf-test
```

CI performs the build and this health smoke test after backend and frontend jobs pass.
