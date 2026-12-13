# SentinelForge

SentinelForge is a self-hosted application security assessment platform. It maps an
authorized web target, runs a bounded set of read-only checks, and turns the results into
deduplicated findings with evidence, remediation guidance and regression history across
assessments.

It is deliberately conservative: only `GET`/`HEAD` requests, explicit scope, DNS
pinning, hard request budgets and redacted evidence. It is not an exploitation framework.

![Overview dashboard](docs/screenshots/dashboard.png)

## What it does

- **Nine built-in assessment plugins** covering security headers, CSP, cookies, CORS,
  TLS, misconfiguration, passive disclosure, directory listings and dependency advisories.
- **Evidence-backed findings** — every finding carries an endpoint, reproduction command,
  redacted evidence, remediation guidance and references, with confirmed / potential /
  informational verification and severity + confidence.
- **Stable fingerprints and lifecycle tracking** — findings are deduplicated across runs
  and move through open, resolved and recurring states automatically.
- **Regression intelligence** — each completed assessment is diffed against its
  predecessor or an explicit baseline: new, persisting, resolved, recurring and
  severity/confidence changes, with the historical evidence retained.
- **Reports** — self-contained JSON, Markdown and HTML exports (HTML is escaped,
  print-friendly and has no external assets).
- **Operations surface** — audit log of scope changes, assessment transitions, triage and
  report actions, plus runtime limits and the plugin inventory in the dashboard.

| Findings | Regression diff |
| --- | --- |
| ![Findings](docs/screenshots/findings.png) | ![Regression diff](docs/screenshots/assessment-regression.png) |

| Finding detail | Targets |
| --- | --- |
| ![Finding detail](docs/screenshots/finding-detail.png) | ![Targets](docs/screenshots/targets.png) |

Reports are generated from a completed assessment and stored with path-safe downloads:

![Reports](docs/screenshots/assessment-reports.png)

## Safety model

SentinelForge is built for assessments where authorization is explicit and recorded.

- External targets require an authorization reference **and** a confirmation flag before
  any request is sent. Lab targets are restricted to loopback by default.
- Every URL is normalized, resolved and pinned per connection so DNS rebinding cannot
  redirect traffic outside the validated address set. All resolved addresses are checked.
- Link-local and cloud metadata ranges are always blocked; external targets must resolve
  only to global addresses and may only use the target port plus configured web ports.
- Request budget, per-host rate limit, timeouts, response-size caps, redirect limits and
  discovery depth/page caps are enforced by the HTTP client, not just by plugins.
- Only `GET` and `HEAD` are permitted by the request layer.
- Captured headers and bodies are redacted (authorization headers, cookies, tokens,
  private keys, connection strings) before storage and before rendering.
- `SET-COOKIE` values are never persisted.
- The platform has no exploit, brute-force, fuzzing, upload or state-changing feature.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full model.

## Quick start

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), Node.js 22+ and npm.

```bash
git clone https://github.com/0x90-codes/sentinelforge.git
cd sentinelforge

# Backend API (creates data/, applies migrations on startup)
cd backend
uv sync --frozen
uv run sentinelforge serve --host 127.0.0.1 --port 8000

# In another terminal: dashboard
cd frontend
npm ci
npm run dev          # http://127.0.0.1:5173, proxies /api to :8000
```

For a single-origin deployment, build the dashboard first; the backend serves
`frontend/dist` automatically:

```bash
cd frontend && npm ci && npm run build
cd ../backend && uv run sentinelforge serve
# http://127.0.0.1:8000
```

### Docker

```bash
docker compose up --build
# dashboard + API on http://127.0.0.1:8000
```

Set `SENTINELFORGE_API_TOKEN` before exposing the container beyond loopback. The compose
file publishes the port on `127.0.0.1` only by default.

### Try it against the bundled lab

The repository includes a deliberately vulnerable FastAPI application. It is for local
validation only.

```bash
cd demo
../backend/.venv/bin/python -m uvicorn vulnerable_app:app --host 127.0.0.1 --port 9099
```

Register `http://127.0.0.1:9099/` as a **local** target in the dashboard and run an
assessment. The lab exposes missing security headers, weak CSP, wildcard CORS, weak
cookies, exposed `.env` / `.git` / Actuator endpoints, directory listings, verbose errors
and known-vulnerable dependency versions. `GET /lab/toggle?fixed=1` switches the lab into
a remediated state so you can verify regression tracking (the returned run should show the
previously found issues as resolved).

## Configuration

All settings use the `SENTINELFORGE_` prefix and can be provided via environment variables
or a `.env` file. The most important ones:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SENTINELFORGE_HOST` / `PORT` | `127.0.0.1` / `8000` | API bind address |
| `SENTINELFORGE_DATA_DIR` | `./data` | SQLite database and generated reports |
| `SENTINELFORGE_API_TOKEN` | empty | Require `Authorization: Bearer <token>` (or `X-API-Key`) |
| `SENTINELFORGE_REQUESTS_PER_SECOND` | `4` | Per-host request rate limit |
| `SENTINELFORGE_MAX_REQUESTS_PER_ASSESSMENT` | `250` | Hard request budget per run |
| `SENTINELFORGE_MAX_PAGES` | `25` | Discovery page cap |
| `SENTINELFORGE_ALLOW_PRIVATE_TARGETS` | `true` | Permit RFC1918 / lab targets |
| `SENTINELFORGE_OSV_ENABLED` | `false` | Opt in to live OSV advisory lookups |

When the token is empty, authentication is disabled and the API is intended for loopback
use only. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for every setting.

## Architecture

```
backend/
  sentinelforge/
    api/            FastAPI routers, serializers, audit helper
    core/           scope guard, HTTP client, redaction, rate limiting, errors
    db/             SQLAlchemy models, async session, migration bootstrap
    engine/         discovery, plugin framework, runner, findings, regression
    reporting/      JSON/Markdown/HTML context and renderers
    schemas/        Pydantic request/response models
    migrations/     Alembic revisions shipped inside the package
  tests/            80 backend tests (unit, API, scope, end-to-end)
frontend/           React 19 + TypeScript + Vite + Tailwind dashboard
demo/               intentionally vulnerable lab app
docs/               architecture, threat model, guides, screenshots
```

The engine runs plugins sequentially under a per-plugin timeout, aggregates observations,
and persists findings in a single transaction per assessment together with the regression
diff. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the request lifecycle and data
model.

## Reports and evidence

Reports are generated on demand from a completed assessment and stored under
`<data_dir>/reports`. Download endpoints resolve only basenames inside that directory.
HTML reports escape all evidence and do not load remote scripts, fonts or styles.

## API

Interactive docs are available at `/docs`; the OpenAPI schema at `/openapi.json`. All
routes are under `/api/v1`. See [docs/API.md](docs/API.md) for the route overview and
examples.

## Development

```bash
cd backend
uv sync --frozen --extra dev
uv run ruff check sentinelforge tests
uv run mypy sentinelforge
uv run pytest --cov=sentinelforge

cd ../frontend
npm ci
npm run typecheck
npm test
npm run build
```

CI runs the same checks plus a container build and health smoke test on every push and
pull request. See [docs/TESTING.md](docs/TESTING.md) and
[docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md).

## Limitations

- The bundled advisory database is a small, offline subset of well-known npm/PyPI
  advisories. Enable OSV lookups or maintain the JSON file for broader coverage.
- TLS checks inspect the leaf certificate and negotiated parameters; they do not perform
  deep chain or CT analysis.
- SQLite is the supported database. The SQLAlchemy layer is portable, but only SQLite is
  exercised by the test suite.
- There is no multi-user account system; the optional bearer token is a deployment gate,
  not an identity provider. Put SentinelForge behind an authenticating proxy for shared
  deployments.
- Discovery is conservative (same-host links, bounded depth and page count), not a full
  crawler.

## License

Apache License 2.0. See [LICENSE](LICENSE).

SentinelForge is intended for authorized security testing only. You are responsible for
ensuring you have permission to assess any target you register.
