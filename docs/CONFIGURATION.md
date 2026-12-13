# Configuration

Settings are read by `pydantic-settings` from environment variables with the
`SENTINELFORGE_` prefix, then from `.env` / `../.env`, then from defaults. Unknown keys are
ignored. `.env.example` at the repository root is a starting point.

## Server

| Variable | Default | Description |
| --- | --- | --- |
| `SENTINELFORGE_HOST` | `127.0.0.1` | Bind address used by `sentinelforge serve`. |
| `SENTINELFORGE_PORT` | `8000` | Bind port. |
| `SENTINELFORGE_LOG_LEVEL` | `INFO` | Python log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |
| `SENTINELFORGE_CORS_ORIGINS` | `http://localhost:5173` | Comma-separated allowed browser origins. Only needed for the Vite dev server; the production build is same-origin. |

## Storage

| Variable | Default | Description |
| --- | --- | --- |
| `SENTINELFORGE_DATA_DIR` | `./data` | Directory for the SQLite database and `reports/`. Created on startup. |
| `SENTINELFORGE_DATABASE_URL` | unset | Override the SQLAlchemy URL. SQLite (`sqlite+aiosqlite:///...`) is supported. |
| `SENTINELFORGE_FRONTEND_DIST` | unset | Explicit path to a built dashboard. When unset the app probes `<repo>/frontend/dist` and `./frontend/dist`. |

Alembic migrations run automatically at startup. Applying them to an existing database is
idempotent.

## API authentication

| Variable | Default | Description |
| --- | --- | --- |
| `SENTINELFORGE_API_TOKEN` | empty | When set, `/api/v1/*` requires `Authorization: Bearer <token>` or `X-API-Key: <token>`. Empty or whitespace disables auth. |

Authentication is a deployment gate, not user management. When disabled, run the service
on loopback only. The dashboard stores the token in `localStorage` and prompts when the API
returns `401`.

## Assessment bounds

| Variable | Default | Range | Description |
| --- | --- | --- | --- |
| `SENTINELFORGE_MAX_REQUESTS_PER_ASSESSMENT` | `250` | 1–10000 | Hard cap on HTTP requests per run, including discovery, plugins and redirects. |
| `SENTINELFORGE_REQUESTS_PER_SECOND` | `4` | 0–50 | Per-host token-bucket rate limit. |
| `SENTINELFORGE_REQUEST_TIMEOUT_SECONDS` | `10` | 0–120 | Connect/read timeout per request. |
| `SENTINELFORGE_MAX_RESPONSE_BYTES` | `1048576` | 1024–50000000 | Maximum response body retained/read. |
| `SENTINELFORGE_MAX_PAGES` | `25` | 1–500 | Maximum pages fetched during discovery. |
| `SENTINELFORGE_MAX_DISCOVERY_DEPTH` | `2` | 0–5 | Link depth from the base URL. |
| `SENTINELFORGE_MAX_REDIRECTS` | `3` | 0–10 | Redirects followed, revalidated each hop. |
| `SENTINELFORGE_MAX_CONCURRENCY` | `4` | 1–16 | Reserved for bounded concurrency; the current runner is sequential. |
| `SENTINELFORGE_PLUGIN_TIMEOUT_SECONDS` | `60` | 0–600 | Per-plugin wall-clock timeout. |
| `SENTINELFORGE_ASSESSMENT_TIMEOUT_SECONDS` | `600` | 0–3600 | Overall assessment timeout. |
| `SENTINELFORGE_ALLOWED_PORTS` | `80,443` | — | Extra ports permitted for external targets (the target's own port is always permitted). |

## Scope policy

| Variable | Default | Description |
| --- | --- | --- |
| `SENTINELFORGE_ALLOW_PRIVATE_TARGETS` | `true` | Permit loopback/RFC1918/ULA targets. Disable for internet-facing deployments that should only reach public hosts. |
| `SENTINELFORGE_OSV_ENABLED` | `false` | Send package names/versions to `api.osv.dev` during dependency audits. Offline advisory matching stays enabled. |

## Reporting

| Variable | Default | Description |
| --- | --- | --- |
| `SENTINELFORGE_REPORT_RETENTION_DAYS` | `365` | Retention metadata for report artefacts; reports are not deleted automatically in this release. |

## Target kinds and authorization

| Kind | Allowed addresses | Authorization requirement |
| --- | --- | --- |
| `local` | Loopback only (`127.0.0.0/8`, `::1`) | Optional; recorded as an audit note. |
| `private` | Loopback, RFC1918, IPv6 ULA | Optional. Intended for internal labs. |
| `external` | Globally routable addresses only | `authorization_reference` **and** `authorization_confirmed=true` required. |

For external targets the guard also restricts ports to the target's own port plus
`allowed_ports`, rejects link-local and cloud metadata addresses, and resolves the host
before connecting. Additional hostnames can be listed in `allowed_hosts`; they are
validated with the same address policy.

`allow_insecure_tls` permits self-signed certificates for local/private lab targets. It is
ignored for external targets, which always validate TLS.

Base URLs must be `http`/`https`, without credentials, query strings, fragments or `..`
path traversal. URLs are normalized (scheme/host lowercase, default ports removed, single
trailing slash removed).

## Example `.env`

```dotenv
SENTINELFORGE_HOST=127.0.0.1
SENTINELFORGE_PORT=8000
SENTINELFORGE_DATA_DIR=./data
SENTINELFORGE_API_TOKEN=change-me
SENTINELFORGE_REQUESTS_PER_SECOND=3
SENTINELFORGE_MAX_REQUESTS_PER_ASSESSMENT=200
SENTINELFORGE_OSV_ENABLED=false
```

## Docker

The image sets `SENTINELFORGE_DATA_DIR=/data`, `SENTINELFORGE_FRONTEND_DIST=/app/frontend/dist`
and binds `0.0.0.0` inside the container. `docker-compose.yml` publishes
`127.0.0.1:8000:8000` and mounts the `sentinelforge-data` volume at `/data`. Override any
variable through the compose environment or an `.env` file next to the compose file.
