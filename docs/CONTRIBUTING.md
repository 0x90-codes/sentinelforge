# Contributing

Thanks for improving SentinelForge. Please keep changes focused, tested and safe.

## Development setup

```bash
# Backend
cd backend
uv sync --frozen --extra dev

# Dashboard
cd ../frontend
npm ci
```

Run the API and dashboard in separate terminals:

```bash
cd backend && uv run sentinelforge serve
cd frontend && npm run dev
```

The Vite dev server proxies `/api` to `127.0.0.1:8000`.

## Before opening a pull request

```bash
cd backend
uv run ruff check sentinelforge tests
uv run mypy sentinelforge
uv run pytest -q

cd ../frontend
npm run typecheck
npm test
npm run build
```

CI must be green. New behavior needs tests; bug fixes need a regression test that fails
before the fix where practical.

## Code style

- Python 3.12+, full type hints, `from __future__ import annotations`.
- Ruff rules in `backend/pyproject.toml`; line length 100 with E501 ignored for prose.
- Async SQLAlchemy only; no synchronous database access inside request handlers.
- API errors go through `sentinelforge.core.errors` so the envelope stays consistent.
- Never bypass `ScopedHttpClient` or the scope guard for target traffic.
- Frontend: strict TypeScript, no `any` unless contained and justified, small components,
  Tailwind utility classes (the design language is dark cyan/violet on `ink` surfaces).

## Adding a plugin

Read [PLUGIN_GUIDE.md](PLUGIN_GUIDE.md). New plugins must be read-only, use the shared
client, redact evidence and ship with unit tests plus an end-to-end assertion against the
lab app.

## Security-sensitive changes

Anything touching scope validation, DNS resolution, redirects, redaction, authentication,
report downloads or the HTTP client needs a short threat-model note in the pull request and
tests for the negative cases (blocked address, out-of-scope redirect, traversal attempt,
missing token). See [THREAT_MODEL.md](THREAT_MODEL.md).

## Database changes

Add an Alembic revision under `backend/sentinelforge/migrations/versions/` and keep it in
sync with `db/models.py`. The test suite runs migrations from scratch; a mismatch will fail
immediately.

## Commits and releases

- Keep commits scoped and imperative (`add CSP unsafe-inline detection`).
- Update `CHANGELOG.md` under `Unreleased` for user-visible changes.
- Version lives in `backend/sentinelforge/config.py` (`VERSION`) and `package.json`.

## Reporting bugs

Open a GitHub issue with reproduction steps, the target kind (never include real
credentials or sensitive evidence), expected vs actual behavior and relevant logs. For
security issues follow [SECURITY.md](../SECURITY.md) instead of opening a public issue.
