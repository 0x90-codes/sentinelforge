# Changelog

All notable changes to SentinelForge are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic
versioning.

## [Unreleased]

## [1.0.0] — 2026-12-13

Initial public release.

### Added

- FastAPI backend with async SQLAlchemy 2.0 / SQLite persistence, Alembic migrations and
  automatic schema upgrade on startup.
- Scope-guarded HTTP engine: URL normalization, target-kind policy (local/private/external),
  authorization gating for external targets, DNS pinning per connection, metadata/link-local
  blocking, port restrictions, request budgets, per-host rate limiting, timeouts, response
  size caps and bounded redirects. `GET`/`HEAD` only.
- Nine built-in plugins: security headers, TLS configuration, cookie security, CORS policy,
  Content-Security-Policy analysis, security misconfiguration, passive information
  disclosure, directory listing detection and dependency auditing with a bundled offline
  advisory database (optional OSV lookup).
- Fingerprinted findings with dedupe, occurrences, lifecycle events, auto-resolution,
  recurring detection, confidence/verification classification and manual triage.
- Regression diffing against an explicit or previous completed assessment: new, resolved,
  recurring, persisting and changed findings, severity deltas and historical evidence.
- Reports in JSON, Markdown and self-contained HTML, with escaping, print styling,
  persistence and path-safe downloads.
- React 19 + TypeScript + Vite + Tailwind dashboard: overview with severity distribution,
  trend, recent changes and targets; target management with authorization capture;
  assessment history and detail tabs (findings, regression, plugins, endpoints, reports);
  findings inventory with filter/sort and a detail drawer; audit log; system limits and
  plugin inventory.
- Optional bearer / `X-API-Key` authentication, API rate limiting, security headers, audit
  logging and redaction of captured evidence.
- Deliberately vulnerable lab application with a remediation toggle for regression testing.
- Docker multi-stage build, Docker Compose deployment, GitHub Actions CI (lint, types,
  tests, frontend build, container smoke test) and complete documentation.

### Security

- External target registration requires a recorded authorization reference and explicit
  confirmation.
- Redaction of authorization headers, cookies, tokens, private keys and connection strings
  before storage and reporting.
- Report download restricted to stored basenames inside the reports directory.

[Unreleased]: https://github.com/0x90-codes/sentinelforge/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/0x90-codes/sentinelforge/releases/tag/v1.0.0
