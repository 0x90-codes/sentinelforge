"""FastAPI application factory."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.staticfiles import StaticFiles

from sentinelforge.api.router import api_router
from sentinelforge.config import APP_NAME, VERSION, Settings, get_settings
from sentinelforge.core.errors import SentinelForgeError
from sentinelforge.core.logging import configure_logging, get_logger
from sentinelforge.db.init import ensure_database
from sentinelforge.db.session import configure_engine, dispose_engine
from sentinelforge.engine.plugins.registry import build_default_registry
from sentinelforge.engine.runner import (
    AssessmentRunner,
    TaskManager,
    recover_interrupted_assessments,
)

log = get_logger("api")

_API_RATE_LIMIT = 300
_API_RATE_WINDOW = 60.0


class SPAStaticFiles(StaticFiles):
    """Serve the built dashboard and fall back to index.html for client routes."""

    async def get_response(self, path: str, scope):
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if (
                exc.status_code == 404
                and scope.get("method") == "GET"
                and not scope.get("path", "").startswith("/api/")
            ):
                return await super().get_response("index.html", scope)
            raise


def _resolve_frontend_dist(settings: Settings) -> Path | None:
    """Locate the built dashboard for source checkouts, wheels and containers."""
    candidates: list[Path] = []
    if settings.frontend_dist:
        candidates.append(settings.frontend_dist.expanduser())
    candidates.append(Path(__file__).resolve().parents[2] / "frontend" / "dist")
    candidates.append(Path.cwd() / "frontend" / "dist")
    for candidate in candidates:
        resolved = candidate.resolve()
        if (resolved / "index.html").is_file():
            return resolved
    return None


def create_app(settings: Settings | None = None) -> FastAPI:
    app_settings = settings or get_settings()
    app_settings.ensure_directories()
    configure_engine(app_settings.resolved_database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(app_settings.log_level)
        await ensure_database(app_settings)
        interrupted = await recover_interrupted_assessments()
        if interrupted:
            log.warning("recovered_interrupted_assessments", extra={"count": interrupted})
        registry = build_default_registry()
        runner = AssessmentRunner(registry, app_settings)
        app.state.settings = app_settings
        app.state.registry = registry
        app.state.runner = runner
        app.state.task_manager = TaskManager(runner)
        app.state.api_rates = defaultdict(deque)
        log.info(
            "application_started",
            extra={"version": VERSION, "data_dir": str(app_settings.resolved_data_dir)},
        )
        try:
            yield
        finally:
            await app.state.task_manager.shutdown()
            await dispose_engine()
            log.info("application_stopped")

    app = FastAPI(
        title=f"{APP_NAME} API",
        version=VERSION,
        description=(
            "Evidence-driven application security assessment. All scanning is limited to "
            "authorized targets and GET/HEAD requests."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url=None,
    )
    app.include_router(api_router)

    @app.middleware("http")
    async def request_guard(request: Request, call_next):
        path = request.url.path
        is_api = path.startswith("/api/")
        if is_api and path != "/api/v1/health":
            if app_settings.auth_enabled and request.method != "OPTIONS":
                token = _presented_token(request)
                expected = (
                    app_settings.api_token.get_secret_value() if app_settings.api_token else ""
                )
                if not token or not secrets.compare_digest(token, expected):
                    return JSONResponse(
                        status_code=401,
                        content={
                            "error": {
                                "code": "unauthorized",
                                "message": "A valid API token is required.",
                                "detail": {},
                            }
                        },
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                request.state.actor = "api-token"
            else:
                request.state.actor = "local-operator"

            client = request.client.host if request.client else "unknown"
            allowed = _rate_limit(app.state.api_rates, client)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "code": "rate_limited",
                            "message": "Too many API requests; retry shortly.",
                            "detail": {},
                        }
                    },
                    headers={"Retry-After": "10"},
                )

        started = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if is_api:
            response.headers["Cache-Control"] = "no-store"
        if path not in {"/docs", "/openapi.json", "/redoc"} and not path.startswith(
            ("/api/", "/docs")
        ):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
                "frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
            )
        forwarded = request.headers.get("x-forwarded-proto", "")
        if request.url.scheme == "https" or forwarded == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if is_api:
            log.info(
                "api_request",
                extra={
                    "method": request.method,
                    "path": path,
                    "status": response.status_code,
                    "duration_ms": elapsed_ms,
                },
            )
        return response

    @app.exception_handler(SentinelForgeError)
    async def handle_domain_error(_request: Request, exc: SentinelForgeError) -> JSONResponse:
        return JSONResponse(status_code=exc.http_status, content=exc.to_dict())

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed.",
                    "detail": jsonable_encoder(
                        [{k: v for k, v in error.items() if k != "url"} for error in exc.errors()]
                    ),
                }
            },
        )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=app_settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
        max_age=600,
    )

    dist = _resolve_frontend_dist(app_settings)
    if dist is not None:
        app.mount("/", SPAStaticFiles(directory=dist, html=True), name="dashboard")
    else:

        @app.get("/", include_in_schema=False)
        async def root() -> dict[str, str]:
            return {
                "name": APP_NAME,
                "version": VERSION,
                "api": "/api/v1",
                "docs": "/docs",
                "dashboard": "not built - run 'npm ci && npm run build' in frontend/",
            }

    return app


def _presented_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    api_key = request.headers.get("x-api-key")
    return api_key.strip() if api_key else None


def _rate_limit(buckets: dict[str, deque[float]], client: str) -> bool:
    now = time.monotonic()
    bucket = buckets[client]
    while bucket and now - bucket[0] > _API_RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= _API_RATE_LIMIT:
        return False
    bucket.append(now)
    return True


app = create_app()
