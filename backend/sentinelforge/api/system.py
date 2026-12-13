"""System metadata, health, plugins and audit-log endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.api.deps import record_audit  # noqa: F401 - re-exported for convenience
from sentinelforge.config import VERSION
from sentinelforge.db.models import AuditEvent
from sentinelforge.db.session import get_session
from sentinelforge.schemas.common import Page
from sentinelforge.schemas.report import (
    AuditRead,
    HealthResponse,
    LimitsInfo,
    PluginInfo,
    SystemInfo,
)

router = APIRouter(tags=["system"])
Session = Annotated[AsyncSession, Depends(get_session)]


@router.get("/health", response_model=HealthResponse)
async def health(session: Session) -> HealthResponse | JSONResponse:
    try:
        await session.execute(select(1))
        database = "ok"
        status = "ok"
    except Exception:
        database = "unavailable"
        status = "degraded"
    payload = HealthResponse(status=status, version=VERSION, database=database)
    if status != "ok":
        return JSONResponse(status_code=503, content=payload.model_dump())
    return payload


@router.get("/system/info", response_model=SystemInfo)
async def system_info(request: Request) -> SystemInfo:
    settings = request.app.state.settings
    plugins = request.app.state.registry.describe()
    return SystemInfo(
        name="SentinelForge",
        version=VERSION,
        auth_enabled=settings.auth_enabled,
        data_dir=str(settings.resolved_data_dir),
        database_backend="sqlite" if "sqlite" in settings.resolved_database_url else "other",
        limits=LimitsInfo(
            max_requests_per_assessment=settings.max_requests_per_assessment,
            requests_per_second=settings.requests_per_second,
            request_timeout_seconds=settings.request_timeout_seconds,
            max_response_bytes=settings.max_response_bytes,
            max_pages=settings.max_pages,
            max_discovery_depth=settings.max_discovery_depth,
            max_redirects=settings.max_redirects,
            plugin_timeout_seconds=settings.plugin_timeout_seconds,
            assessment_timeout_seconds=settings.assessment_timeout_seconds,
            allow_private_targets=settings.allow_private_targets,
            osv_enabled=settings.osv_enabled,
        ),
        plugins=[PluginInfo(**plugin) for plugin in plugins],
    )


@router.get("/plugins", response_model=list[PluginInfo])
async def list_plugins(request: Request) -> list[PluginInfo]:
    return [PluginInfo(**plugin) for plugin in request.app.state.registry.describe()]


@router.get("/audit", response_model=Page[AuditRead])
async def list_audit(
    session: Session,
    action: str | None = None,
    object_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Page[AuditRead]:
    stmt = select(AuditEvent)
    count_stmt = select(func.count(AuditEvent.id))
    if action:
        stmt = stmt.where(AuditEvent.action == action)
        count_stmt = count_stmt.where(AuditEvent.action == action)
    if object_type:
        stmt = stmt.where(AuditEvent.object_type == object_type)
        count_stmt = count_stmt.where(AuditEvent.object_type == object_type)
    total = int((await session.execute(count_stmt)).scalar_one())
    rows = (
        await session.execute(
            stmt.order_by(AuditEvent.created_at.desc()).limit(limit).offset(offset)
        )
    ).scalars()
    return Page(
        items=[AuditRead.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )
