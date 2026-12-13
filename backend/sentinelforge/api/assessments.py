"""Assessment lifecycle endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.api.deps import (
    assessment_detail,
    assessment_read,
    endpoint_read,
    finding_summary,
    record_audit,
)
from sentinelforge.config import VERSION
from sentinelforge.core.errors import ConflictError, NotFoundError, ValidationError
from sentinelforge.db.models import (
    Assessment,
    AssessmentDiff,
    Endpoint,
    Finding,
    FindingOccurrence,
    PluginRun,
    Target,
    utcnow,
)
from sentinelforge.db.session import get_session
from sentinelforge.domain import ACTIVE_ASSESSMENT_STATUSES, AssessmentStatus, Severity
from sentinelforge.engine.plugins.registry import PluginRegistry
from sentinelforge.schemas.assessment import (
    AssessmentCreate,
    AssessmentDetail,
    AssessmentRead,
    DiffRead,
    EndpointRead,
    PluginRunRead,
)
from sentinelforge.schemas.common import Page
from sentinelforge.schemas.finding import FindingSummary

router = APIRouter(prefix="/assessments", tags=["assessments"])
Session = Annotated[AsyncSession, Depends(get_session)]

_SEVERITY_ORDER = case(
    {
        severity.value: index
        for index, severity in enumerate(
            [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        )
    },
    value=Finding.severity,
    else_=99,
)


def _registry(request: Request) -> PluginRegistry:
    return request.app.state.registry


def _task_manager(request: Request) -> Any:
    return request.app.state.task_manager


@router.get("", response_model=Page[AssessmentRead])
async def list_assessments(
    session: Session,
    target_id: str | None = None,
    status: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> Page[AssessmentRead]:
    stmt = select(Assessment, Target).join(Target, Target.id == Assessment.target_id)
    count_stmt = select(func.count(Assessment.id))
    if target_id:
        stmt = stmt.where(Assessment.target_id == target_id)
        count_stmt = count_stmt.where(Assessment.target_id == target_id)
    if status:
        values = [item.strip() for item in status.split(",") if item.strip()]
        invalid = [item for item in values if item not in {s.value for s in AssessmentStatus}]
        if invalid:
            raise ValidationError(f"unknown assessment status: {', '.join(invalid)}")
        stmt = stmt.where(Assessment.status.in_(values))
        count_stmt = count_stmt.where(Assessment.status.in_(values))
    total = int((await session.execute(count_stmt)).scalar_one())
    rows = (
        await session.execute(
            stmt.order_by(Assessment.created_at.desc()).limit(limit).offset(offset)
        )
    ).all()
    items = [assessment_read(assessment, target) for assessment, target in rows]
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=AssessmentRead, status_code=201)
async def create_assessment(
    payload: AssessmentCreate, request: Request, session: Session
) -> AssessmentRead:
    target = await session.get(Target, payload.target_id)
    if target is None:
        raise NotFoundError("target not found")
    if not target.is_active:
        raise ConflictError("target is disabled; enable it before creating an assessment")

    active = (
        (
            await session.execute(
                select(Assessment).where(
                    Assessment.target_id == target.id,
                    Assessment.status.in_([status.value for status in ACTIVE_ASSESSMENT_STATUSES]),
                )
            )
        )
        .scalars()
        .first()
    )
    if active is not None:
        raise ConflictError(
            f"an assessment is already queued or running for this target ({active.id})"
        )

    registry = _registry(request)
    if payload.plugin_ids:
        try:
            plugin_ids = [plugin.metadata.id for plugin in registry.select(payload.plugin_ids)]
        except Exception as exc:
            raise ValidationError(str(exc)) from exc
    else:
        plugin_ids = registry.ids()

    if payload.baseline_id:
        baseline = await session.get(Assessment, payload.baseline_id)
        if baseline is None or baseline.target_id != target.id:
            raise ValidationError("baseline assessment does not belong to this target")
        if baseline.status != AssessmentStatus.COMPLETED.value:
            raise ValidationError("baseline assessment has not completed successfully")

    settings = request.app.state.settings
    now = datetime.now(UTC)
    name = payload.name or f"{target.name} - {now.strftime('%Y-%m-%d %H:%M')}"
    assessment = Assessment(
        target_id=target.id,
        name=name,
        status=AssessmentStatus.QUEUED.value,
        profile=payload.profile,
        plugin_ids=plugin_ids,
        baseline_id=payload.baseline_id,
        summary={"stage": "queued"},
        settings_snapshot={
            "engine_version": VERSION,
            "profile": payload.profile,
            "plugins": plugin_ids,
            "limits": {
                "max_requests_per_assessment": settings.max_requests_per_assessment,
                "requests_per_second": settings.requests_per_second,
                "request_timeout_seconds": settings.request_timeout_seconds,
                "max_response_bytes": settings.max_response_bytes,
                "max_pages": settings.max_pages,
                "max_discovery_depth": settings.max_discovery_depth,
                "max_redirects": settings.max_redirects,
                "plugin_timeout_seconds": settings.plugin_timeout_seconds,
                "assessment_timeout_seconds": settings.assessment_timeout_seconds,
                "allow_private_targets": settings.allow_private_targets,
                "osv_enabled": settings.osv_enabled,
            },
            "scope": {
                "base_url": target.base_url,
                "kind": target.kind,
                "allowed_hosts": list(target.allowed_hosts or []),
                "authorization_reference": target.authorization_reference,
            },
        },
    )
    session.add(assessment)
    await record_audit(
        session,
        request,
        "assessment.created",
        "assessment",
        assessment.id,
        {
            "target_id": target.id,
            "plugins": plugin_ids,
            "auto_start": payload.auto_start,
            "baseline_id": payload.baseline_id,
        },
    )
    await session.commit()
    await session.refresh(assessment)

    if payload.auto_start:
        _task_manager(request).start(assessment.id)
    return assessment_read(assessment, target)


@router.get("/{assessment_id}", response_model=AssessmentDetail)
async def get_assessment(assessment_id: str, session: Session) -> AssessmentDetail:
    assessment = await session.get(Assessment, assessment_id)
    if assessment is None:
        raise NotFoundError("assessment not found")
    target = await session.get(Target, assessment.target_id)
    if target is None:
        raise NotFoundError("assessment target no longer exists")
    diff_row = (
        (
            await session.execute(
                select(AssessmentDiff).where(AssessmentDiff.assessment_id == assessment_id)
            )
        )
        .scalars()
        .first()
    )
    runs = list(
        (
            await session.execute(
                select(PluginRun)
                .where(PluginRun.assessment_id == assessment_id)
                .order_by(PluginRun.started_at.asc().nulls_last(), PluginRun.plugin_id.asc())
            )
        ).scalars()
    )
    endpoint_count = int(
        (
            await session.execute(
                select(func.count(Endpoint.id)).where(Endpoint.assessment_id == assessment_id)
            )
        ).scalar_one()
    )
    return assessment_detail(
        assessment,
        target,
        diff=diff_row.summary if diff_row else None,
        runs=runs,
        endpoint_count=endpoint_count,
    )


@router.post("/{assessment_id}/start", response_model=AssessmentRead)
async def start_assessment(
    assessment_id: str, request: Request, session: Session
) -> AssessmentRead:
    assessment = await session.get(Assessment, assessment_id)
    if assessment is None:
        raise NotFoundError("assessment not found")
    target = await session.get(Target, assessment.target_id)
    if target is None:
        raise NotFoundError("target not found")
    if assessment.status == AssessmentStatus.RUNNING.value:
        raise ConflictError("assessment is already running")
    if assessment.status != AssessmentStatus.QUEUED.value:
        raise ConflictError("only queued assessments can be started; create a new assessment")
    if not target.is_active:
        raise ConflictError("target is disabled")
    if _task_manager(request).start(assessment.id):
        await record_audit(session, request, "assessment.started", "assessment", assessment.id, {})
        await session.commit()
    return assessment_read(assessment, target)


@router.post("/{assessment_id}/stop", response_model=AssessmentRead)
async def stop_assessment(assessment_id: str, request: Request, session: Session) -> AssessmentRead:
    assessment = await session.get(Assessment, assessment_id)
    if assessment is None:
        raise NotFoundError("assessment not found")
    target = await session.get(Target, assessment.target_id)
    if target is None:
        raise NotFoundError("target not found")
    if assessment.status == AssessmentStatus.QUEUED.value:
        assessment.status = AssessmentStatus.CANCELLED.value
        assessment.finished_at = utcnow()
        assessment.error = "Assessment stopped by operator."
        assessment.summary = {**(assessment.summary or {}), "stage": "cancelled"}
    elif assessment.status == AssessmentStatus.RUNNING.value:
        if not _task_manager(request).stop(assessment.id):
            raise ConflictError("assessment is not running in this server process")
    else:
        raise ConflictError("assessment has already finished")
    await record_audit(session, request, "assessment.stopped", "assessment", assessment.id, {})
    await session.commit()
    return assessment_read(assessment, target)


@router.get("/{assessment_id}/plugins", response_model=list[PluginRunRead])
async def assessment_plugins(assessment_id: str, session: Session) -> list[PluginRunRead]:
    exists = await session.get(Assessment, assessment_id)
    if exists is None:
        raise NotFoundError("assessment not found")
    runs = (
        await session.execute(
            select(PluginRun)
            .where(PluginRun.assessment_id == assessment_id)
            .order_by(PluginRun.started_at.asc().nulls_last(), PluginRun.plugin_id.asc())
        )
    ).scalars()
    return [PluginRunRead.model_validate(run) for run in runs]


@router.get("/{assessment_id}/endpoints", response_model=Page[EndpointRead])
async def assessment_endpoints(
    assessment_id: str,
    session: Session,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Page[EndpointRead]:
    exists = await session.get(Assessment, assessment_id)
    if exists is None:
        raise NotFoundError("assessment not found")
    total = int(
        (
            await session.execute(
                select(func.count(Endpoint.id)).where(Endpoint.assessment_id == assessment_id)
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(Endpoint)
            .where(Endpoint.assessment_id == assessment_id)
            .order_by(Endpoint.depth.asc(), Endpoint.url.asc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars()
    return Page(items=[endpoint_read(row) for row in rows], total=total, limit=limit, offset=offset)


@router.get("/{assessment_id}/findings", response_model=Page[FindingSummary])
async def assessment_findings(
    assessment_id: str,
    session: Session,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Page[FindingSummary]:
    exists = await session.get(Assessment, assessment_id)
    if exists is None:
        raise NotFoundError("assessment not found")
    total = int(
        (
            await session.execute(
                select(func.count(FindingOccurrence.id)).where(
                    FindingOccurrence.assessment_id == assessment_id
                )
            )
        ).scalar_one()
    )
    rows = (
        await session.execute(
            select(Finding)
            .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
            .where(FindingOccurrence.assessment_id == assessment_id)
            .order_by(_SEVERITY_ORDER.asc(), Finding.title.asc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars()
    return Page(
        items=[finding_summary(finding) for finding in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{assessment_id}/diff", response_model=DiffRead)
async def assessment_diff(assessment_id: str, session: Session) -> DiffRead:
    exists = await session.get(Assessment, assessment_id)
    if exists is None:
        raise NotFoundError("assessment not found")
    row = (
        (
            await session.execute(
                select(AssessmentDiff).where(AssessmentDiff.assessment_id == assessment_id)
            )
        )
        .scalars()
        .first()
    )
    if row is None:
        return DiffRead(
            mode="initial",
            counts={"new": 0, "resolved": 0, "recurring": 0, "persisting": 0, "changed": 0},
            note="No comparison has been computed for this assessment.",
        )
    return DiffRead(**row.summary)
