"""Finding inventory, detail and triage endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import ColumnElement, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.api.deps import finding_detail, finding_read, finding_summary, record_audit
from sentinelforge.core.errors import NotFoundError, ValidationError
from sentinelforge.db.models import Assessment, Finding, FindingEvent, FindingOccurrence, Target
from sentinelforge.db.session import get_session
from sentinelforge.domain import FindingStatus, Severity
from sentinelforge.engine.findings import set_finding_status
from sentinelforge.schemas.common import Page
from sentinelforge.schemas.finding import FindingDetail, FindingRead, FindingSummary, FindingUpdate

router = APIRouter(prefix="/findings", tags=["findings"])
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


def _csv(value: str | None) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


@router.get("", response_model=Page[FindingSummary])
async def list_findings(
    session: Session,
    target_id: str | None = None,
    severity: str | None = Query(default=None, max_length=100),
    status: str | None = Query(default=None, max_length=200),
    verification: str | None = Query(default=None, max_length=100),
    plugin_id: str | None = None,
    category: str | None = None,
    q: str | None = Query(default=None, max_length=150),
    sort: str = Query(default="recent", pattern="^(recent|severity|first_seen)$"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Page[FindingSummary]:
    conditions: list[ColumnElement[bool]] = []
    severities = _csv(severity)
    if severities:
        invalid = [item for item in severities if item not in {s.value for s in Severity}]
        if invalid:
            raise ValidationError(f"unknown severity: {', '.join(invalid)}")
        conditions.append(Finding.severity.in_(severities))
    statuses = _csv(status)
    if statuses:
        invalid = [item for item in statuses if item not in {s.value for s in FindingStatus}]
        if invalid:
            raise ValidationError(f"unknown status: {', '.join(invalid)}")
        conditions.append(Finding.status.in_(statuses))
    verifications = _csv(verification)
    if verifications:
        conditions.append(Finding.verification.in_(verifications))
    if target_id:
        conditions.append(Finding.target_id == target_id)
    if plugin_id:
        conditions.append(Finding.plugin_id == plugin_id)
    if category:
        conditions.append(Finding.category == category)
    if q:
        pattern = f"%{q.strip()}%"
        conditions.append(or_(Finding.title.ilike(pattern), Finding.endpoint.ilike(pattern)))

    stmt = select(Finding)
    count_stmt = select(func.count(Finding.id))
    for condition in conditions:
        stmt = stmt.where(condition)
        count_stmt = count_stmt.where(condition)
    if sort == "severity":
        stmt = stmt.order_by(_SEVERITY_ORDER.asc(), Finding.last_seen.desc())
    elif sort == "first_seen":
        stmt = stmt.order_by(Finding.first_seen.desc())
    else:
        stmt = stmt.order_by(Finding.last_seen.desc())
    total = int((await session.execute(count_stmt)).scalar_one())
    rows = (await session.execute(stmt.limit(limit).offset(offset))).scalars()
    return Page(
        items=[finding_summary(finding) for finding in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{finding_id}", response_model=FindingDetail)
async def get_finding(finding_id: str, session: Session) -> FindingDetail:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise NotFoundError("finding not found")
    target = await session.get(Target, finding.target_id)
    occurrence_rows = (
        await session.execute(
            select(FindingOccurrence, Assessment.name)
            .join(Assessment, Assessment.id == FindingOccurrence.assessment_id)
            .where(FindingOccurrence.finding_id == finding_id)
            .order_by(FindingOccurrence.observed_at.desc())
        )
    ).all()
    events = list(
        (
            await session.execute(
                select(FindingEvent)
                .where(FindingEvent.finding_id == finding_id)
                .order_by(FindingEvent.created_at.desc())
                .limit(200)
            )
        ).scalars()
    )
    return finding_detail(
        finding,
        target_name=target.name if target else None,
        occurrences=[(occurrence, name) for occurrence, name in occurrence_rows],
        events=events,
    )


@router.patch("/{finding_id}", response_model=FindingRead)
async def update_finding(
    finding_id: str, payload: FindingUpdate, request: Request, session: Session
) -> FindingRead:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise NotFoundError("finding not found")
    await set_finding_status(
        session,
        finding,
        payload.status,
        note=payload.note,
        actor=getattr(request.state, "actor", "local-operator"),
    )
    await record_audit(
        session,
        request,
        "finding.status_changed",
        "finding",
        finding.id,
        {"status": payload.status.value, "note": payload.note},
    )
    await session.commit()
    await session.refresh(finding)
    return finding_read(finding)
