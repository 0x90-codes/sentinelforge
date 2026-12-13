"""Dashboard aggregation endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.db.models import Assessment, AssessmentDiff, Finding, Target
from sentinelforge.db.session import get_session
from sentinelforge.domain import AssessmentStatus, FindingStatus, Severity
from sentinelforge.engine.findings import risk_score
from sentinelforge.schemas.report import (
    DashboardSummary,
    DashboardTotals,
    RecentChange,
    TrendPoint,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
Session = Annotated[AsyncSession, Depends(get_session)]

_OPEN = [FindingStatus.RESOLVED.value, FindingStatus.FALSE_POSITIVE.value]


@router.get("/summary", response_model=DashboardSummary)
async def dashboard_summary(session: Session, target_id: str | None = None) -> DashboardSummary:
    targets_total = int((await session.execute(select(func.count(Target.id)))).scalar_one())
    assessments_total = int((await session.execute(select(func.count(Assessment.id)))).scalar_one())
    completed_total = int(
        (
            await session.execute(
                select(func.count(Assessment.id)).where(
                    Assessment.status == AssessmentStatus.COMPLETED.value
                )
            )
        ).scalar_one()
    )
    active_total = int(
        (
            await session.execute(
                select(func.count(Assessment.id)).where(
                    Assessment.status.in_(
                        [AssessmentStatus.QUEUED.value, AssessmentStatus.RUNNING.value]
                    )
                )
            )
        ).scalar_one()
    )

    finding_filter = [] if not target_id else [Finding.target_id == target_id]
    open_count = int(
        (
            await session.execute(
                select(func.count(Finding.id)).where(*finding_filter, Finding.status.notin_(_OPEN))
            )
        ).scalar_one()
    )
    total_findings = int(
        (await session.execute(select(func.count(Finding.id)).where(*finding_filter))).scalar_one()
    )
    severity_rows = (
        await session.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(*finding_filter, Finding.status.notin_(_OPEN))
            .group_by(Finding.severity)
        )
    ).all()
    open_severity = {severity.value: 0 for severity in Severity}
    for severity, count in severity_rows:
        open_severity[severity] = count
    verification_rows = (
        await session.execute(
            select(Finding.verification, func.count(Finding.id))
            .where(*finding_filter, Finding.status.notin_(_OPEN))
            .group_by(Finding.verification)
        )
    ).all()
    verification = {key: 0 for key in ("confirmed", "potential", "informational")}
    for name, count in verification_rows:
        verification[name] = count

    trend_stmt = select(Assessment).where(Assessment.status == AssessmentStatus.COMPLETED.value)
    if target_id:
        trend_stmt = trend_stmt.where(Assessment.target_id == target_id)
    trend_rows = list(
        (
            await session.execute(trend_stmt.order_by(Assessment.finished_at.desc()).limit(10))
        ).scalars()
    )
    trend = []
    for assessment in reversed(trend_rows):
        summary = assessment.summary or {}
        by_severity = summary.get("by_severity") or {}
        trend.append(
            TrendPoint(
                assessment_id=assessment.id,
                name=assessment.name,
                finished_at=assessment.finished_at,
                total=int(summary.get("total") or assessment.finding_count or 0),
                by_severity={
                    severity.value: int(by_severity.get(severity.value, 0)) for severity in Severity
                },
                risk_score=int(summary.get("risk_score") or 0),
            )
        )

    recent_stmt = (
        select(Assessment, Target)
        .join(Target, Target.id == Assessment.target_id)
        .order_by(Assessment.created_at.desc())
        .limit(8)
    )
    if target_id:
        recent_stmt = recent_stmt.where(Assessment.target_id == target_id)
    recent_assessments = []
    for assessment, target in (await session.execute(recent_stmt)).all():
        summary = assessment.summary or {}
        recent_assessments.append(
            {
                "id": assessment.id,
                "name": assessment.name,
                "target_id": target.id,
                "target_name": target.name,
                "status": assessment.status,
                "created_at": assessment.created_at,
                "finished_at": assessment.finished_at,
                "finding_count": assessment.finding_count,
                "risk_score": summary.get("risk_score", 0),
                "by_severity": summary.get("by_severity", {}),
            }
        )

    findings_stmt = (
        select(Finding)
        .where(Finding.status.notin_(_OPEN))
        .order_by(Finding.last_seen.desc())
        .limit(8)
    )
    if target_id:
        findings_stmt = findings_stmt.where(Finding.target_id == target_id)
    recent_findings = [
        {
            "id": finding.id,
            "title": finding.title,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "verification": finding.verification,
            "status": finding.status,
            "target_id": finding.target_id,
            "endpoint": finding.endpoint,
            "last_seen": finding.last_seen,
        }
        for finding in (await session.execute(findings_stmt)).scalars()
    ]

    changes_stmt = (
        select(AssessmentDiff, Assessment, Target)
        .join(Assessment, Assessment.id == AssessmentDiff.assessment_id)
        .join(Target, Target.id == Assessment.target_id)
        .order_by(Assessment.finished_at.desc())
        .limit(5)
    )
    if target_id:
        changes_stmt = changes_stmt.where(Assessment.target_id == target_id)
    recent_changes = []
    for diff, assessment, target in (await session.execute(changes_stmt)).all():
        summary = diff.summary or {}
        counts = summary.get("counts", {})
        recent_changes.append(
            RecentChange(
                assessment_id=assessment.id,
                assessment_name=assessment.name,
                target_name=target.name,
                finished_at=assessment.finished_at,
                new=int(counts.get("new", 0)),
                resolved=int(counts.get("resolved", 0)),
                recurring=int(counts.get("recurring", 0)),
                changed=int(counts.get("changed", 0)),
                baseline_name=summary.get("baseline_name"),
            )
        )

    target_rows = list(
        (
            await session.execute(select(Target).order_by(Target.created_at.desc()).limit(20))
        ).scalars()
    )
    target_assessment_counts = dict(
        (
            await session.execute(
                select(Assessment.target_id, func.count(Assessment.id)).group_by(
                    Assessment.target_id
                )
            )
        ).all()
    )
    target_open_counts = dict(
        (
            await session.execute(
                select(Finding.target_id, func.count(Finding.id))
                .where(Finding.status.notin_(_OPEN))
                .group_by(Finding.target_id)
            )
        ).all()
    )
    last_assessment: dict[str, Assessment] = {}
    for assessment in (
        await session.execute(
            select(Assessment)
            .where(Assessment.status == AssessmentStatus.COMPLETED.value)
            .order_by(Assessment.finished_at.asc())
        )
    ).scalars():
        last_assessment[assessment.target_id] = assessment
    target_items = [
        {
            "id": target.id,
            "name": target.name,
            "base_url": target.base_url,
            "kind": target.kind,
            "is_active": target.is_active,
            "assessment_count": target_assessment_counts.get(target.id, 0),
            "open_findings": target_open_counts.get(target.id, 0),
            "last_assessment_at": last_assessment[target.id].finished_at
            if target.id in last_assessment
            else None,
        }
        for target in target_rows
    ]

    return DashboardSummary(
        totals=DashboardTotals(
            targets=targets_total,
            assessments=assessments_total,
            completed_assessments=completed_total,
            active_assessments=active_total,
            open_findings=open_count,
            total_findings=total_findings,
            open_by_severity=open_severity,
            risk_score=risk_score(open_severity),
        ),
        severity_distribution=open_severity,
        verification_distribution=verification,
        recent_assessments=recent_assessments,
        recent_findings=recent_findings,
        trend=trend,
        recent_changes=recent_changes,
        targets=target_items,
    )


@router.get("/findings-by-category")
async def findings_by_category(
    session: Session,
    target_id: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    stmt = (
        select(Finding.category, Finding.severity, func.count(Finding.id))
        .where(Finding.status.notin_(_OPEN))
        .group_by(Finding.category, Finding.severity)
    )
    if target_id:
        stmt = stmt.where(Finding.target_id == target_id)
    rows = (await session.execute(stmt)).all()
    grouped: dict[str, dict[str, int]] = {}
    for category, severity, count in rows:
        grouped.setdefault(category, {})[severity] = count
    return [
        {"category": category, "by_severity": counts}
        for category, counts in sorted(grouped.items())
    ]
