"""API dependencies, audit recording and response serialisation helpers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.db.models import (
    Assessment,
    AuditEvent,
    Finding,
    FindingEvent,
    FindingOccurrence,
    PluginRun,
    Report,
    Target,
)
from sentinelforge.schemas.assessment import (
    AssessmentDetail,
    AssessmentRead,
    EndpointRead,
    PluginRunRead,
)
from sentinelforge.schemas.finding import (
    FindingDetail,
    FindingEventRead,
    FindingRead,
    FindingSummary,
    OccurrenceRead,
)
from sentinelforge.schemas.report import ReportRead
from sentinelforge.schemas.target import TargetRead


def request_actor(request: Request) -> str:
    return getattr(request.state, "actor", "local-operator")


def request_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()[:64]
    return request.client.host[:64] if request.client else None


async def record_audit(
    session: AsyncSession,
    request: Request,
    action: str,
    object_type: str,
    object_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    session.add(
        AuditEvent(
            actor=request_actor(request),
            action=action,
            object_type=object_type,
            object_id=object_id,
            detail=detail or {},
            source_ip=request_ip(request),
        )
    )


def target_read(target: Target, *, assessment_count: int = 0, open_findings: int = 0) -> TargetRead:
    from sentinelforge.core.targets import scope_status

    return TargetRead(
        id=target.id,
        name=target.name,
        base_url=target.base_url,
        host=target.host,
        kind=target.kind,
        allowed_hosts=list(target.allowed_hosts or []),
        authorization_reference=target.authorization_reference,
        authorized_by=target.authorized_by,
        authorization_note=target.authorization_note,
        authorized_at=target.authorized_at,
        authorization_confirmed=target.authorization_confirmed,
        allow_insecure_tls=target.allow_insecure_tls,
        is_active=target.is_active,
        created_at=target.created_at,
        updated_at=target.updated_at,
        assessment_count=assessment_count,
        open_findings=open_findings,
        scope_status=scope_status(
            target.kind, target.authorization_confirmed, target.authorization_reference
        ),
    )


def assessment_read(assessment: Assessment, target: Target) -> AssessmentRead:
    return AssessmentRead(
        id=assessment.id,
        target_id=assessment.target_id,
        target_name=target.name,
        target_kind=target.kind,
        name=assessment.name,
        status=assessment.status,
        profile=assessment.profile,
        plugin_ids=list(assessment.plugin_ids or []),
        baseline_id=assessment.baseline_id,
        summary=assessment.summary or {},
        request_count=assessment.request_count,
        finding_count=assessment.finding_count,
        error=assessment.error,
        created_at=assessment.created_at,
        started_at=assessment.started_at,
        finished_at=assessment.finished_at,
    )


def assessment_detail(
    assessment: Assessment,
    target: Target,
    *,
    diff: dict[str, Any] | None,
    runs: list[PluginRun],
    endpoint_count: int,
) -> AssessmentDetail:
    from sentinelforge.schemas.assessment import DiffRead

    base = assessment_read(assessment, target)
    return AssessmentDetail(
        **base.model_dump(),
        diff=DiffRead(**diff) if diff else None,
        plugin_runs=[PluginRunRead.model_validate(run) for run in runs],
        endpoint_count=endpoint_count,
        settings_snapshot=assessment.settings_snapshot or {},
    )


def finding_summary(finding: Finding) -> FindingSummary:
    return FindingSummary.model_validate(finding)


def finding_read(finding: Finding) -> FindingRead:
    return FindingRead.model_validate(finding)


def finding_detail(
    finding: Finding,
    *,
    target_name: str | None,
    occurrences: list[tuple[FindingOccurrence, str]],
    events: list[FindingEvent],
) -> FindingDetail:
    base = finding_read(finding)
    return FindingDetail(
        **base.model_dump(),
        target_name=target_name,
        occurrences=[
            OccurrenceRead(
                assessment_id=occurrence.assessment_id,
                assessment_name=name,
                observed_at=occurrence.observed_at,
                severity=occurrence.severity,
                confidence=occurrence.confidence,
                verification=occurrence.verification,
            )
            for occurrence, name in occurrences
        ],
        events=[FindingEventRead.model_validate(event) for event in events],
    )


def endpoint_read(endpoint: Any) -> EndpointRead:
    return EndpointRead.model_validate(endpoint)


def report_read(report: Report, assessment_name: str | None = None) -> ReportRead:
    return ReportRead(
        id=report.id,
        assessment_id=report.assessment_id,
        assessment_name=assessment_name,
        format=report.format,
        filename=report.filename,
        size_bytes=report.size_bytes,
        created_at=report.created_at,
        download_url=f"/api/v1/reports/{report.id}/download",
    )


def iso_now() -> str:
    return datetime.now(UTC).isoformat()
