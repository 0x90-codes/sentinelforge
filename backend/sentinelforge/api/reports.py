"""Report generation, listing and download."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.api.deps import record_audit, report_read
from sentinelforge.core.errors import ConflictError, NotFoundError, ValidationError
from sentinelforge.db.models import Assessment, Report
from sentinelforge.db.session import get_session
from sentinelforge.domain import AssessmentStatus
from sentinelforge.reporting.context import build_report_context
from sentinelforge.reporting.generator import (
    build_report_rows,
    media_type,
    normalize_format,
    write_report,
)
from sentinelforge.schemas.common import Page
from sentinelforge.schemas.report import ReportCreate, ReportRead

router = APIRouter(prefix="/reports", tags=["reports"])
Session = Annotated[AsyncSession, Depends(get_session)]


@router.post("", response_model=list[ReportRead], status_code=201)
async def generate_reports(
    payload: ReportCreate, request: Request, session: Session
) -> list[ReportRead]:
    assessment = await session.get(Assessment, payload.assessment_id)
    if assessment is None:
        raise NotFoundError("assessment not found")
    if assessment.status != AssessmentStatus.COMPLETED.value:
        raise ConflictError("reports can only be generated for completed assessments")
    formats: list[str] = []
    for fmt in payload.formats:
        normalized = normalize_format(fmt)
        if normalized not in formats:
            formats.append(normalized)
    if not formats:
        raise ValidationError("at least one report format is required")

    context = await build_report_context(session, assessment)
    directory = request.app.state.settings.reports_dir
    generated: list[tuple[str, str, int]] = []
    for report_format in formats:
        filename, size = write_report(context, report_format, directory)
        generated.append((report_format, filename, size))
    rows = build_report_rows(assessment.id, generated)
    session.add_all(rows)
    await record_audit(
        session,
        request,
        "report.generated",
        "assessment",
        assessment.id,
        {"formats": formats, "files": [filename for _, filename, _ in generated]},
    )
    await session.commit()
    return [report_read(row, assessment.name) for row in rows]


@router.get("", response_model=Page[ReportRead])
async def list_reports(
    session: Session,
    assessment_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> Page[ReportRead]:
    stmt = select(Report, Assessment.name).join(Assessment, Assessment.id == Report.assessment_id)
    count_stmt = select(func.count(Report.id))
    if assessment_id:
        stmt = stmt.where(Report.assessment_id == assessment_id)
        count_stmt = count_stmt.where(Report.assessment_id == assessment_id)
    total = int((await session.execute(count_stmt)).scalar_one())
    rows = (
        await session.execute(stmt.order_by(Report.created_at.desc()).limit(limit).offset(offset))
    ).all()
    return Page(
        items=[report_read(report, name) for report, name in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{report_id}/download")
async def download_report(report_id: str, request: Request, session: Session) -> FileResponse:
    report = await session.get(Report, report_id)
    if report is None:
        raise NotFoundError("report not found")
    directory = request.app.state.settings.reports_dir.resolve()
    filename = Path(report.filename).name
    path = (directory / filename).resolve()
    if path.parent != directory or not path.is_file():
        raise NotFoundError("report file is no longer available")
    return FileResponse(
        path,
        media_type=media_type(report.format),
        filename=filename,
    )
