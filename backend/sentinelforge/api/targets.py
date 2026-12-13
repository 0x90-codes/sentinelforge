"""Target inventory endpoints and authorization enforcement."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.api.deps import record_audit, target_read
from sentinelforge.core.errors import ConflictError, NotFoundError, ValidationError
from sentinelforge.core.targets import (
    infer_kind,
    parse_base_url,
    validate_allowed_hosts,
    validate_authorization,
    validate_kind,
)
from sentinelforge.db.models import Assessment, Finding, Target, utcnow
from sentinelforge.db.session import get_session
from sentinelforge.domain import FindingStatus, TargetKind
from sentinelforge.schemas.common import Message, Page
from sentinelforge.schemas.target import TargetCreate, TargetRead, TargetUpdate

router = APIRouter(prefix="/targets", tags=["targets"])
Session = Annotated[AsyncSession, Depends(get_session)]


async def _counts(session: AsyncSession) -> tuple[dict[str, int], dict[str, int]]:
    assessments = dict(
        (
            await session.execute(
                select(Assessment.target_id, func.count(Assessment.id)).group_by(
                    Assessment.target_id
                )
            )
        ).all()
    )
    findings = dict(
        (
            await session.execute(
                select(Finding.target_id, func.count(Finding.id))
                .where(
                    Finding.status.notin_(
                        [FindingStatus.RESOLVED.value, FindingStatus.FALSE_POSITIVE.value]
                    )
                )
                .group_by(Finding.target_id)
            )
        ).all()
    )
    return assessments, findings


@router.get("", response_model=Page[TargetRead])
async def list_targets(
    session: Session,
    q: str | None = Query(default=None, max_length=100),
    active_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> Page[TargetRead]:
    stmt = select(Target)
    count_stmt = select(func.count(Target.id))
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(Target.name.ilike(pattern) | Target.base_url.ilike(pattern))
        count_stmt = count_stmt.where(Target.name.ilike(pattern) | Target.base_url.ilike(pattern))
    if active_only:
        stmt = stmt.where(Target.is_active.is_(True))
        count_stmt = count_stmt.where(Target.is_active.is_(True))
    total = int((await session.execute(count_stmt)).scalar_one())
    rows = (
        await session.execute(stmt.order_by(Target.created_at.desc()).limit(limit).offset(offset))
    ).scalars()
    assessment_counts, finding_counts = await _counts(session)
    items = [
        target_read(
            target,
            assessment_count=assessment_counts.get(target.id, 0),
            open_findings=finding_counts.get(target.id, 0),
        )
        for target in rows
    ]
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=TargetRead, status_code=201)
async def create_target(payload: TargetCreate, request: Request, session: Session) -> TargetRead:
    parsed = parse_base_url(payload.base_url)
    kind = TargetKind(payload.kind) if payload.kind else infer_kind(parsed.host)
    validate_kind(kind, parsed.host)
    validate_authorization(kind, payload.authorization_reference, payload.authorization_confirmed)
    if payload.allow_insecure_tls and kind is TargetKind.EXTERNAL:
        raise ValidationError("external targets must use a valid TLS certificate")
    allowed_hosts = validate_allowed_hosts(payload.allowed_hosts)

    existing = (
        (await session.execute(select(Target).where(Target.name == payload.name))).scalars().first()
    )
    if existing is not None:
        raise ConflictError(f"a target named '{payload.name}' already exists")

    target = Target(
        name=payload.name,
        base_url=parsed.base_url,
        host=parsed.host,
        kind=kind.value,
        allowed_hosts=allowed_hosts,
        authorization_reference=payload.authorization_reference,
        authorized_by=payload.authorized_by,
        authorization_note=payload.authorization_note,
        authorization_confirmed=payload.authorization_confirmed,
        authorized_at=utcnow() if payload.authorization_confirmed else None,
        allow_insecure_tls=payload.allow_insecure_tls and kind is not TargetKind.EXTERNAL,
        is_active=payload.is_active,
    )
    session.add(target)
    await record_audit(
        session,
        request,
        "target.created",
        "target",
        target.id,
        {
            "name": target.name,
            "host": parsed.host,
            "kind": kind.value,
            "authorization_reference": target.authorization_reference,
            "authorized": target.authorization_confirmed,
        },
    )
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError("a target with that name already exists") from exc
    await session.refresh(target)
    return target_read(target)


@router.get("/{target_id}", response_model=TargetRead)
async def get_target(target_id: str, session: Session) -> TargetRead:
    target = await session.get(Target, target_id)
    if target is None:
        raise NotFoundError("target not found")
    assessment_counts, finding_counts = await _counts(session)
    return target_read(
        target,
        assessment_count=assessment_counts.get(target.id, 0),
        open_findings=finding_counts.get(target.id, 0),
    )


@router.patch("/{target_id}", response_model=TargetRead)
async def update_target(
    target_id: str, payload: TargetUpdate, request: Request, session: Session
) -> TargetRead:
    target = await session.get(Target, target_id)
    if target is None:
        raise NotFoundError("target not found")
    changes = payload.model_dump(exclude_unset=True)

    if "name" in changes and changes["name"] != target.name:
        duplicate = (
            (await session.execute(select(Target).where(Target.name == changes["name"])))
            .scalars()
            .first()
        )
        if duplicate is not None:
            raise ConflictError(f"a target named '{changes['name']}' already exists")
        target.name = changes["name"]
    if "allowed_hosts" in changes:
        target.allowed_hosts = validate_allowed_hosts(changes["allowed_hosts"] or [])

    prospective_confirmed = changes.get("authorization_confirmed", target.authorization_confirmed)
    prospective_reference = changes.get("authorization_reference", target.authorization_reference)
    validate_authorization(TargetKind(target.kind), prospective_reference, prospective_confirmed)
    if changes.get("allow_insecure_tls") and target.kind == TargetKind.EXTERNAL.value:
        raise ValidationError("external targets must use a valid TLS certificate")
    if changes.get("authorization_confirmed") and not target.authorization_confirmed:
        target.authorized_at = utcnow()

    for field in (
        "authorization_reference",
        "authorized_by",
        "authorization_note",
        "authorization_confirmed",
        "allow_insecure_tls",
        "is_active",
    ):
        if field in changes:
            setattr(target, field, changes[field])
    target.updated_at = utcnow()
    await record_audit(
        session,
        request,
        "target.updated",
        "target",
        target.id,
        {"fields": sorted(changes.keys())},
    )
    await session.commit()
    await session.refresh(target)
    assessment_counts, finding_counts = await _counts(session)
    return target_read(
        target,
        assessment_count=assessment_counts.get(target.id, 0),
        open_findings=finding_counts.get(target.id, 0),
    )


@router.delete("/{target_id}", response_model=Message)
async def delete_target(target_id: str, request: Request, session: Session) -> Message:
    target = await session.get(Target, target_id)
    if target is None:
        raise NotFoundError("target not found")
    count = int(
        (
            await session.execute(
                select(func.count(Assessment.id)).where(Assessment.target_id == target_id)
            )
        ).scalar_one()
    )
    if count:
        raise ConflictError(
            "target has assessment history and cannot be deleted; disable it instead "
            "to preserve regression data"
        )
    await record_audit(
        session, request, "target.deleted", "target", target.id, {"name": target.name}
    )
    await session.delete(target)
    await session.commit()
    return Message(message="target deleted")
