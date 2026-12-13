"""Assessment-to-assessment regression intelligence."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.db.models import Assessment, Finding, FindingOccurrence
from sentinelforge.domain import AssessmentStatus, DiffKind, Severity


async def select_baseline(session: AsyncSession, assessment: Assessment) -> Assessment | None:
    if assessment.baseline_id:
        baseline = await session.get(Assessment, assessment.baseline_id)
        if (
            baseline is not None
            and baseline.id != assessment.id
            and baseline.target_id == assessment.target_id
        ):
            return baseline
    stmt = (
        select(Assessment)
        .where(
            Assessment.target_id == assessment.target_id,
            Assessment.id != assessment.id,
            Assessment.status == AssessmentStatus.COMPLETED.value,
            Assessment.started_at.is_not(None),
        )
        .order_by(Assessment.started_at.desc())
        .limit(1)
    )
    if assessment.started_at is not None:
        stmt = stmt.where(Assessment.started_at < assessment.started_at)
    return (await session.execute(stmt)).scalars().first()


async def _assessment_findings(
    session: AsyncSession, assessment_id: str
) -> dict[str, tuple[Finding, FindingOccurrence]]:
    rows = (
        await session.execute(
            select(Finding, FindingOccurrence)
            .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
            .where(FindingOccurrence.assessment_id == assessment_id)
        )
    ).all()
    return {finding.fingerprint: (finding, occurrence) for finding, occurrence in rows}


def _item(
    finding: Finding,
    occurrence: FindingOccurrence | None = None,
    *,
    kind: DiffKind,
    previous: FindingOccurrence | None = None,
) -> dict[str, Any]:
    severity = occurrence.severity if occurrence else finding.severity
    confidence = occurrence.confidence if occurrence else finding.confidence
    verification = occurrence.verification if occurrence else finding.verification
    item: dict[str, Any] = {
        "kind": kind.value,
        "finding_id": finding.id,
        "fingerprint": finding.fingerprint,
        "title": finding.title,
        "severity": severity,
        "confidence": confidence,
        "verification": verification,
        "endpoint": finding.endpoint,
        "status": finding.status,
        "first_seen": finding.first_seen.isoformat(),
        "last_seen": finding.last_seen.isoformat(),
    }
    if previous is not None:
        item["previous_severity"] = previous.severity
        item["previous_confidence"] = previous.confidence
        item["previous_verification"] = previous.verification
    return item


def _sort_key(item: dict[str, Any]) -> tuple[int, str]:
    order = {segment: index for index, segment in enumerate(reversed([s.value for s in Severity]))}
    return (-order.get(item["severity"], 0), item["title"].lower())


async def compute_diff(
    session: AsyncSession, assessment: Assessment, baseline: Assessment | None
) -> dict[str, Any]:
    current = await _assessment_findings(session, assessment.id)
    if baseline is None:
        initial_items = [
            _item(finding, occurrence, kind=DiffKind.NEW)
            for finding, occurrence in current.values()
        ]
        initial_items.sort(key=_sort_key)
        return {
            "mode": "initial",
            "baseline_id": None,
            "baseline_name": None,
            "counts": {
                "new": len(initial_items),
                "resolved": 0,
                "recurring": 0,
                "persisting": 0,
                "changed": 0,
            },
            "new": initial_items,
            "resolved": [],
            "recurring": [],
            "persisting": [],
            "changed": [],
            "severity_delta": _severity_counts(current),
            "note": "No prior completed assessment exists for this target; all findings are initial.",
        }

    previous = await _assessment_findings(session, baseline.id)
    new_items: list[dict[str, Any]] = []
    resolved_items: list[dict[str, Any]] = []
    recurring_items: list[dict[str, Any]] = []
    persisting_items: list[dict[str, Any]] = []
    changed_items: list[dict[str, Any]] = []

    for fingerprint, (finding, occurrence) in current.items():
        prior = previous.get(fingerprint)
        if prior is None:
            known_before_baseline = bool(
                baseline.started_at and finding.first_seen < baseline.started_at
            )
            if known_before_baseline:
                recurring_items.append(_item(finding, occurrence, kind=DiffKind.RECURRING))
            else:
                new_items.append(_item(finding, occurrence, kind=DiffKind.NEW))
            continue
        _, prior_occurrence = prior
        if (
            prior_occurrence.severity != occurrence.severity
            or prior_occurrence.confidence != occurrence.confidence
            or prior_occurrence.verification != occurrence.verification
        ):
            changed_items.append(
                _item(finding, occurrence, kind=DiffKind.CHANGED, previous=prior_occurrence)
            )
        else:
            persisting_items.append(_item(finding, occurrence, kind=DiffKind.PERSISTING))

    for fingerprint, (finding, occurrence) in previous.items():
        if fingerprint not in current:
            resolved_items.append(_item(finding, occurrence, kind=DiffKind.RESOLVED))

    for group in (new_items, resolved_items, recurring_items, persisting_items, changed_items):
        group.sort(key=_sort_key)

    current_counts = _severity_counts(current)
    previous_counts = _severity_counts(previous)
    severity_delta = {
        severity.value: current_counts.get(severity.value, 0)
        - previous_counts.get(severity.value, 0)
        for severity in Severity
    }
    return {
        "mode": "comparison",
        "baseline_id": baseline.id,
        "baseline_name": baseline.name,
        "baseline_finished_at": baseline.finished_at.isoformat() if baseline.finished_at else None,
        "counts": {
            "new": len(new_items),
            "resolved": len(resolved_items),
            "recurring": len(recurring_items),
            "persisting": len(persisting_items),
            "changed": len(changed_items),
        },
        "new": new_items,
        "resolved": resolved_items,
        "recurring": recurring_items,
        "persisting": persisting_items,
        "changed": changed_items,
        "severity_delta": severity_delta,
    }


def _severity_counts(findings: dict[str, tuple[Finding, FindingOccurrence]]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in Severity}
    for _, occurrence in findings.values():
        counts[occurrence.severity] = counts.get(occurrence.severity, 0) + 1
    return counts
