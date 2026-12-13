"""Finding normalisation, fingerprinting, persistence and lifecycle transitions."""

from __future__ import annotations

import json
from collections.abc import Iterable
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.core.logging import get_logger
from sentinelforge.core.redaction import redact_mapping, sha256_text
from sentinelforge.db.models import (
    Assessment,
    Finding,
    FindingEvent,
    FindingOccurrence,
    Target,
    utcnow,
)
from sentinelforge.domain import EventType, FindingStatus, Severity
from sentinelforge.engine.plugins.base import Observation, TargetView

log = get_logger("findings")

_MAX_EVIDENCE_BYTES = 64 * 1024


def canonical_endpoint(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    scheme = parts.scheme.lower()
    default = (scheme == "https" and parts.port in (None, 443)) or (
        scheme == "http" and parts.port in (None, 80)
    )
    netloc = host if default else f"{host}:{parts.port}"
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return f"{scheme}://{netloc}{path}"


def make_fingerprint(
    plugin_id: str, target_host: str, endpoint: str, key: str, discriminator: str = ""
) -> str:
    canonical = "\n".join(
        (plugin_id, target_host.lower(), canonical_endpoint(endpoint), key, discriminator)
    )
    return sha256_text(canonical)


def _trim_evidence(payload: dict[str, object]) -> dict[str, object]:
    redacted = redact_mapping(payload)
    if not isinstance(redacted, dict):
        return {"value": redacted}
    encoded = json.dumps(redacted, default=str)
    if len(encoded) <= _MAX_EVIDENCE_BYTES:
        return redacted
    # Drop the bulkiest fields first, keeping reproduction-critical metadata.
    trimmed: dict[str, object] = {}
    for key, value in redacted.items():
        candidate = json.dumps(value, default=str)
        if len(candidate) > 8_000:
            trimmed[key] = candidate[:8_000] + "...[truncated]"
        else:
            trimmed[key] = value
    encoded = json.dumps(trimmed, default=str)
    if len(encoded) > _MAX_EVIDENCE_BYTES:
        trimmed["_truncated"] = True
    return trimmed


def normalize_observations(
    observations: Iterable[Observation], *, target: TargetView, plugin_id: str
) -> list[tuple[str, Observation]]:
    """Validate, bound, redact and de-duplicate plugin output for one assessment."""
    normalized: dict[str, Observation] = {}
    for observation in observations:
        observation.metadata = {**observation.metadata, "plugin_id": plugin_id}
        fingerprint = make_fingerprint(
            plugin_id,
            target.host,
            observation.endpoint,
            observation.key,
            observation.dedupe_discriminator,
        )
        if fingerprint in normalized:
            continue
        observation.evidence = _trim_evidence(observation.evidence)
        normalized[fingerprint] = observation
    return list(normalized.items())


async def upsert_findings(
    session: AsyncSession,
    assessment: Assessment,
    target: Target,
    items: list[tuple[str, Observation]],
) -> list[Finding]:
    if not items:
        return []
    fingerprints = [fingerprint for fingerprint, _ in items]
    existing: dict[str, Finding] = {}
    for start in range(0, len(fingerprints), 400):
        chunk = fingerprints[start : start + 400]
        rows = (
            await session.execute(select(Finding).where(Finding.fingerprint.in_(chunk)))
        ).scalars()
        for row in rows:
            existing[row.fingerprint] = row

    now = utcnow()
    touched: list[Finding] = []
    for fingerprint, observation in items:
        finding = existing.get(fingerprint)
        evidence = _trim_evidence(observation.evidence)
        if finding is None:
            finding = Finding(
                fingerprint=fingerprint,
                target_id=target.id,
                plugin_id=observation.metadata.get("plugin_id", ""),
                title=observation.title[:300],
                category=observation.category,
                description=observation.description,
                severity=Severity(observation.severity).value,
                confidence=observation.confidence.value,
                verification=observation.verification.value,
                asset=target.host,
                endpoint=observation.endpoint[:2048],
                evidence=evidence,
                reproduction=observation.reproduction,
                remediation=observation.remediation,
                references=observation.references,
                status=FindingStatus.OPEN.value,
                first_seen=now,
                last_seen=now,
                seen_count=1,
                last_assessment_id=assessment.id,
                metadata_json=observation.metadata,
            )
            session.add(finding)
            await session.flush()
            session.add(
                FindingEvent(
                    finding_id=finding.id,
                    assessment_id=assessment.id,
                    event_type=EventType.CREATED.value,
                    detail={"severity": finding.severity, "verification": finding.verification},
                )
            )
        else:
            previous_status = finding.status
            reopened = previous_status == FindingStatus.RESOLVED.value
            if finding.severity != observation.severity.value:
                session.add(
                    FindingEvent(
                        finding_id=finding.id,
                        assessment_id=assessment.id,
                        event_type=EventType.SEVERITY_CHANGED.value,
                        detail={"from": finding.severity, "to": observation.severity.value},
                    )
                )
            if finding.confidence != observation.confidence.value:
                session.add(
                    FindingEvent(
                        finding_id=finding.id,
                        assessment_id=assessment.id,
                        event_type=EventType.CONFIDENCE_CHANGED.value,
                        detail={"from": finding.confidence, "to": observation.confidence.value},
                    )
                )
            if reopened:
                session.add(
                    FindingEvent(
                        finding_id=finding.id,
                        assessment_id=assessment.id,
                        event_type=EventType.REOPENED.value,
                        detail={"previous_status": previous_status},
                    )
                )
                finding.status = FindingStatus.OPEN.value
                finding.resolved_at = None
            finding.title = observation.title[:300]
            finding.category = observation.category
            finding.description = observation.description
            finding.severity = observation.severity.value
            finding.confidence = observation.confidence.value
            finding.verification = observation.verification.value
            finding.asset = target.host
            finding.endpoint = observation.endpoint[:2048]
            finding.evidence = evidence
            finding.reproduction = observation.reproduction
            finding.remediation = observation.remediation
            finding.references = observation.references
            finding.last_seen = now
            finding.seen_count += 1
            finding.last_assessment_id = assessment.id
            finding.metadata_json = observation.metadata
        session.add(
            FindingOccurrence(
                finding_id=finding.id,
                assessment_id=assessment.id,
                observed_at=now,
                severity=observation.severity.value,
                confidence=observation.confidence.value,
                verification=observation.verification.value,
                evidence=evidence,
            )
        )
        touched.append(finding)
    await session.flush()
    return touched


async def resolve_missing_findings(
    session: AsyncSession, assessment: Assessment, target_id: str, observed: set[str]
) -> list[Finding]:
    """Mark findings that were previously open but absent from this assessment as resolved."""
    rows = (
        await session.execute(
            select(Finding).where(
                Finding.target_id == target_id,
                Finding.status.notin_(
                    [FindingStatus.FALSE_POSITIVE.value, FindingStatus.RESOLVED.value]
                ),
                Finding.last_assessment_id.is_not(None),
            )
        )
    ).scalars()
    resolved: list[Finding] = []
    now = utcnow()
    for finding in rows:
        if finding.fingerprint in observed or finding.last_assessment_id == assessment.id:
            continue
        previous = finding.status
        finding.status = FindingStatus.RESOLVED.value
        finding.resolved_at = now
        session.add(
            FindingEvent(
                finding_id=finding.id,
                assessment_id=assessment.id,
                event_type=EventType.RESOLVED.value,
                detail={"previous_status": previous, "reason": "not observed in assessment"},
            )
        )
        resolved.append(finding)
    await session.flush()
    return resolved


async def set_finding_status(
    session: AsyncSession,
    finding: Finding,
    status: FindingStatus,
    *,
    note: str | None = None,
    actor: str = "local-operator",
) -> Finding:
    previous = finding.status
    if previous == status.value and note == finding.status_note:
        return finding
    finding.status = status.value
    finding.status_note = note
    if status is FindingStatus.RESOLVED:
        finding.resolved_at = finding.resolved_at or utcnow()
    elif status is not FindingStatus.RESOLVED:
        finding.resolved_at = None
    session.add(
        FindingEvent(
            finding_id=finding.id,
            assessment_id=None,
            event_type=EventType.STATUS_CHANGED.value,
            detail={"from": previous, "to": status.value, "note": note, "actor": actor},
        )
    )
    await session.flush()
    return finding


def risk_score(counts: dict[str, int]) -> int:
    """A bounded 0-100 posture score used by the dashboard (higher is worse)."""
    weighted = (
        counts.get(Severity.CRITICAL.value, 0) * 10
        + counts.get(Severity.HIGH.value, 0) * 5
        + counts.get(Severity.MEDIUM.value, 0) * 2
        + counts.get(Severity.LOW.value, 0)
    )
    return min(100, weighted)


def summarise_findings(findings: Iterable[Finding]) -> dict[str, object]:
    counts = {severity.value: 0 for severity in Severity}
    verification = {"confirmed": 0, "potential": 0, "informational": 0}
    statuses: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        verification[finding.verification] = verification.get(finding.verification, 0) + 1
        statuses[finding.status] = statuses.get(finding.status, 0) + 1
    return {
        "total": sum(counts.values()),
        "by_severity": counts,
        "by_verification": verification,
        "by_status": statuses,
        "risk_score": risk_score(counts),
    }
