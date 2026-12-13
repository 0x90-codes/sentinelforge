"""Assemble a complete, reproducible report context from persisted data."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelforge.config import VERSION
from sentinelforge.core.redaction import redact_mapping
from sentinelforge.db.models import (
    Assessment,
    AssessmentDiff,
    Endpoint,
    Finding,
    FindingOccurrence,
    PluginRun,
    Target,
)
from sentinelforge.domain import Severity
from sentinelforge.engine.findings import risk_score

REPORT_VERSION = "1.0"

LIMITATIONS = [
    "SentinelForge performs non-destructive, black-box HTTP analysis using GET and HEAD requests only. It does not authenticate, submit forms, exploit findings or test business logic.",
    "Discoverable pages and endpoints are bounded by the configured crawl depth, page count and request budget; routes that require authentication or JavaScript execution are not enumerated.",
    "Findings describe observable response behaviour at assessment time. Platform configuration, WAF behaviour and deployment topology can change the practical impact.",
    "Dependency auditing is limited to manifests that are publicly served and declare exact versions. The bundled advisory subset is intentionally small; enable OSV lookups for broader coverage.",
    "TLS assessment inspects a single negotiated handshake and a legacy-protocol probe; it is not a full cipher-suite enumeration or configuration audit of the host.",
    "Severity expresses likelihood and impact for a typical deployment. Validate each finding against the application's actual threat model before prioritising remediation.",
]


async def build_report_context(
    session: AsyncSession, assessment: Assessment, *, generated_at: datetime | None = None
) -> dict[str, Any]:
    target = await session.get(Target, assessment.target_id)
    if target is None:  # pragma: no cover - referential integrity prevents this
        raise ValueError("assessment target not found")
    findings = list(
        (
            await session.execute(
                select(Finding)
                .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
                .where(FindingOccurrence.assessment_id == assessment.id)
                .order_by(Finding.severity.asc(), Finding.title.asc())
            )
        ).scalars()
    )
    endpoints = list(
        (
            await session.execute(
                select(Endpoint)
                .where(Endpoint.assessment_id == assessment.id)
                .order_by(Endpoint.depth.asc(), Endpoint.url.asc())
            )
        ).scalars()
    )
    runs = list(
        (
            await session.execute(
                select(PluginRun)
                .where(PluginRun.assessment_id == assessment.id)
                .order_by(PluginRun.plugin_id.asc())
            )
        ).scalars()
    )
    diff_row = (
        (
            await session.execute(
                select(AssessmentDiff).where(AssessmentDiff.assessment_id == assessment.id)
            )
        )
        .scalars()
        .first()
    )

    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    findings.sort(
        key=lambda item: (severity_order.get(Severity(item.severity), 9), item.title.lower())
    )

    counts = {severity.value: 0 for severity in Severity}
    verification = {"confirmed": 0, "potential": 0, "informational": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        verification[finding.verification] = verification.get(finding.verification, 0) + 1

    finding_payload = []
    for finding in findings:
        finding_payload.append(
            {
                "id": finding.id,
                "fingerprint": finding.fingerprint,
                "title": finding.title,
                "category": finding.category,
                "plugin_id": finding.plugin_id,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "verification": finding.verification,
                "status": finding.status,
                "endpoint": finding.endpoint,
                "asset": finding.asset,
                "description": finding.description,
                "evidence": redact_mapping(finding.evidence),
                "reproduction": finding.reproduction,
                "remediation": finding.remediation,
                "references": finding.references,
                "first_seen": finding.first_seen.isoformat(),
                "last_seen": finding.last_seen.isoformat(),
                "seen_count": finding.seen_count,
            }
        )

    generated = generated_at or datetime.now(UTC)
    return {
        "report_version": REPORT_VERSION,
        "generated_at": generated.isoformat(),
        "engine": {"name": "SentinelForge", "version": VERSION},
        "assessment": {
            "id": assessment.id,
            "name": assessment.name,
            "status": assessment.status,
            "profile": assessment.profile,
            "created_at": assessment.created_at.isoformat(),
            "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
            "finished_at": assessment.finished_at.isoformat() if assessment.finished_at else None,
            "request_count": assessment.request_count,
            "finding_count": assessment.finding_count,
            "plugins": list(assessment.plugin_ids or []),
            "settings": assessment.settings_snapshot,
        },
        "target": {
            "id": target.id,
            "name": target.name,
            "base_url": target.base_url,
            "host": target.host,
            "kind": target.kind,
            "allowed_hosts": list(target.allowed_hosts or []),
        },
        "authorization": {
            "kind": target.kind,
            "reference": target.authorization_reference,
            "authorized_by": target.authorized_by,
            "authorized_at": target.authorized_at.isoformat() if target.authorized_at else None,
            "note": target.authorization_note,
            "confirmed": target.authorization_confirmed,
        },
        "scope": {
            "base_url": target.base_url,
            "additional_hosts": list(target.allowed_hosts or []),
            "methods": ["GET", "HEAD"],
            "request_count": assessment.request_count,
        },
        "summary": {
            "total": len(findings),
            "by_severity": counts,
            "by_verification": verification,
            "risk_score": risk_score(counts),
            "endpoints": len(endpoints),
            "technologies": (assessment.summary or {}).get("technologies", []),
            "duration_ms": (assessment.summary or {}).get("duration_ms"),
            "pages": (assessment.summary or {}).get("pages"),
        },
        "findings": finding_payload,
        "endpoints": [
            {
                "url": endpoint.url,
                "path": endpoint.path,
                "status_code": endpoint.status_code,
                "content_type": endpoint.content_type,
                "content_length": endpoint.content_length,
                "title": endpoint.title,
                "depth": endpoint.depth,
            }
            for endpoint in endpoints
        ],
        "plugins": [
            {
                "plugin_id": run.plugin_id,
                "version": run.plugin_version,
                "status": run.status,
                "findings": run.findings_count,
                "requests": run.requests_count,
                "duration_ms": run.duration_ms,
                "error": run.error,
                "notes": run.notes,
            }
            for run in runs
        ],
        "regression": diff_row.summary if diff_row else None,
        "limitations": LIMITATIONS,
        "disclaimer": (
            "This report contains the results of an authorized, non-destructive security assessment. "
            "Distribution should be limited to the system owner and engaged parties. Findings are "
            "evidence-backed observations, not proof of exploitability."
        ),
    }
