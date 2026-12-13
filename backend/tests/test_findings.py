"""Fingerprinting, redaction, persistence and finding lifecycle."""

from __future__ import annotations

import pytest
from sentinelforge.db.models import (
    Assessment,
    Finding,
    FindingEvent,
    FindingOccurrence,
    Target,
    utcnow,
)
from sentinelforge.db.session import session_scope
from sentinelforge.domain import (
    AssessmentStatus,
    Confidence,
    EventType,
    FindingStatus,
    Severity,
    Verification,
)
from sentinelforge.engine.findings import (
    canonical_endpoint,
    make_fingerprint,
    normalize_observations,
    resolve_missing_findings,
    set_finding_status,
    summarise_findings,
    upsert_findings,
)
from sentinelforge.engine.plugins.base import Observation, TargetView
from sqlalchemy import select


def observation(
    *,
    key: str = "test.finding",
    endpoint: str = "http://127.0.0.1:8080/",
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    evidence: dict[str, object] | None = None,
) -> Observation:
    return Observation(
        key=key,
        title="Test finding",
        category="test",
        severity=severity,
        confidence=confidence,
        verification=Verification.CONFIRMED,
        description="A deterministic test observation.",
        endpoint=endpoint,
        evidence=evidence or {"header": "value"},
        reproduction="curl -i http://127.0.0.1:8080/",
        remediation="Fix it.",
    )


def view(host: str = "127.0.0.1") -> TargetView:
    return TargetView(
        id="target",
        name="lab",
        base_url=f"http://{host}:8080/",
        host=host,
        kind="local",
    )


def test_canonical_endpoint_ignores_case_trailing_slash_and_query() -> None:
    assert canonical_endpoint("HTTP://Example.COM:80/admin/?q=1") == "http://example.com/admin"
    assert canonical_endpoint("https://example.com") == "https://example.com/"


def test_fingerprint_is_stable_and_discriminator_sensitive() -> None:
    a = make_fingerprint("plugin", "Example.com", "http://example.com/a/", "key", "")
    b = make_fingerprint("plugin", "example.COM", "http://example.com/a", "key", "")
    c = make_fingerprint("plugin", "example.com", "http://example.com/a", "key", "other")
    assert a == b
    assert a != c
    assert len(a) == 64


def test_normalize_observations_deduplicates_and_sets_plugin_id() -> None:
    items = normalize_observations(
        [observation(), observation(), observation(endpoint="http://127.0.0.1:8080/other")],
        target=view(),
        plugin_id="unit_plugin",
    )
    assert len(items) == 2
    assert all(item.metadata["plugin_id"] == "unit_plugin" for _, item in items)


def test_normalize_observations_redacts_evidence() -> None:
    (_, item), = normalize_observations(
        [
            observation(
                evidence={
                    "authorization": "Bearer supersecrettokenvalue",
                    "note": "password=hunter2hunter2",
                    "safe": "hello",
                }
            )
        ],
        target=view(),
        plugin_id="unit_plugin",
    )
    assert item.evidence["authorization"] == "[REDACTED]"
    assert "hunter2hunter2" not in str(item.evidence["note"])
    assert item.evidence["safe"] == "hello"


def test_normalize_observations_bounds_evidence_size() -> None:
    (_, item), = normalize_observations(
        [observation(evidence={"blob": "x" * 200_000})], target=view(), plugin_id="unit_plugin"
    )
    assert len(str(item.evidence)) < 70_000


def test_invalid_observation_contracts_are_rejected() -> None:
    with pytest.raises(ValueError):
        Observation(
            key="Invalid Key",
            title="t",
            category="c",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            verification=Verification.POTENTIAL,
            description="d",
            endpoint="http://127.0.0.1/",
            evidence={},
            reproduction="r",
            remediation="m",
        )
    with pytest.raises(ValueError):
        observation(endpoint="not-a-url")


async def _make_target(name: str) -> str:
    async with session_scope() as session:
        target = Target(
            name=name, base_url="http://127.0.0.1:8080/", host="127.0.0.1", kind="local"
        )
        session.add(target)
        await session.flush()
        return target.id


async def _add_assessment(target_id: str, name: str) -> str:
    async with session_scope() as session:
        assessment = Assessment(
            target_id=target_id,
            name=name,
            status=AssessmentStatus.COMPLETED.value,
            plugin_ids=["unit_plugin"],
            summary={},
        )
        session.add(assessment)
        await session.flush()
        return assessment.id


@pytest.mark.usefixtures("database")
async def test_finding_lifecycle_new_changed_resolved_reopened() -> None:
    target_id = await _make_target("lifecycle-target")
    a1 = await _add_assessment(target_id, "run-1")
    x = ("x-fingerprint", observation(key="test.finding"))

    async with session_scope() as session:
        assessment = await session.get(Assessment, a1)
        target = await session.get(Target, target_id)
        await upsert_findings(session, assessment, target, [x])
        await resolve_missing_findings(session, assessment, target_id, {x[0]})

    async with session_scope() as session:
        finding = (
            await session.execute(select(Finding).where(Finding.fingerprint == x[0]))
        ).scalar_one()
        assert finding.status == FindingStatus.OPEN.value
        assert finding.seen_count == 1
        assert finding.resolved_at is None
        assert (
            await session.execute(
                select(FindingEvent).where(FindingEvent.finding_id == finding.id)
            )
        ).scalars().all()[0].event_type == EventType.CREATED.value

    # Second assessment: severity drops, a second finding appears.
    a2 = await _add_assessment(target_id, "run-2")
    x2 = ("x-fingerprint", observation(key="test.finding", severity=Severity.LOW))
    y = ("y-fingerprint", observation(key="test.other", endpoint="http://127.0.0.1:8080/b"))
    async with session_scope() as session:
        assessment = await session.get(Assessment, a2)
        target = await session.get(Target, target_id)
        await upsert_findings(session, assessment, target, [x2, y])
        await resolve_missing_findings(session, assessment, target_id, {x2[0], y[0]})

    async with session_scope() as session:
        finding = (
            await session.execute(select(Finding).where(Finding.fingerprint == x[0]))
        ).scalar_one()
        assert finding.severity == Severity.LOW.value
        assert finding.seen_count == 2
        events = list(
            (
                await session.execute(
                    select(FindingEvent)
                    .where(FindingEvent.finding_id == finding.id)
                    .order_by(FindingEvent.created_at.asc())
                )
            ).scalars()
        )
        assert any(event.event_type == EventType.SEVERITY_CHANGED.value for event in events)

    # Third assessment: X disappears and must auto-resolve.
    a3 = await _add_assessment(target_id, "run-3")
    async with session_scope() as session:
        assessment = await session.get(Assessment, a3)
        target = await session.get(Target, target_id)
        await upsert_findings(session, assessment, target, [y])
        await resolve_missing_findings(session, assessment, target_id, {y[0]})

    async with session_scope() as session:
        finding = (
            await session.execute(select(Finding).where(Finding.fingerprint == x[0]))
        ).scalar_one()
        assert finding.status == FindingStatus.RESOLVED.value
        assert finding.resolved_at is not None

    # Fourth assessment: X returns -> reopened, occurrence history preserved.
    a4 = await _add_assessment(target_id, "run-4")
    async with session_scope() as session:
        assessment = await session.get(Assessment, a4)
        target = await session.get(Target, target_id)
        await upsert_findings(session, assessment, target, [x])
        await resolve_missing_findings(session, assessment, target_id, {x[0]})

    async with session_scope() as session:
        finding = (
            await session.execute(select(Finding).where(Finding.fingerprint == x[0]))
        ).scalar_one()
        assert finding.status == FindingStatus.OPEN.value
        assert finding.resolved_at is None
        assert finding.seen_count == 3
        occurrences = list(
            (
                await session.execute(
                    select(FindingOccurrence).where(FindingOccurrence.finding_id == finding.id)
                )
            ).scalars()
        )
        assert len(occurrences) == 3
        events = list(
            (
                await session.execute(
                    select(FindingEvent).where(FindingEvent.finding_id == finding.id)
                )
            ).scalars()
        )
        assert any(event.event_type == EventType.REOPENED.value for event in events)


@pytest.mark.usefixtures("database")
async def test_false_positive_is_not_auto_resolved() -> None:
    target_id = await _make_target("triage-target")
    a1 = await _add_assessment(target_id, "triage-1")
    x = ("x-fingerprint", observation())
    async with session_scope() as session:
        assessment = await session.get(Assessment, a1)
        target = await session.get(Target, target_id)
        await upsert_findings(session, assessment, target, [x])
        finding = (
            await session.execute(select(Finding).where(Finding.fingerprint == x[0]))
        ).scalar_one()
        await set_finding_status(
            session, finding, FindingStatus.FALSE_POSITIVE, note="not exploitable here"
        )

    a2 = await _add_assessment(target_id, "triage-2")
    async with session_scope() as session:
        assessment = await session.get(Assessment, a2)
        await resolve_missing_findings(session, assessment, target_id, set())
        finding = (
            await session.execute(select(Finding).where(Finding.fingerprint == x[0]))
        ).scalar_one()
        assert finding.status == FindingStatus.FALSE_POSITIVE.value
        assert finding.status_note == "not exploitable here"


def test_risk_score_and_summary() -> None:
    counts = {"critical": 2, "high": 1, "medium": 0, "low": 3, "info": 5}
    assert summarise_findings([])["total"] == 0

    from sentinelforge.engine.findings import risk_score

    assert risk_score(counts) == 28
    assert risk_score({"critical": 50}) == 100
    assert risk_score({}) == 0


def test_utcnow_is_timezone_aware() -> None:
    assert utcnow().tzinfo is not None
