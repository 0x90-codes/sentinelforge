"""Assessment regression diffing: new, resolved, persisting, changed, recurring."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sentinelforge.db.models import Assessment, Finding, FindingOccurrence, Target
from sentinelforge.db.session import session_scope
from sentinelforge.domain import (
    AssessmentStatus,
    Confidence,
    Severity,
    Verification,
)
from sentinelforge.engine.findings import upsert_findings
from sentinelforge.engine.plugins.base import Observation
from sentinelforge.engine.regression import compute_diff, select_baseline


def observation(key: str, severity: Severity, confidence: Confidence = Confidence.HIGH) -> Observation:
    return Observation(
        key=key,
        title=f"Finding {key}",
        category="test",
        severity=severity,
        confidence=confidence,
        verification=Verification.CONFIRMED,
        description=f"Description for {key}.",
        endpoint="http://127.0.0.1:8080/",
        evidence={"key": key},
        reproduction="curl -i http://127.0.0.1:8080/",
        remediation="remediate",
    )


async def seed_target() -> str:
    async with session_scope() as session:
        target = Target(name="regression-target", base_url="http://127.0.0.1:8080/",
                        host="127.0.0.1", kind="local")
        session.add(target)
        await session.flush()
        return target.id


async def seed_assessment(
    target_id: str, name: str, started: datetime, findings: list[tuple[str, Severity]]
) -> str:
    async with session_scope() as session:
        assessment = Assessment(
            target_id=target_id,
            name=name,
            status=AssessmentStatus.COMPLETED.value,
            plugin_ids=["unit_plugin"],
            summary={},
            started_at=started,
            finished_at=started + timedelta(minutes=1),
        )
        session.add(assessment)
        await session.flush()
        target = await session.get(Target, target_id)
        items = [
            (f"fp-{key}", observation(key, severity))
            for key, severity in findings
        ]
        await upsert_findings(session, assessment, target, items)
        return assessment.id


@pytest.mark.usefixtures("database")
async def test_initial_diff_lists_every_finding_as_new() -> None:
    target_id = await seed_target()
    started = datetime.now(UTC) - timedelta(hours=3)
    assessment_id = await seed_assessment(
        target_id,
        "baseline",
        started,
        [("key-a", Severity.HIGH), ("key-b", Severity.LOW)],
    )
    async with session_scope() as session:
        assessment = await session.get(Assessment, assessment_id)
        diff = await compute_diff(session, assessment, None)
    assert diff["mode"] == "initial"
    assert diff["counts"]["new"] == 2
    assert diff["counts"]["resolved"] == 0
    assert {item["title"] for item in diff["new"]} == {"Finding key-a", "Finding key-b"}


@pytest.mark.usefixtures("database")
async def test_comparison_classifies_changes() -> None:
    target_id = await seed_target()
    base_time = datetime.now(UTC) - timedelta(hours=4)
    baseline_id = await seed_assessment(
        target_id,
        "baseline",
        base_time,
        [("key-a", Severity.HIGH), ("key-b", Severity.MEDIUM)],
    )
    current_time = datetime.now(UTC) - timedelta(hours=1)
    current_id = await seed_assessment(
        target_id,
        "current",
        current_time,
        [("key-b", Severity.LOW), ("key-c", Severity.CRITICAL)],
    )

    # A previously-known finding that was absent from the baseline but reappears now.
    async with session_scope() as session:
        recurring = Finding(
            fingerprint="fp-recurring",
            target_id=target_id,
            plugin_id="unit_plugin",
            title="Finding recurring",
            category="test",
            description="Known historical finding.",
            severity=Severity.MEDIUM.value,
            confidence=Confidence.HIGH.value,
            verification=Verification.CONFIRMED.value,
            asset="127.0.0.1",
            endpoint="http://127.0.0.1:8080/",
            evidence={},
            reproduction="curl -i http://127.0.0.1:8080/",
            remediation="remediate",
            first_seen=base_time - timedelta(days=10),
            last_seen=current_time,
            last_assessment_id=current_id,
        )
        session.add(recurring)
        await session.flush()
        session.add(
            FindingOccurrence(
                finding_id=recurring.id,
                assessment_id=current_id,
                observed_at=current_time,
                severity=Severity.MEDIUM.value,
                confidence=Confidence.HIGH.value,
                verification=Verification.CONFIRMED.value,
                evidence={},
            )
        )

    async with session_scope() as session:
        current = await session.get(Assessment, current_id)
        baseline = await session.get(Assessment, baseline_id)
        assert await select_baseline(session, current) == baseline
        diff = await compute_diff(session, current, baseline)

    assert diff["mode"] == "comparison"
    assert diff["baseline_id"] == baseline_id
    assert diff["counts"] == {
        "new": 1,
        "resolved": 1,
        "recurring": 1,
        "persisting": 0,
        "changed": 1,
    }
    assert [item["title"] for item in diff["new"]] == ["Finding key-c"]
    assert [item["title"] for item in diff["resolved"]] == ["Finding key-a"]
    assert [item["title"] for item in diff["recurring"]] == ["Finding recurring"]
    changed = diff["changed"][0]
    assert changed["title"] == "Finding key-b"
    assert changed["previous_severity"] == "medium"
    assert changed["severity"] == "low"
    assert diff["severity_delta"]["critical"] == 1


@pytest.mark.usefixtures("database")
async def test_identical_runs_are_persisting_only() -> None:
    target_id = await seed_target()
    baseline_id = await seed_assessment(
        target_id, "baseline", datetime.now(UTC) - timedelta(hours=2),
        [("key-a", Severity.MEDIUM)]
    )
    current_id = await seed_assessment(
        target_id, "current", datetime.now(UTC) - timedelta(hours=1),
        [("key-a", Severity.MEDIUM)]
    )
    async with session_scope() as session:
        diff = await compute_diff(
            session,
            await session.get(Assessment, current_id),
            await session.get(Assessment, baseline_id),
        )
    assert diff["counts"]["persisting"] == 1
    assert diff["counts"]["changed"] == 0
    assert diff["counts"]["new"] == 0


@pytest.mark.usefixtures("database")
async def test_select_baseline_ignores_later_and_incomplete_assessments() -> None:
    target_id = await seed_target()
    now = datetime.now(UTC)
    await seed_assessment(target_id, "earlier", now - timedelta(hours=3), [])
    await seed_assessment(target_id, "later", now - timedelta(hours=1), [])
    async with session_scope() as session:
        current = Assessment(
            target_id=target_id,
            name="current",
            status=AssessmentStatus.RUNNING.value,
            plugin_ids=[],
            summary={},
            started_at=now,
        )
        session.add(current)
        await session.flush()
        baseline = await select_baseline(session, current)
    assert baseline is not None
    assert baseline.name == "later"
