"""JSON/Markdown/HTML report rendering, persistence and download safety."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from httpx import AsyncClient
from sentinelforge.core.errors import ValidationError
from sentinelforge.db.models import Assessment, Report, Target
from sentinelforge.db.session import session_scope
from sentinelforge.domain import AssessmentStatus, Confidence, Severity, Verification
from sentinelforge.engine.findings import upsert_findings
from sentinelforge.engine.plugins.base import Observation
from sentinelforge.reporting.context import build_report_context
from sentinelforge.reporting.generator import (
    filename_for,
    media_type,
    normalize_format,
    render_report,
    write_report,
)


def observation(title: str = "Reflected <script>alert(1)</script>", severity: Severity = Severity.HIGH):
    return Observation(
        key="report.finding",
        title=title,
        category="test",
        severity=severity,
        confidence=Confidence.HIGH,
        verification=Verification.CONFIRMED,
        description="Description with <script>alert('x')</script> payload.",
        endpoint="http://127.0.0.1:8080/search",
        evidence={"marker": "<img src=x onerror=alert(1)>", "authorization": "Bearer token123"},
        reproduction="curl -i 'http://127.0.0.1:8080/search?q=<script>'",
        remediation="Escape output and apply a CSP.",
        references=["https://owasp.org/www-community/attacks/xss/"],
    )


async def seed_completed_assessment(target_name: str = "report-target") -> tuple[str, str]:
    async with session_scope() as session:
        target = Target(
            name=target_name,
            base_url="http://127.0.0.1:8080/",
            host="127.0.0.1",
            kind="local",
        )
        session.add(target)
        await session.flush()
        assessment = Assessment(
            target_id=target.id,
            name="Report assessment",
            status=AssessmentStatus.COMPLETED.value,
            plugin_ids=["unit_plugin"],
            summary={"technologies": ["Uvicorn"], "pages": 3, "duration_ms": 12.5},
            request_count=9,
            finding_count=1,
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
        )
        session.add(assessment)
        await session.flush()
        await upsert_findings(
            session,
            assessment,
            target,
            [("fp-report", observation())],
        )
        return target.id, assessment.id


@pytest.mark.usefixtures("database")
async def test_report_context_contains_all_sections() -> None:
    _, assessment_id = await seed_completed_assessment()
    async with session_scope() as session:
        assessment = await session.get(Assessment, assessment_id)
        context = await build_report_context(session, assessment)
    assert context["report_version"] == "1.0"
    assert context["target"]["name"] == "report-target"
    assert context["summary"]["total"] == 1
    assert context["summary"]["by_severity"]["high"] == 1
    assert context["findings"][0]["title"].startswith("Reflected")
    assert context["authorization"]["confirmed"] is False
    assert context["limitations"]
    assert context["findings"][0]["evidence"]["authorization"] == "[REDACTED]"


@pytest.mark.usefixtures("database")
async def test_all_formats_render_and_are_escaped() -> None:
    _, assessment_id = await seed_completed_assessment()
    async with session_scope() as session:
        context = await build_report_context(session, await session.get(Assessment, assessment_id))

    markdown = render_report(context, "md")
    assert "# SentinelForge Security Assessment" in markdown
    assert "Reflected" in markdown
    assert "Executive summary" in markdown

    html = render_report(context, "html")
    assert "<!DOCTYPE html>" in html
    assert "Reflected" in html
    # The malicious title must be escaped, not executed.
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "token123" not in html

    payload = json.loads(render_report(context, "json"))
    assert payload["summary"]["total"] == 1
    assert payload["findings"][0]["severity"] == "high"


def test_format_helpers() -> None:
    assert normalize_format("MD") == "markdown"
    assert normalize_format("htm") == "html"
    with pytest.raises(ValidationError):
        normalize_format("pdf")
    assert media_type("markdown").startswith("text/markdown")
    assert filename_for(
        {"target": {"name": "My Target!!"}, "assessment": {"id": "abcdef123456"}}, "json"
    ).startswith("sentinelforge-my-target-abcdef12-")


def test_write_report_creates_files(tmp_path) -> None:
    context = {
        "report_version": "1.0",
        "generated_at": "now",
        "engine": {"name": "SentinelForge", "version": "1.0.0"},
        "assessment": {
            "id": "abc",
            "name": "A",
            "status": "completed",
            "profile": "standard",
            "created_at": "now",
            "started_at": None,
            "finished_at": None,
            "request_count": 0,
            "finding_count": 0,
            "plugins": [],
            "settings": {},
        },
        "target": {"name": "t", "base_url": "http://x/", "host": "x", "kind": "local",
                   "allowed_hosts": []},
        "authorization": {"reference": None, "authorized_by": None, "authorized_at": None,
                          "note": None, "confirmed": False},
        "scope": {"methods": ["GET", "HEAD"], "request_count": 0},
        "summary": {
            "total": 0,
            "by_severity": {s.value: 0 for s in Severity},
            "by_verification": {"confirmed": 0, "potential": 0, "informational": 0},
            "risk_score": 0,
            "endpoints": 0,
            "technologies": [],
            "duration_ms": None,
            "pages": None,
        },
        "findings": [],
        "endpoints": [],
        "plugins": [],
        "regression": None,
        "limitations": [],
        "disclaimer": "test",
    }
    filename, size = write_report(context, "markdown", tmp_path)
    assert (tmp_path / filename).is_file()
    assert size > 0


@pytest.mark.usefixtures("database")
async def test_report_download_and_format_validation(client: AsyncClient) -> None:
    _, assessment_id = await seed_completed_assessment()
    created = await client.post("/api/v1/reports", json={"assessment_id": assessment_id})
    assert created.status_code == 201, created.text
    reports = created.json()
    assert {item["format"] for item in reports} == {"json", "markdown", "html"}

    for item in reports:
        download = await client.get(item["download_url"])
        assert download.status_code == 200
        assert len(download.content) > 0
        assert item["filename"] in download.headers["content-disposition"]

    listed = await client.get(f"/api/v1/reports?assessment_id={assessment_id}")
    assert listed.status_code == 200
    assert listed.json()["total"] == 3


@pytest.mark.usefixtures("database")
async def test_report_requires_completed_assessment(client: AsyncClient) -> None:
    async with session_scope() as session:
        target = Target(name="incomplete", base_url="http://127.0.0.1:8080/",
                        host="127.0.0.1", kind="local")
        session.add(target)
        await session.flush()
        assessment = Assessment(
            target_id=target.id,
            name="queued",
            status=AssessmentStatus.QUEUED.value,
            plugin_ids=[],
            summary={},
        )
        session.add(assessment)
        await session.flush()
        assessment_id = assessment.id
    response = await client.post("/api/v1/reports", json={"assessment_id": assessment_id})
    assert response.status_code == 409


@pytest.mark.usefixtures("database")
async def test_download_rejects_path_traversal(client: AsyncClient, settings) -> None:
    _, assessment_id = await seed_completed_assessment()
    secret = settings.reports_dir.parent / "secret.txt"
    secret.parent.mkdir(parents=True, exist_ok=True)
    secret.write_text("top secret")
    async with session_scope() as session:
        report = Report(
            assessment_id=assessment_id,
            format="json",
            filename="../secret.txt",
            size_bytes=10,
        )
        session.add(report)
        await session.flush()
        report_id = report.id
    response = await client.get(f"/api/v1/reports/{report_id}/download")
    assert response.status_code == 404


@pytest.mark.usefixtures("database")
async def test_unknown_entity_returns_not_found(client: AsyncClient) -> None:
    response = await client.post("/api/v1/reports", json={"assessment_id": "missing"})
    assert response.status_code == 404


async def test_reports_listing_joins_assessment_names(client: AsyncClient) -> None:
    _, assessment_id = await seed_completed_assessment()
    await client.post("/api/v1/reports", json={"assessment_id": assessment_id, "formats": ["json"]})
    response = await client.get("/api/v1/reports")
    assert response.status_code == 200
    assert response.json()["items"][0]["assessment_name"] == "Report assessment"
