"""End-to-end assessment against the real, deliberately vulnerable lab app."""

from __future__ import annotations

import pytest
from httpx import AsyncClient

from tests.conftest import create_target, run_assessment


@pytest.mark.usefixtures("lab_server")
async def test_full_assessment_detects_expected_findings(client: AsyncClient, lab_server: str) -> None:
    target = await create_target(client, lab_server, name="VulnerableLab")
    detail = await run_assessment(client, target["id"], name="Initial lab scan")
    assert detail["status"] == "completed", detail.get("error")
    assert detail["finding_count"] >= 20
    assert detail["request_count"] > 0
    assert detail["summary"]["pages"] >= 3
    assert detail["summary"]["endpoints"] >= 5
    assert "Uvicorn" in detail["summary"]["technologies"]

    findings = (
        await client.get(f"/api/v1/assessments/{detail['id']}/findings?limit=200")
    ).json()
    titles = {item["title"] for item in findings["items"]}
    assert "Environment file is exposed" in titles
    assert "Git metadata is exposed" in titles
    assert "Directory listing exposes sensitive files" in titles
    assert any("Vulnerable dependency" in title for title in titles)
    assert any("CSP" in title or "Content-Security-Policy" in title for title in titles)

    fingerprints = [item["id"] for item in findings["items"]]
    assert len(fingerprints) == len(set(fingerprints))
    assert findings["total"] == detail["finding_count"]

    diff = (await client.get(f"/api/v1/assessments/{detail['id']}/diff")).json()
    assert diff["mode"] == "initial"
    assert diff["counts"]["new"] == detail["finding_count"]

    runs = (await client.get(f"/api/v1/assessments/{detail['id']}/plugins")).json()
    assert {run["plugin_id"] for run in runs} == set(detail["plugin_ids"])
    statuses = {run["plugin_id"]: run["status"] for run in runs}
    assert statuses["security_headers"] == "success"
    assert statuses["dependency_audit"] == "success"
    assert statuses["tls_configuration"] == "success"

    endpoints = (
        await client.get(f"/api/v1/assessments/{detail['id']}/endpoints?limit=200")
    ).json()
    assert endpoints["total"] >= 5
    assert any(item["path"] == "/login" for item in endpoints["items"])


@pytest.mark.usefixtures("lab_server")
async def test_regression_across_remediation(client: AsyncClient, lab_server: str) -> None:
    from demo import vulnerable_app

    target = await create_target(client, lab_server, name="RegressionLab")
    first = await run_assessment(client, target["id"], name="Before remediation")
    assert first["status"] == "completed"

    vulnerable_app.STATE["fixed"] = True
    second = await run_assessment(client, target["id"], name="After remediation")
    assert second["status"] == "completed"

    diff = (await client.get(f"/api/v1/assessments/{second['id']}/diff")).json()
    assert diff["mode"] == "comparison"
    assert diff["baseline_id"] == first["id"]
    assert diff["counts"]["resolved"] > 10
    assert diff["counts"]["new"] == 0
    resolved_titles = {item["title"] for item in diff["resolved"]}
    assert "Environment file is exposed" in resolved_titles

    # The finding itself now carries the resolved lifecycle state.
    findings = (
        await client.get(
            f"/api/v1/findings?target_id={target['id']}&status=resolved&limit=200"
        )
    ).json()
    assert findings["total"] > 10
    resolved = next(
        item for item in findings["items"] if item["title"] == "Environment file is exposed"
    )
    detail = (await client.get(f"/api/v1/findings/{resolved['id']}")).json()
    assert detail["status"] == "resolved"
    assert detail["resolved_at"] is not None
    events = {event["event_type"] for event in detail["events"]}
    assert "created" in events
    assert "resolved" in events

    # Remediation removes the vulnerable dependency endpoint entirely.
    second_titles = {
        item["title"]
        for item in (
            await client.get(f"/api/v1/assessments/{second['id']}/findings?limit=200")
        ).json()["items"]
    }
    assert "Environment file is exposed" not in second_titles


@pytest.mark.usefixtures("lab_server")
async def test_real_report_generation_from_scan(client: AsyncClient, lab_server: str) -> None:
    target = await create_target(client, lab_server, name="ReportLab")
    detail = await run_assessment(client, target["id"], name="Report scan")
    created = await client.post(
        "/api/v1/reports", json={"assessment_id": detail["id"], "formats": ["json", "html"]}
    )
    assert created.status_code == 201
    reports = created.json()
    assert len(reports) == 2

    html = next(item for item in reports if item["format"] == "html")
    download = await client.get(html["download_url"])
    assert download.status_code == 200
    body = download.text
    assert "SentinelForge Assessment" in body
    assert "Environment file is exposed" in body
    assert "Report scan" in body

    audit = (await client.get("/api/v1/audit?action=report.generated")).json()
    assert audit["total"] >= 1


@pytest.mark.usefixtures("lab_server")
async def test_dashboard_reflects_live_data(client: AsyncClient, lab_server: str) -> None:
    target = await create_target(client, lab_server, name="DashboardLab")
    detail = await run_assessment(client, target["id"], name="Dashboard scan")

    summary = (await client.get("/api/v1/dashboard/summary")).json()
    assert summary["totals"]["targets"] >= 1
    assert summary["totals"]["completed_assessments"] >= 1
    assert summary["totals"]["open_findings"] == detail["finding_count"]
    assert summary["totals"]["risk_score"] > 0
    assert sum(summary["severity_distribution"].values()) == detail["finding_count"]
    assert any(item["id"] == target["id"] for item in summary["targets"])
    assert summary["recent_assessments"]
    assert summary["recent_changes"]
    assert summary["trend"][-1]["assessment_id"] == detail["id"]
