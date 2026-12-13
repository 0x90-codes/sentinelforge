"""Assessment API: queueing, cancellation, validation and history."""

from __future__ import annotations

from httpx import AsyncClient

from tests.conftest import create_target


async def test_create_queued_assessment_and_cancel(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9098/", name="Queue target")
    created = await client.post(
        "/api/v1/assessments",
        json={"target_id": target["id"], "name": "Manual run", "auto_start": False},
    )
    assert created.status_code == 201
    assessment = created.json()
    assert assessment["status"] == "queued"
    assert assessment["plugin_ids"]

    duplicate = await client.post(
        "/api/v1/assessments", json={"target_id": target["id"], "auto_start": False}
    )
    assert duplicate.status_code == 409

    stopped = await client.post(f"/api/v1/assessments/{assessment['id']}/stop")
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "cancelled"

    restart = await client.post(f"/api/v1/assessments/{assessment['id']}/start")
    assert restart.status_code == 409


async def test_unknown_plugin_is_rejected(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9097/", name="Plugin target")
    response = await client.post(
        "/api/v1/assessments",
        json={"target_id": target["id"], "plugin_ids": ["does_not_exist"], "auto_start": False},
    )
    assert response.status_code == 422
    assert "unknown plugin" in response.text


async def test_selected_plugins_are_preserved(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9096/", name="Selection target")
    response = await client.post(
        "/api/v1/assessments",
        json={
            "target_id": target["id"],
            "plugin_ids": ["security_headers", "cors_policy"],
            "auto_start": False,
        },
    )
    assert response.status_code == 201
    assert response.json()["plugin_ids"] == ["security_headers", "cors_policy"]


async def test_unknown_target_and_baseline_validation(client: AsyncClient) -> None:
    missing = await client.post(
        "/api/v1/assessments", json={"target_id": "missing", "auto_start": False}
    )
    assert missing.status_code == 404

    first = await create_target(client, "http://127.0.0.1:9095/", name="Baseline one")
    second = await create_target(client, "http://127.0.0.1:9094/", name="Baseline two")
    created = await client.post(
        "/api/v1/assessments",
        json={"target_id": second["id"], "baseline_id": "unknown", "auto_start": False},
    )
    assert created.status_code == 422

    # A baseline from another target is also rejected.
    run = await client.post(
        "/api/v1/assessments", json={"target_id": first["id"], "auto_start": False}
    )
    assert run.status_code == 201
    response = await client.post(
        "/api/v1/assessments",
        json={
            "target_id": second["id"],
            "baseline_id": run.json()["id"],
            "auto_start": False,
        },
    )
    assert response.status_code == 422


async def test_disabled_target_cannot_be_assessed(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9093/", name="Disabled target")
    await client.patch(f"/api/v1/targets/{target['id']}", json={"is_active": False})
    response = await client.post("/api/v1/assessments", json={"target_id": target["id"]})
    assert response.status_code == 409


async def test_cannot_delete_target_with_history(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9092/", name="History target")
    await client.post(
        "/api/v1/assessments", json={"target_id": target["id"], "auto_start": False}
    )
    response = await client.delete(f"/api/v1/targets/{target['id']}")
    assert response.status_code == 409


async def test_assessment_listing_and_filters(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9091/", name="List target")
    await client.post(
        "/api/v1/assessments",
        json={"target_id": target["id"], "name": "listed", "auto_start": False},
    )
    listed = await client.get(f"/api/v1/assessments?target_id={target['id']}")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["name"] == "listed"
    assert listed.json()["items"][0]["target_name"] == "List target"

    filtered = await client.get("/api/v1/assessments?status=cancelled")
    assert filtered.json()["total"] == 0
    invalid = await client.get("/api/v1/assessments?status=bogus")
    assert invalid.status_code == 422


async def test_assessment_detail_of_queued_run(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9090/", name="Detail target")
    created = (
        await client.post(
            "/api/v1/assessments", json={"target_id": target["id"], "auto_start": False}
        )
    ).json()
    detail = await client.get(f"/api/v1/assessments/{created['id']}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["status"] == "queued"
    assert body["diff"] is None
    assert body["plugin_runs"] == []
    assert body["settings_snapshot"]["profile"] == "standard"

    missing = await client.get("/api/v1/assessments/missing")
    assert missing.status_code == 404
