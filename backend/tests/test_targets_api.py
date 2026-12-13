"""Target CRUD, URL validation and authorization policy through the API."""

from __future__ import annotations

from httpx import AsyncClient

from tests.conftest import create_target


async def test_create_local_target_normalises_url(client: AsyncClient) -> None:
    target = await create_target(client, "HTTP://127.0.0.1:9099/app/")
    assert target["base_url"] == "http://127.0.0.1:9099/app"
    assert target["host"] == "127.0.0.1"
    assert target["kind"] == "local"
    assert target["scope_status"] == "lab"
    assert target["assessment_count"] == 0


async def test_external_target_requires_authorization_fields(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/targets",
        json={"name": "External", "base_url": "https://93.184.216.34/", "kind": "external"},
    )
    assert response.status_code == 422
    assert "authorization_reference" in response.text

    accepted = await client.post(
        "/api/v1/targets",
        json={
            "name": "External authorized",
            "base_url": "https://93.184.216.34/",
            "kind": "external",
            "authorization_reference": "ENG-2026-42",
            "authorization_confirmed": True,
            "authorized_by": "Security Team",
        },
    )
    assert accepted.status_code == 201, accepted.text
    body = accepted.json()
    assert body["scope_status"] == "authorized"
    assert body["authorized_at"] is not None


async def test_external_target_cannot_disable_tls_verification(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/targets",
        json={
            "name": "External insecure",
            "base_url": "https://93.184.216.34/",
            "kind": "external",
            "authorization_reference": "ENG-1",
            "authorization_confirmed": True,
            "allow_insecure_tls": True,
        },
    )
    assert response.status_code == 422


async def test_local_target_must_be_loopback(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/targets",
        json={"name": "Mislabeled", "base_url": "http://10.1.2.3:8080/", "kind": "local"},
    )
    assert response.status_code == 422


async def test_private_target_may_use_private_range(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/targets",
        json={"name": "Private lab", "base_url": "http://10.1.2.3:8080/", "kind": "private"},
    )
    assert response.status_code == 201
    assert response.json()["kind"] == "private"


async def test_rejects_credentials_non_http_schemes_and_traversal(client: AsyncClient) -> None:
    for url in (
        "ftp://127.0.0.1/",
        "http://user:pass@127.0.0.1:9000/",
        "javascript:alert(1)",
        "http://127.0.0.1:9000/some/../escape",
    ):
        response = await client.post(
            "/api/v1/targets", json={"name": f"bad-{len(url)}", "base_url": url}
        )
        assert response.status_code == 422, url


async def test_duplicate_names_conflict(client: AsyncClient) -> None:
    await create_target(client, "http://127.0.0.1:9001/", name="Duplicate")
    response = await client.post(
        "/api/v1/targets", json={"name": "Duplicate", "base_url": "http://127.0.0.1:9002/"}
    )
    assert response.status_code == 409


async def test_allowed_hosts_are_validated_and_normalised(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/targets",
        json={
            "name": "Wildcards",
            "base_url": "http://127.0.0.1:9003/",
            "allowed_hosts": ["API.Example.COM", "*.example.org"],
        },
    )
    assert response.status_code == 201
    assert response.json()["allowed_hosts"] == ["api.example.com", "*.example.org"]

    bad = await client.post(
        "/api/v1/targets",
        json={
            "name": "Bad wildcard",
            "base_url": "http://127.0.0.1:9004/",
            "allowed_hosts": ["*"],
        },
    )
    assert bad.status_code == 422


async def test_update_target_authorization_and_disable(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9005/", name="Updatable")
    response = await client.patch(
        f"/api/v1/targets/{target['id']}",
        json={"authorization_reference": "ENG-9", "authorization_confirmed": True},
    )
    assert response.status_code == 200
    assert response.json()["scope_status"] == "lab"
    assert response.json()["authorization_reference"] == "ENG-9"

    disabled = await client.patch(f"/api/v1/targets/{target['id']}", json={"is_active": False})
    assert disabled.status_code == 200
    assert disabled.json()["is_active"] is False


async def test_delete_target_without_history(client: AsyncClient) -> None:
    target = await create_target(client, "http://127.0.0.1:9006/", name="Deletable")
    response = await client.delete(f"/api/v1/targets/{target['id']}")
    assert response.status_code == 200
    assert (await client.get(f"/api/v1/targets/{target['id']}")).status_code == 404


async def test_audit_trail_records_target_creation(client: AsyncClient) -> None:
    await create_target(client, "http://127.0.0.1:9007/", name="Audited")
    response = await client.get("/api/v1/audit")
    assert response.status_code == 200
    actions = [item["action"] for item in response.json()["items"]]
    assert "target.created" in actions
