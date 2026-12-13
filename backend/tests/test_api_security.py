"""HTTP API security behaviour: authentication, headers, validation envelope."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sentinelforge.config import Settings
from sentinelforge.db.session import dispose_engine

from tests.conftest import make_settings


@pytest.fixture
def secured_settings(tmp_path):
    return make_settings(tmp_path, api_token=SecretStr("s3cret-token"))


@pytest.fixture
async def secured_client(secured_settings):
    from sentinelforge.main import create_app

    app = create_app(secured_settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as http:
            yield http
    await dispose_engine()


async def test_health_is_always_reachable(secured_client: AsyncClient) -> None:
    response = await secured_client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


async def test_api_requires_bearer_token_when_configured(secured_client: AsyncClient) -> None:
    response = await secured_client.get("/api/v1/targets")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"
    assert response.headers["www-authenticate"] == "Bearer"

    wrong = await secured_client.get(
        "/api/v1/targets", headers={"Authorization": "Bearer nope"}
    )
    assert wrong.status_code == 401


async def test_api_accepts_bearer_and_api_key(secured_client: AsyncClient) -> None:
    bearer = await secured_client.get(
        "/api/v1/targets", headers={"Authorization": "Bearer s3cret-token"}
    )
    assert bearer.status_code == 200
    key = await secured_client.get("/api/v1/targets", headers={"X-API-Key": "s3cret-token"})
    assert key.status_code == 200


async def test_api_is_open_without_configured_token(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/targets")).status_code == 200


async def test_security_headers_and_no_store(client: AsyncClient) -> None:
    response = await client.get("/api/v1/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


async def test_validation_errors_use_stable_envelope(client: AsyncClient) -> None:
    response = await client.post("/api/v1/targets", json={"name": "", "base_url": "nope"})
    assert response.status_code == 422
    payload = response.json()
    assert payload["error"]["code"] == "validation_error"
    assert isinstance(payload["error"]["detail"], list)


async def test_unknown_route_returns_json_404(client: AsyncClient) -> None:
    response = await client.get("/api/v1/does-not-exist")
    assert response.status_code == 404


async def test_invalid_token_type_is_rejected(tmp_path) -> None:
    from sentinelforge.main import create_app

    app = create_app(make_settings(tmp_path, api_token=SecretStr("abc")))
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as http:
            response = await http.get(
                "/api/v1/targets", headers={"Authorization": "Basic YWJjOmRlZg=="}
            )
            assert response.status_code == 401
    await dispose_engine()


def test_blank_token_disables_auth() -> None:
    assert Settings(api_token=SecretStr("   ")).api_token is None
    assert not Settings(api_token=None).auth_enabled
    assert Settings(api_token=SecretStr("x")).auth_enabled
