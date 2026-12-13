"""Shared fixtures for the SentinelForge test-suite.

Every test runs against its own temporary SQLite database and loopback HTTP
servers. No test contacts the network or a real target.
"""

from __future__ import annotations

import asyncio
import socket
import sys
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sentinelforge.config import Settings  # noqa: E402
from sentinelforge.db.init import ensure_database  # noqa: E402
from sentinelforge.db.session import configure_engine, dispose_engine  # noqa: E402


def make_settings(tmp_path: Path, **overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "data_dir": tmp_path / "data",
        "requests_per_second": 50.0,
        "request_timeout_seconds": 5.0,
        "max_requests_per_assessment": 400,
        "max_pages": 20,
        "max_discovery_depth": 2,
        "plugin_timeout_seconds": 20.0,
        "assessment_timeout_seconds": 90.0,
    }
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest_asyncio.fixture
async def application(settings: Settings) -> AsyncIterator[object]:
    from sentinelforge.main import create_app

    app = create_app(settings)
    async with app.router.lifespan_context(app):
        yield app
    await dispose_engine()


@pytest_asyncio.fixture
async def client(application: object) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=application)  # type: ignore[arg-type]
    async with AsyncClient(transport=transport, base_url="http://testserver") as http:
        yield http


@pytest_asyncio.fixture
async def database(settings: Settings) -> AsyncIterator[None]:
    """Initialise an isolated database without starting the HTTP application."""
    settings.ensure_directories()
    configure_engine(settings.resolved_database_url)
    await ensure_database(settings)
    try:
        yield
    finally:
        await dispose_engine()


@pytest.fixture
def lab_server() -> Iterator[str]:
    """Run the deliberately vulnerable lab app on an ephemeral loopback port."""
    import uvicorn
    from demo import vulnerable_app

    vulnerable_app.STATE["fixed"] = False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(64)
    port = sock.getsockname()[1]
    config = uvicorn.Config(
        vulnerable_app.app,
        log_level="warning",
        lifespan="on",
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=5)
        pytest.fail("lab server failed to start")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        sock.close()


async def create_target(client: AsyncClient, base_url: str, name: str = "Lab") -> dict[str, object]:
    response = await client.post(
        "/api/v1/targets",
        json={"name": name, "base_url": base_url, "kind": "local"},
    )
    assert response.status_code == 201, response.text
    return response.json()


async def run_assessment(
    client: AsyncClient, target_id: str, *, name: str | None = None
) -> dict[str, object]:
    payload: dict[str, object] = {"target_id": target_id}
    if name:
        payload["name"] = name
    response = await client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 201, response.text
    assessment = response.json()
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        detail = (await client.get(f"/api/v1/assessments/{assessment['id']}")).json()
        if detail["status"] in {"completed", "failed", "cancelled"}:
            return detail
        await asyncio.sleep(0.1)
    pytest.fail("assessment did not finish within 60s")
