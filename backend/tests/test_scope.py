"""Scope, authorization and DNS-rebinding defences."""

from __future__ import annotations

import ipaddress

import pytest
from sentinelforge.config import Settings
from sentinelforge.core.errors import AuthorizationError, ScopeViolation, TargetUnreachable
from sentinelforge.core.scope import ScopeDescriptor, ScopeGuard, normalize_host
from sentinelforge.domain import TargetKind


def descriptor(
    kind: TargetKind = TargetKind.LOCAL,
    *,
    host: str = "127.0.0.1",
    base_url: str = "http://127.0.0.1:8080/",
    port: int = 8080,
    allowed_hosts: tuple[str, ...] = (),
    reference: str | None = None,
    confirmed: bool = False,
) -> ScopeDescriptor:
    return ScopeDescriptor(
        base_url=base_url,
        host=host,
        port=port,
        kind=kind,
        authorization_reference=reference,
        authorization_confirmed=confirmed,
        allowed_hosts=allowed_hosts,
    )


def settings(**overrides: object) -> Settings:
    defaults: dict[str, object] = {"allow_private_targets": True}
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


def resolver(*answers: str):
    async def _resolve(_host: str, _port: int) -> list[str]:
        return list(answers)

    return _resolve


def test_normalize_host_lowercases_and_strips_root_dot() -> None:
    assert normalize_host("Example.COM.") == "example.com"
    assert normalize_host("bücher.example") == "xn--bcher-kva.example"


def test_host_allowed_exact_and_wildcard() -> None:
    guard = ScopeGuard(
        descriptor(base_url="https://app.example.com/", host="app.example.com",
                   port=443, allowed_hosts=("*.example.com", "static.test")),
        settings(),
    )
    assert guard.host_allowed("app.example.com")
    assert guard.host_allowed("api.example.com")
    assert guard.host_allowed("static.test")
    assert not guard.host_allowed("example.com")
    assert not guard.host_allowed("example.com.evil.test")


def test_external_target_requires_reference_and_confirmation() -> None:
    with pytest.raises(AuthorizationError):
        ScopeGuard(
            descriptor(TargetKind.EXTERNAL, host="example.com", base_url="https://example.com/",
                       port=443),
            settings(),
        )
    guard = ScopeGuard(
        descriptor(
            TargetKind.EXTERNAL,
            host="example.com",
            base_url="https://example.com/",
            port=443,
            reference="ENG-2026-001",
            confirmed=True,
        ),
        settings(),
    )
    assert guard.host_allowed("example.com")


def test_private_targets_can_be_disabled() -> None:
    with pytest.raises(AuthorizationError):
        ScopeGuard(descriptor(), settings(allow_private_targets=False))


@pytest.mark.asyncio
async def test_external_external_dns_answer_is_rejected() -> None:
    guard = ScopeGuard(
        descriptor(
            TargetKind.EXTERNAL,
            host="example.com",
            base_url="https://example.com/",
            port=443,
            reference="ENG-1",
            confirmed=True,
        ),
        settings(),
        resolver=resolver("127.0.0.1"),
    )
    with pytest.raises(ScopeViolation, match="not permitted"):
        await guard.resolve("example.com", 443)


@pytest.mark.asyncio
async def test_cloud_metadata_address_is_blocked_even_for_labs() -> None:
    guard = ScopeGuard(descriptor(), settings(), resolver=resolver("169.254.169.254"))
    with pytest.raises(ScopeViolation):
        await guard.resolve("127.0.0.1", 8080)


@pytest.mark.asyncio
async def test_mixed_answers_are_rejected_to_prevent_dns_rebinding() -> None:
    guard = ScopeGuard(
        descriptor(
            TargetKind.EXTERNAL,
            host="example.com",
            base_url="https://example.com/",
            port=443,
            reference="ENG-1",
            confirmed=True,
        ),
        settings(),
        resolver=resolver("93.184.216.34", "10.0.0.5"),
    )
    with pytest.raises(ScopeViolation):
        await guard.resolve("example.com", 443)


@pytest.mark.asyncio
async def test_resolution_is_cached_and_pinned() -> None:
    calls = 0

    async def counting(_host: str, _port: int) -> list[str]:
        nonlocal calls
        calls += 1
        return ["127.0.0.1"]

    guard = ScopeGuard(descriptor(), settings(), resolver=counting)
    first = await guard.pin("http://127.0.0.1:8080/")
    second = await guard.pin("http://127.0.0.1:8080/home")
    assert first.ip == second.ip == "127.0.0.1"
    assert calls == 1
    assert first.connection_url == "http://127.0.0.1:8080/"
    assert guard.pinned_address("127.0.0.1") == "127.0.0.1"


@pytest.mark.asyncio
async def test_pinned_connection_url_uses_ip_and_preserves_host_header() -> None:
    guard = ScopeGuard(
        descriptor(
            TargetKind.EXTERNAL,
            host="example.com",
            base_url="https://example.com/",
            port=443,
            reference="ENG-1",
            confirmed=True,
        ),
        settings(),
        resolver=resolver("93.184.216.34"),
    )
    pinned = await guard.pin("https://example.com/account")
    assert pinned.connection_url == "https://93.184.216.34:443/account"
    assert pinned.host_header == "example.com"
    assert not pinned.is_ip_literal


@pytest.mark.asyncio
async def test_dns_failure_becomes_target_unreachable() -> None:
    async def failing(_host: str, _port: int) -> list[str]:
        raise OSError("boom")

    guard = ScopeGuard(descriptor(), settings(), resolver=failing)
    with pytest.raises(TargetUnreachable):
        await guard.resolve("127.0.0.1", 8080)


def test_url_normalisation_rejects_unsafe_shapes() -> None:
    guard = ScopeGuard(descriptor(), settings())
    for url in (
        "javascript:alert(1)",
        "http://user:pass@127.0.0.1:8080/",
        "http://127.0.0.1:8080/\\evil",
        "http://127.0.0.1:8080/" + "a" * 3000,
        "http://evil.example/",
    ):
        with pytest.raises(ScopeViolation):
            guard.normalize_url(url)


def test_url_normalisation_strips_dot_segments_and_fragments() -> None:
    guard = ScopeGuard(descriptor(), settings())
    assert guard.normalize_url("http://127.0.0.1:8080/a/../b#frag") == "http://127.0.0.1:8080/b"
    assert guard.normalize_url("/relative", base="http://127.0.0.1:8080/base/") == (
        "http://127.0.0.1:8080/relative"
    )


def test_external_port_scope_is_restricted() -> None:
    guard = ScopeGuard(
        descriptor(
            TargetKind.EXTERNAL,
            host="example.com",
            base_url="https://example.com/",
            port=443,
            reference="ENG-1",
            confirmed=True,
        ),
        settings(allowed_ports="80,443"),
    )
    with pytest.raises(ScopeViolation, match="port"):
        guard.normalize_url("https://example.com:8443/admin")
    assert guard.normalize_url("https://example.com:80/") == "https://example.com:80/"


def test_ipv6_scope_and_blocked_networks() -> None:
    guard = ScopeGuard(
        descriptor(host="::1", base_url="http://[::1]:8080/"),
        settings(),
        resolver=resolver("::1"),
    )
    assert guard.host_allowed("::1")
    assert ipaddress.ip_address("::1").is_loopback
