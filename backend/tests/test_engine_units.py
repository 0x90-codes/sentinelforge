"""Plugin contract, registry, helpers, semantic versions and CVSS scoring."""

from __future__ import annotations

import pytest
from sentinelforge.core.errors import PluginFailure
from sentinelforge.core.redaction import redact_headers, redact_mapping, redact_text
from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.discovery import PageRecord
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.cookies import parse_set_cookie
from sentinelforge.engine.plugins.dependencies import _cvss3_base_score, _parse_manifest
from sentinelforge.engine.plugins.helpers import (
    header_profiles,
    is_session_cookie,
    severity_for,
)
from sentinelforge.engine.plugins.registry import PluginRegistry, build_default_registry
from sentinelforge.engine.versioning import Version, in_range, parse_exact


def page(url: str, headers: list[tuple[str, str]] | None = None, depth: int = 0) -> PageRecord:
    return PageRecord(
        url=url,
        path="/",
        status_code=200,
        headers=headers or [],
        body=b"",
        text="",
        content_type="text/html",
        title="t",
        technologies=[],
        comments=[],
        depth=depth,
        discovered_from=None,
        elapsed_ms=1.0,
    )


class StubPlugin(Plugin):
    metadata = PluginMetadata(
        id="stub_plugin",
        name="Stub",
        version="1.0.0",
        description="stub",
        category="test",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:  # pragma: no cover - unused
        return PluginOutput()


def test_registry_rejects_duplicates_and_unknown_selection() -> None:
    registry = PluginRegistry()
    registry.register(StubPlugin())
    with pytest.raises(PluginFailure):
        registry.register(StubPlugin())
    with pytest.raises(PluginFailure):
        registry.select(["nope"])
    assert registry.ids() == ["stub_plugin"]
    assert registry.describe()[0]["safe_methods"] == ["GET"]


def test_metadata_validation() -> None:
    with pytest.raises(PluginFailure):
        PluginMetadata(
            id="Bad ID", name="n", version="1.0.0", description="d", category="c"
        ).validate()
    with pytest.raises(PluginFailure):
        PluginMetadata(id="ok_id", name="n", version="1", description="d", category="c").validate()
    PluginMetadata(
        id="ok_id",
        name="n",
        version="1.0.0",
        description="d",
        category="c",
        safe_methods=("HEAD",),
    ).validate()


def test_default_registry_is_complete() -> None:
    registry = build_default_registry()
    assert set(registry.ids()) == {
        "security_headers",
        "tls_configuration",
        "cookie_security",
        "cors_policy",
        "content_security_policy",
        "security_misconfiguration",
        "information_disclosure",
        "directory_listing",
        "dependency_audit",
    }


def test_header_profiles_group_identical_postures() -> None:
    a = page("http://x/", [("X-Frame-Options", "DENY")])
    b = page("http://x/b", [("X-Frame-Options", "DENY")], depth=1)
    c = page("http://x/c", [], depth=1)
    profiles = header_profiles([a, b, c])
    assert len(profiles) == 2
    assert len(profiles[0].pages) == 2


def test_cookie_classification_and_parsing() -> None:
    assert is_session_cookie("sessionid")
    assert is_session_cookie("PHPSESSID")
    assert not is_session_cookie("theme")
    parsed = parse_set_cookie("session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax")
    assert parsed is not None
    assert parsed.name == "session"
    assert parsed.httponly is True
    assert parsed.secure is True
    assert parsed.samesite == "Lax"


def test_version_parsing_and_ranges() -> None:
    assert parse_exact("v1.2.3") == Version((1, 2, 3))
    assert parse_exact("1.2") is None
    version = parse_exact("4.17.20")
    assert version is not None
    assert in_range(version, introduced=None, fixed="4.17.21")
    assert not in_range(parse_exact("4.17.21"), introduced=None, fixed="4.17.21")
    assert in_range(parse_exact("1.0.0"), introduced="1.0.0", fixed=None)


def test_cvss3_base_score() -> None:
    assert _cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert _cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") is not None
    assert _cvss3_base_score("not-a-vector") is None


def test_manifest_parsing_is_exact_versions_only() -> None:
    dependencies = _parse_manifest(
        "pypi",
        "flask==2.2.4\nrequests>=2.0\npyyaml==5.3.1\n",
        "http://x/requirements.txt",
    )
    names = {dependency.name for dependency in dependencies}
    assert names == {"flask", "pyyaml"}

    package = _parse_manifest(
        "npm-declared",
        '{"dependencies": {"lodash": "4.17.20", "express": "^4.17.1"}}',
        "http://x/package.json",
    )
    assert {dependency.name for dependency in package} == {"lodash"}


def test_severity_follows_target_kind() -> None:
    external = ScanContext(
        target=type("T", (), {"kind": "external"})(),  # type: ignore[arg-type]
        guard=None,  # type: ignore[arg-type]
        http=None,  # type: ignore[arg-type]
        discovery=None,  # type: ignore[arg-type]
        settings=None,  # type: ignore[arg-type]
        assessment_id="a",
    )
    local = ScanContext(
        target=type("T", (), {"kind": "local"})(),  # type: ignore[arg-type]
        guard=None,  # type: ignore[arg-type]
        http=None,  # type: ignore[arg-type]
        discovery=None,  # type: ignore[arg-type]
        settings=None,  # type: ignore[arg-type]
        assessment_id="a",
    )
    assert severity_for(external, Severity.HIGH, Severity.LOW) is Severity.HIGH
    assert severity_for(local, Severity.HIGH, Severity.LOW) is Severity.LOW


def test_redaction_patterns() -> None:
    assert "AKIA" not in redact_text("key AKIAABCDEFGHIJKLMNOP here")
    assert "sk-live" not in redact_text("token sk-live-abcdefghijklmnop")
    assert "postgres://user:pass@" not in redact_text("dsn postgres://user:pass@db/x")
    assert "hunter2" not in redact_text("password=hunter2")
    headers = redact_headers({"Authorization": "Bearer abcdefghij", "Server": "nginx"})
    assert headers["Authorization"] == "[REDACTED]"
    assert headers["Server"] == "nginx"
    assert redact_mapping({"nested": {"secret_value": "x"}})["nested"]["secret_value"] == "[REDACTED]"
    assert redact_text("x" * 50, limit=10).endswith("[truncated]")


def test_observation_enforces_verification_enum() -> None:
    with pytest.raises(ValueError):
        Observation(
            key="valid.key",
            title="t",
            category="c",
            severity="nope",  # type: ignore[arg-type]
            confidence=Confidence.LOW,
            verification=Verification.POTENTIAL,
            description="d",
            endpoint="http://127.0.0.1/",
            evidence={},
            reproduction="r",
            remediation="m",
        )
