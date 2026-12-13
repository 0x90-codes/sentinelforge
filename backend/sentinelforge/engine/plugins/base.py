"""Stable plugin contract.

A plugin receives a fully prepared :class:`ScanContext`, performs bounded analysis and
returns normalised :class:`Observation` objects.  Plugins never touch the database,
never write reports and cannot exceed the shared HTTP budget or scope guard.

Third-party plugins can subclass :class:`Plugin`, register through a
``sentinelforge.plugins`` entry point or explicitly with a registry.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar

from sentinelforge.config import Settings
from sentinelforge.core.errors import PluginFailure
from sentinelforge.core.logging import get_logger
from sentinelforge.core.scope import ScopeGuard
from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.discovery import DiscoveryResult, PageRecord
from sentinelforge.engine.http_client import HttpResponse, ScopedHttpClient

_PLUGIN_ID = re.compile(r"^[a-z][a-z0-9_]{2,48}$")
_SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")


@dataclass(frozen=True)
class PluginMetadata:
    id: str
    name: str
    version: str
    description: str
    category: str
    author: str = "SentinelForge contributors"
    documentation: str = "docs/PLUGIN_GUIDE.md"
    order: int = 100
    requires: tuple[str, ...] = ("pages",)
    safe_methods: tuple[str, ...] = ("GET",)

    def validate(self) -> None:
        if not _PLUGIN_ID.match(self.id):
            raise PluginFailure(f"invalid plugin id: {self.id!r}")
        if not _SEMVER.match(self.version):
            raise PluginFailure(f"plugin {self.id} has a non-semver version: {self.version!r}")
        if not self.name.strip() or not self.description.strip():
            raise PluginFailure(f"plugin {self.id} must define a name and description")
        if any(method not in {"GET", "HEAD"} for method in self.safe_methods):
            raise PluginFailure(f"plugin {self.id} requests an unsafe HTTP method")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "category": self.category,
            "author": self.author,
            "documentation": self.documentation,
            "requires": list(self.requires),
            "safe_methods": list(self.safe_methods),
        }


@dataclass
class TargetView:
    id: str
    name: str
    base_url: str
    host: str
    kind: str
    authorization_reference: str | None = None


@dataclass
class Observation:
    """A normalised, evidence-backed observation produced by a plugin."""

    key: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    verification: Verification
    description: str
    endpoint: str
    evidence: dict[str, Any]
    reproduction: str
    remediation: str
    references: list[str] = field(default_factory=list)
    asset: str | None = None
    dedupe_discriminator: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not re.match(r"^[a-z0-9][a-z0-9._-]{2,120}$", self.key):
            raise ValueError(f"observation key must be a stable slug: {self.key!r}")
        self.severity = Severity(self.severity)
        self.confidence = Confidence(self.confidence)
        self.verification = Verification(self.verification)
        if not self.endpoint.startswith(("http://", "https://")):
            raise ValueError("observation endpoint must be an absolute URL")
        if not self.title.strip() or not self.description.strip():
            raise ValueError("observation requires a title and description")
        self.references = [str(ref) for ref in self.references][:20]
        self.evidence = dict(self.evidence)


@dataclass
class PluginOutput:
    observations: list[Observation] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class PluginSkipped(Exception):
    """Raised by a plugin when its preconditions are not met (not an error)."""


@dataclass
class ScanContext:
    target: TargetView
    guard: ScopeGuard
    http: ScopedHttpClient
    discovery: DiscoveryResult
    settings: Settings
    assessment_id: str
    profile: str = "standard"

    @property
    def logger(self):
        return get_logger("plugin")

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = False,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        return await self.http.get(
            url, headers=headers, allow_redirects=allow_redirects, max_bytes=max_bytes
        )

    @property
    def pages(self) -> list[PageRecord]:
        return self.discovery.pages

    def html_pages(self) -> list[PageRecord]:
        return [page for page in self.discovery.pages if page.is_html][:10]


class Plugin(ABC):
    metadata: ClassVar[PluginMetadata]

    def validate(self, ctx: ScanContext) -> None:
        """Override for plugin-specific precondition checks."""
        if "pages" in self.metadata.requires and not ctx.discovery.pages:
            raise PluginSkipped("no HTML pages were discovered")

    @abstractmethod
    async def run(self, ctx: ScanContext) -> PluginOutput:
        """Perform analysis and return normalised observations."""

    def describe(self) -> dict[str, Any]:
        return self.metadata.to_dict()
