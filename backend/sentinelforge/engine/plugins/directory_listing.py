"""Directory listing detection across discovered pages."""

from __future__ import annotations

import re
from typing import ClassVar
from urllib.parse import unquote

from sentinelforge.core.redaction import redact_text
from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.helpers import curl

_HREF = re.compile(r"href=[\"']([^\"'?#]+)[\"']", re.IGNORECASE)
_INDICATORS = (
    "<title>index of",
    "directory listing for",
    "<h1>index of",
    'id="directory-listing"',
    "parent directory</a>",
)
_SENSITIVE_SUFFIXES = (
    ".env",
    ".sql",
    ".bak",
    ".backup",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".log",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".git",
    ".svn",
    ".htpasswd",
    ".dump",
    ".old",
    ".config",
)


class DirectoryListingPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="directory_listing",
        name="Directory listing detection",
        version="1.0.0",
        description=(
            "Detects auto-generated directory indexes in discovered pages and highlights listings "
            "that expose archives, backups or secret-bearing files."
        ),
        category="misconfiguration",
        order=80,
        documentation="docs/PLUGINS.md#directory-listing",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        observations: list[Observation] = []
        for page in ctx.pages:
            lowered = page.text[:20_000].lower()
            indicator = next((item for item in _INDICATORS if item in lowered), None)
            if indicator is None:
                continue
            entries = _entries(page.text)
            sensitive = [entry for entry in entries if entry.lower().endswith(_SENSITIVE_SUFFIXES)]
            observations.append(
                Observation(
                    key="directory_listing_exposed",
                    title=(
                        "Directory listing exposes sensitive files"
                        if sensitive
                        else "Directory listing is enabled"
                    ),
                    category="misconfiguration",
                    severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        "The server generates an HTML index for this directory. Directory listings "
                        "reveal file names and structure that are normally not linked, and can expose "
                        "backups, archives or configuration files."
                        + (
                            f" The listing references sensitive-looking entries: "
                            f"{', '.join(sensitive[:5])}."
                            if sensitive
                            else ""
                        )
                    ),
                    endpoint=page.url,
                    asset=ctx.target.host,
                    evidence={
                        "page": page.url,
                        "indicator": indicator,
                        "entry_count": len(entries),
                        "entries_sample": entries[:20],
                        "sensitive_entries": sensitive[:20],
                    },
                    reproduction=curl(page.url),
                    remediation=(
                        "Disable auto-indexing (`Options -Indexes` in Apache, `autoindex off` in nginx) "
                        "and remove sensitive files from web-accessible directories."
                    ),
                    references=[
                        "https://owasp.org/www-project-web-security-testing-guide/",
                        "https://httpd.apache.org/docs/2.4/mod/core.html#options",
                    ],
                    dedupe_discriminator=page.path,
                )
            )
        return PluginOutput(
            observations=observations,
            notes=[f"checked {len(ctx.pages)} discovered page(s) for listing indicators"],
        )


def _entries(html: str) -> list[str]:
    entries: list[str] = []
    seen: set[str] = set()
    for href in _HREF.findall(html[:200_000]):
        name = unquote(href.rstrip("/").rsplit("/", 1)[-1])
        if not name or name in {".", ".."} or name.startswith("?"):
            continue
        name = redact_text(name, limit=200)
        if name not in seen:
            seen.add(name)
            entries.append(name)
        if len(entries) >= 100:
            break
    return entries
