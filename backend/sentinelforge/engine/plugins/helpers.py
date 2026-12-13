"""Shared helpers for built-in plugins."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from sentinelforge.domain import Severity
from sentinelforge.engine.discovery import PageRecord
from sentinelforge.engine.plugins.base import ScanContext

_SESSION_COOKIE = re.compile(
    r"(sess|session|auth|token|jwt|sid|remember|login|csrf|xsrf)", re.IGNORECASE
)

_SECURITY_HEADERS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
)


@dataclass(frozen=True)
class HeaderProfile:
    pages: list[PageRecord]
    headers: dict[str, str]

    @property
    def sample(self) -> PageRecord:
        return self.pages[0]


def severity_for(ctx: ScanContext, external: Severity, internal: Severity) -> Severity:
    return external if ctx.target.kind == "external" else internal


def header_profiles(pages: list[PageRecord]) -> list[HeaderProfile]:
    """Group pages that expose the same security-header posture.

    One finding per distinct posture keeps reports accurate without emitting the same
    missing-header observation for every crawled URL.
    """
    grouped: dict[tuple[tuple[str, str], ...], list[PageRecord]] = {}
    for page in pages:
        values = []
        for name in _SECURITY_HEADERS:
            value = page.header(name)
            values.append((name, value or ""))
        key = tuple(values)
        grouped.setdefault(key, []).append(page)
    profiles = []
    for key, profile_pages in grouped.items():
        profiles.append(HeaderProfile(pages=profile_pages, headers=dict(key)))
    return sorted(profiles, key=lambda profile: (profile.sample.depth, profile.sample.url))


def security_headers_snapshot(page: PageRecord) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for name in _SECURITY_HEADERS:
        value = page.header(name)
        if value is not None:
            snapshot[name] = value
    return snapshot


def is_session_cookie(name: str) -> bool:
    return bool(_SESSION_COOKIE.search(name))


@dataclass
class ParsedCookie:
    name: str
    attributes: dict[str, str]

    @property
    def secure(self) -> bool:
        return "secure" in self.attributes

    @property
    def httponly(self) -> bool:
        return "httponly" in self.attributes

    @property
    def samesite(self) -> str | None:
        return self.attributes.get("samesite")

    def sanitized(self) -> str:
        attrs = "; ".join(
            f"{key}={value}" if value else key for key, value in self.attributes.items()
        )
        return f"{self.name}=[REDACTED]" + (f"; {attrs}" if attrs else "")


def parse_set_cookie(value: str) -> ParsedCookie | None:
    parts = [part.strip() for part in value.split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name or name.lower() in {"expires", "path", "domain"}:
        return None
    attributes: dict[str, str] = {}
    for part in parts[1:]:
        if "=" in part:
            key, val = part.split("=", 1)
            attributes[key.strip().lower()] = val.strip()
        else:
            attributes[part.strip().lower()] = ""
    return ParsedCookie(name=name, attributes=attributes)


def curl(url: str, *, method: str = "GET", headers: dict[str, str] | None = None) -> str:
    pieces = ["curl", "-sS", "-D", "-", "-o", "/dev/null", "-X", method]
    for name, value in (headers or {}).items():
        pieces.extend(["-H", f"'{name}: {value}'"])
    pieces.append(f"'{url}'")
    return " ".join(pieces)


def endpoint_path(url: str) -> str:
    return urlsplit(url).path or "/"


def page_evidence(page: PageRecord, extra: dict[str, object] | None = None) -> dict[str, object]:
    evidence: dict[str, object] = {
        "page": page.url,
        "status": page.status_code,
        "content_type": page.content_type,
        "security_headers": security_headers_snapshot(page),
    }
    if page.title:
        evidence["title"] = page.title
    if extra:
        evidence.update(extra)
    return evidence
