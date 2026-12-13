"""Target URL validation and kind/authorization policy for the API layer."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from sentinelforge.core.errors import ValidationError
from sentinelforge.core.scope import normalize_host
from sentinelforge.domain import TargetKind

_ALLOWED_HOST = re.compile(
    r"^(\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$"
)
_LOCAL_NAMES = {"localhost", "localhost.localdomain", "host.docker.internal"}


@dataclass(frozen=True)
class ParsedBaseUrl:
    base_url: str
    host: str
    scheme: str
    port: int


def parse_base_url(raw: str) -> ParsedBaseUrl:
    candidate = raw.strip()
    if len(candidate) > 2048:
        raise ValidationError("base_url is too long")
    if any(ord(char) < 0x20 or char == "\\" for char in candidate):
        raise ValidationError("base_url contains control characters")
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValidationError("base_url must use http or https")
    if parsed.username or parsed.password:
        raise ValidationError("base_url must not contain credentials")
    if not parsed.hostname:
        raise ValidationError("base_url must include a hostname")
    if parsed.query or parsed.fragment:
        raise ValidationError("base_url must not include a query string or fragment")
    try:
        host = normalize_host(parsed.hostname)
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise ValidationError("base_url has an invalid host or port") from exc
    if not 0 < port < 65536:
        raise ValidationError("base_url port is out of range")
    if "%" in host:
        raise ValidationError("IPv6 zone identifiers are not supported")

    path = posixpath.normpath(parsed.path or "/")
    if ".." in (parsed.path or "").split("/") or path.startswith("//"):
        raise ValidationError("base_url path must not traverse directories")
    if path == ".":
        path = "/"
    if path != "/":
        path = path.rstrip("/")
    if len(path) > 1024:
        raise ValidationError("base_url path is too long")

    scheme = parsed.scheme.lower()
    netloc = f"[{host}]" if ":" in host else host
    if not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        netloc = f"{netloc}:{port}"
    normalized = urlunsplit((scheme, netloc, path, "", ""))
    return ParsedBaseUrl(base_url=normalized, host=host, scheme=scheme, port=port)


def infer_kind(host: str) -> TargetKind:
    ip = _parse_ip(host)
    if ip is not None:
        if ip.is_loopback:
            return TargetKind.LOCAL
        if ip.is_private:
            return TargetKind.PRIVATE
        return TargetKind.EXTERNAL
    if host.lower() in _LOCAL_NAMES:
        return TargetKind.LOCAL
    return TargetKind.EXTERNAL


def validate_kind(kind: TargetKind, host: str) -> None:
    ip = _parse_ip(host)
    if ip is None:
        return
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ValidationError("target address is not a usable unicast address")
    if kind is TargetKind.LOCAL and not ip.is_loopback:
        raise ValidationError("a local target must use a loopback address")
    if kind is TargetKind.PRIVATE and not (ip.is_private or ip.is_loopback):
        raise ValidationError("a private target must use a private or loopback address")
    if kind is TargetKind.EXTERNAL and not ip.is_global:
        raise ValidationError("an external target must use a globally routable address")


def validate_authorization(kind: TargetKind, reference: str | None, confirmed: bool) -> None:
    if kind is TargetKind.EXTERNAL:
        if not confirmed or not (reference and reference.strip()):
            raise ValidationError(
                "External targets require authorization_reference and authorization_confirmed=true. "
                "Record the engagement/authorization reference before scanning a public system."
            )
    elif confirmed and not (reference and reference.strip()):
        raise ValidationError("authorization_reference is required when authorization is confirmed")


def validate_allowed_hosts(hosts: list[str]) -> list[str]:
    if len(hosts) > 50:
        raise ValidationError("at most 50 additional allowed hosts are permitted")
    normalized: list[str] = []
    for raw in hosts:
        value = raw.strip().lower().rstrip(".")
        if not value:
            continue
        try:
            host = normalize_host(value)
        except Exception as exc:
            raise ValidationError(f"invalid allowed host: {raw}") from exc
        if host.startswith("*."):
            suffix = host[2:]
            if not _ALLOWED_HOST.match(suffix) or "." not in suffix:
                raise ValidationError(f"invalid wildcard host pattern: {raw}")
        elif not _ALLOWED_HOST.match(host):
            raise ValidationError(f"invalid host pattern: {raw}")
        if host not in normalized:
            normalized.append(host)
    return normalized


def scope_status(kind: str, confirmed: bool, reference: str | None) -> str:
    if kind == TargetKind.EXTERNAL.value:
        return "authorized" if confirmed and reference else "needs_authorization"
    return "lab"


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None
