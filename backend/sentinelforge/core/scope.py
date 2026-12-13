"""Authorization and scope enforcement.

SentinelForge only talks to hosts inside an explicit scope.  Defences implemented
here:

* every URL is parsed and normalised, credentials/control characters are rejected;
* hosts must match the target host or an explicitly allowed host pattern;
* every DNS answer is validated (round-robin answers cannot smuggle an internal IP);
* public targets may only resolve to globally routable addresses, which blocks
  DNS-rebinding and metadata-service pivots;
* internal lab targets may only resolve to loopback / RFC1918 / ULA space;
* the validated IP is pinned for the connection, so a second DNS answer cannot
  redirect an already-authorised request.
"""

from __future__ import annotations

import asyncio
import ipaddress
import posixpath
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from sentinelforge.config import Settings
from sentinelforge.core.errors import AuthorizationError, ScopeViolation, TargetUnreachable
from sentinelforge.db.models import Target
from sentinelforge.domain import TargetKind

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[str]]]

_MAX_URL_LENGTH = 4096
_MAX_PATH_LENGTH = 2048
_MAX_QUERY_LENGTH = 1024

# Link-local and known cloud metadata endpoints are never in scope, even for labs.
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
]
_BLOCKED_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("169.254.169.253"),
}

_INTERNAL_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
]


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        raw = str(info[4][0]).split("%", 1)[0]
        if raw not in addresses:
            addresses.append(raw)
    return addresses


@dataclass(frozen=True)
class ScopeDescriptor:
    base_url: str
    host: str
    port: int
    kind: TargetKind
    authorization_reference: str | None
    authorization_confirmed: bool
    allowed_hosts: tuple[str, ...] = ()
    allow_insecure_tls: bool = False

    @classmethod
    def from_target(cls, target: Target) -> ScopeDescriptor:
        parts = urlsplit(target.base_url)
        return cls(
            base_url=target.base_url,
            host=normalize_host(parts.hostname or target.host),
            port=parts.port or (443 if parts.scheme == "https" else 80),
            kind=TargetKind(target.kind),
            authorization_reference=target.authorization_reference,
            authorization_confirmed=target.authorization_confirmed,
            allowed_hosts=tuple(target.allowed_hosts or []),
            allow_insecure_tls=bool(target.allow_insecure_tls)
            and TargetKind(target.kind) is not TargetKind.EXTERNAL,
        )


@dataclass(frozen=True)
class PinnedTarget:
    """A fully validated URL plus the IP that must be used to reach it."""

    url: str
    scheme: str
    host: str
    port: int
    ip: str
    path: str
    query: str

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"

    @property
    def connection_url(self) -> str:
        ip = f"[{self.ip}]" if ":" in self.ip else self.ip
        return urlunsplit((self.scheme, f"{ip}:{self.port}", self.path or "/", self.query, ""))

    @property
    def is_ip_literal(self) -> bool:
        return _parse_ip(self.host) is not None


def normalize_host(host: str) -> str:
    value = host.strip().lower().rstrip(".")
    if not value:
        raise ScopeViolation("empty host")
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeViolation(f"invalid internationalised host: {host}") from exc


def _parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return None


def _is_internal(ip: IPAddress) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return any(ip in network for network in _INTERNAL_NETWORKS)


def _is_blocked(ip: IPAddress) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip in _BLOCKED_ADDRESSES:
        return True
    if any(ip in network for network in _BLOCKED_NETWORKS):
        return True
    return ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local


class ScopeGuard:
    def __init__(
        self,
        descriptor: ScopeDescriptor,
        settings: Settings,
        *,
        resolver: Resolver | None = None,
    ) -> None:
        self.descriptor = descriptor
        self._settings = settings
        self._resolver: Resolver = resolver or system_resolver
        self._pinned: dict[str, str] = {}
        self._resolved: dict[str, list[str]] = {}
        self._lock = asyncio.Lock()
        self._patterns = [
            normalize_host(pattern) for pattern in descriptor.allowed_hosts if pattern
        ]
        self._validate_patterns()
        self.ensure_authorized()

    # ------------------------------------------------------------------ policy
    def ensure_authorized(self) -> None:
        descriptor = self.descriptor
        if descriptor.kind is TargetKind.EXTERNAL:
            if not descriptor.authorization_confirmed or not descriptor.authorization_reference:
                raise AuthorizationError(
                    "External targets require explicit authorization: record an authorization "
                    "reference and confirm it on the target before starting an assessment."
                )
        elif not self._settings.allow_private_targets:
            raise AuthorizationError(
                "Private and loopback targets are disabled by configuration "
                "(SENTINELFORGE_ALLOW_PRIVATE_TARGETS=false)."
            )

    def _validate_patterns(self) -> None:
        for pattern in self._patterns:
            if pattern.startswith("*."):
                if pattern.count("*") != 1 or len(pattern) < 4 or "." not in pattern[2:]:
                    raise ScopeViolation(f"unsupported host pattern: {pattern}")
            elif "*" in pattern:
                raise ScopeViolation(f"unsupported host pattern: {pattern}")

    def host_allowed(self, host: str) -> bool:
        candidate = normalize_host(host)
        if candidate == self.descriptor.host:
            return True
        for pattern in self._patterns:
            if pattern.startswith("*."):
                suffix = pattern[1:]  # ".example.com"
                if candidate.endswith(suffix) and len(candidate) > len(suffix):
                    return True
            elif candidate == pattern:
                return True
        return False

    def port_allowed(self, port: int) -> bool:
        if port == self.descriptor.port:
            return True
        if self.descriptor.kind is TargetKind.EXTERNAL:
            return port in self._settings.allowed_port_set
        return True

    def _address_allowed(self, ip: IPAddress) -> bool:
        if _is_blocked(ip):
            return False
        internal = _is_internal(ip)
        if self.descriptor.kind is TargetKind.EXTERNAL:
            return not internal and ip.is_global
        if not self._settings.allow_private_targets:
            return bool(ip.is_loopback)
        return internal

    # ------------------------------------------------------------------- URLs
    def normalize_url(self, url: str, *, base: str | None = None) -> str:
        candidate = url.strip()
        if not candidate:
            raise ScopeViolation("empty URL")
        if len(candidate) > _MAX_URL_LENGTH:
            raise ScopeViolation("URL exceeds maximum length")
        if any(ord(char) < 0x20 or char == "\\" for char in candidate):
            raise ScopeViolation("URL contains control characters or backslashes")

        parsed = urlsplit(candidate)
        if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
            raise ScopeViolation(f"scheme not allowed: {parsed.scheme}")
        if not parsed.scheme:
            if base is None:
                raise ScopeViolation("relative URL without a base")
            parsed = urlsplit(_urljoin(base, candidate))
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ScopeViolation("only http and https are permitted")
        if parsed.username or parsed.password:
            raise ScopeViolation("URLs with embedded credentials are rejected")
        if not parsed.hostname:
            raise ScopeViolation("URL has no host")

        host = normalize_host(parsed.hostname)
        scheme = parsed.scheme.lower()
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ScopeViolation("invalid port in URL") from exc
        if not 0 < port < 65536:
            raise ScopeViolation("port out of range")
        if not self.host_allowed(host):
            raise ScopeViolation(f"host is outside the authorized scope: {host}")
        if not self.port_allowed(port):
            raise ScopeViolation(f"port is outside the authorized scope: {port}")

        path = _remove_dot_segments(parsed.path or "/")
        if len(path) > _MAX_PATH_LENGTH:
            raise ScopeViolation("path exceeds maximum length")
        query = parsed.query
        if len(query) > _MAX_QUERY_LENGTH:
            raise ScopeViolation("query string exceeds maximum length")

        netloc = f"[{host}]" if ":" in host else host
        default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
        if not default:
            netloc = f"{netloc}:{port}"
        return urlunsplit((scheme, netloc, path, query, ""))

    # -------------------------------------------------------------- resolution
    async def resolve(self, host: str, port: int) -> list[str]:
        normalized = normalize_host(host)
        async with self._lock:
            if normalized in self._resolved:
                return list(self._resolved[normalized])
            try:
                answers = await asyncio.wait_for(self._resolver(normalized, port), timeout=5.0)
            except (TimeoutError, OSError, socket.gaierror) as exc:
                raise TargetUnreachable(f"DNS resolution failed for {normalized}") from exc
            if not answers:
                raise TargetUnreachable(f"no addresses found for {normalized}")

            validated: list[str] = []
            for answer in answers:
                ip = _parse_ip(answer)
                if ip is None:
                    raise ScopeViolation(f"resolver returned a non-IP answer for {normalized}")
                if not self._address_allowed(ip):
                    raise ScopeViolation(
                        f"address {ip} for {normalized} is not permitted by this target's scope policy"
                    )
                validated.append(str(ip))
            self._resolved[normalized] = validated
            return list(validated)

    async def pin(self, url: str) -> PinnedTarget:
        normalized = self.normalize_url(url)
        parsed = urlsplit(normalized)
        host = normalize_host(parsed.hostname or "")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        addresses = await self.resolve(host, port)
        ip = next((addr for addr in addresses if ":" not in addr), addresses[0])
        self._pinned[host] = ip
        return PinnedTarget(
            url=normalized,
            scheme=parsed.scheme,
            host=host,
            port=port,
            ip=ip,
            path=parsed.path or "/",
            query=parsed.query,
        )

    def pinned_address(self, host: str) -> str | None:
        return self._pinned.get(normalize_host(host))

    def pinned_hosts(self) -> dict[str, str]:
        return dict(self._pinned)


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 dot-segment removal without decoding percent escapes."""
    if not path:
        return "/"
    if not path.startswith("/"):
        path = "/" + path
    trailing = path.endswith("/") or path.endswith("/.") or path.endswith("/..")
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if normalized == "//":
        normalized = "/"
    if trailing and not normalized.endswith("/"):
        normalized += "/"
    return normalized


def _urljoin(base: str, relative: str) -> str:
    from urllib.parse import urljoin

    joined = urljoin(base, relative)
    return joined
