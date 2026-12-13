"""Bounded, scope-guarded HTTP client used by discovery and every plugin.

All requests are GET/HEAD, connect to a pinned validated IP, carry an explicit Host
header and TLS SNI name, follow at most a handful of same-scope redirects and read at
most ``max_response_bytes`` of any response.  Redirects are re-validated hop by hop.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

import httpx

from sentinelforge.config import USER_AGENT, Settings
from sentinelforge.core.errors import BudgetExceeded, ScopeViolation, TargetUnreachable
from sentinelforge.core.logging import get_logger
from sentinelforge.core.rate_limit import TokenBucketLimiter
from sentinelforge.core.redaction import redact_text, sha256_text
from sentinelforge.core.scope import PinnedTarget, ScopeGuard

log = get_logger("http")

_SAFE_METHODS = frozenset({"GET", "HEAD"})
_FORBIDDEN_HEADERS = frozenset({"host", "connection", "content-length", "transfer-encoding"})


@dataclass
class Budget:
    max_requests: int
    used: int = 0
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def consume(self) -> None:
        async with self._lock:
            if self.used >= self.max_requests:
                raise BudgetExceeded(
                    f"assessment request budget exhausted ({self.max_requests} requests)"
                )
            self.used += 1

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.used)


@dataclass
class HttpResponse:
    method: str
    url: str
    final_url: str
    status_code: int
    headers: list[tuple[str, str]]
    body: bytes
    elapsed_ms: float
    truncated: bool
    redirects: list[str] = field(default_factory=list)
    request_headers: list[tuple[str, str]] = field(default_factory=list)

    def header(self, name: str, default: str | None = None) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return default

    def header_all(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]

    def header_dict(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for key, value in self.headers:
            if key.lower() == "set-cookie":
                result[key] = value
            elif key in result:
                result[key] += ", " + value
            else:
                result[key] = value
        return result

    @property
    def content_type(self) -> str | None:
        value = self.header("content-type")
        return value.split(";", 1)[0].strip().lower() if value else None

    @property
    def text(self) -> str:
        encoding = "utf-8"
        content_type = self.header("content-type") or ""
        if "charset=" in content_type.lower():
            encoding = (
                content_type.lower().split("charset=", 1)[1].split(";", 1)[0].strip() or "utf-8"
            )
        try:
            return self.body.decode(encoding, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    @property
    def is_textual(self) -> bool:
        content_type = self.content_type or ""
        return (
            content_type.startswith("text/")
            or content_type in {"application/json", "application/xml", "application/javascript"}
            or content_type.endswith("+json")
            or content_type.endswith("+xml")
        )

    def evidence(self, *, body_preview: int = 1500) -> dict[str, object]:
        excerpt = redact_text(self.text, limit=body_preview) if self.is_textual else ""
        return {
            "request": {"method": self.method, "url": redact_text(self.url)},
            "status": self.status_code,
            "content_type": self.content_type,
            "content_length": len(self.body),
            "body_sha256": sha256_text(self.text)
            if self.is_textual
            else sha256_text(self.body.hex()),
            "body_excerpt": excerpt,
            "truncated": self.truncated,
            "redirects": [redact_text(item) for item in self.redirects],
        }


class ScopedHttpClient:
    def __init__(
        self,
        guard: ScopeGuard,
        settings: Settings,
        *,
        budget: Budget | None = None,
        verify_tls: bool = True,
    ) -> None:
        self.guard = guard
        self.settings = settings
        self.budget = budget or Budget(settings.max_requests_per_assessment)
        self.verify_tls = verify_tls
        self.limiter = TokenBucketLimiter(settings.requests_per_second)
        self._semaphore = asyncio.Semaphore(settings.max_concurrency)
        self.request_log: list[dict[str, object]] = []
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.request_timeout_seconds),
            follow_redirects=False,
            verify=verify_tls,
            trust_env=False,
            limits=httpx.Limits(
                max_connections=settings.max_concurrency,
                max_keepalive_connections=settings.max_concurrency,
            ),
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def acquire_raw_connection(self, host: str, port: int) -> None:
        """Reserve budget and rate-limit a non-HTTP (TLS) connection."""
        await self.budget.consume()
        await self.limiter.acquire(f"{host}:{port}")

    async def __aenter__(self) -> ScopedHttpClient:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = False,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        return await self.request(
            "GET", url, headers=headers, allow_redirects=allow_redirects, max_bytes=max_bytes
        )

    async def head(
        self, url: str, *, headers: dict[str, str] | None = None, allow_redirects: bool = False
    ) -> HttpResponse:
        return await self.request("HEAD", url, headers=headers, allow_redirects=allow_redirects)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = False,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        verb = method.upper()
        if verb not in _SAFE_METHODS:
            raise ScopeViolation(f"unsafe HTTP method refused: {verb}")

        original_url = self.guard.normalize_url(url)
        current_url = original_url
        redirects: list[str] = []
        limit = self.settings.max_redirects if allow_redirects else 0
        cap = min(max_bytes or self.settings.max_response_bytes, self.settings.max_response_bytes)

        for hop in range(limit + 1):
            pinned = await self.guard.pin(current_url)
            await self.budget.consume()
            await self.limiter.acquire(f"{pinned.host}:{pinned.port}")
            response = await self._send(pinned, verb, headers, cap)
            response.redirects = list(redirects)

            location = response.header("location")
            if allow_redirects and response.status_code in {301, 302, 303, 307, 308} and location:
                if hop >= limit:
                    break
                next_url = self.guard.normalize_url(location, base=current_url)
                redirects.append(next_url)
                current_url = next_url
                if verb == "HEAD":
                    verb = "HEAD"
                continue

            response.final_url = current_url
            return response

        # Redirect limit reached: return the last response rather than looping.
        response.final_url = current_url
        response.redirects = list(redirects)
        return response

    async def _send(
        self,
        pinned: PinnedTarget,
        method: str,
        extra_headers: dict[str, str] | None,
        cap: int,
    ) -> HttpResponse:
        headers: dict[str, str] = {}
        for name, value in (extra_headers or {}).items():
            if name.lower() in _FORBIDDEN_HEADERS:
                continue
            headers[name] = value
        headers["Host"] = pinned.host_header

        started = time.perf_counter()
        try:
            async with (
                self._semaphore,
                self._client.stream(
                    method,
                    pinned.connection_url,
                    headers=headers,
                    extensions={"sni_hostname": pinned.host},
                ) as response,
            ):
                raw_headers = list(response.headers.multi_items())
                chunks: list[bytes] = []
                total = 0
                truncated = False
                declared = response.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > cap:
                    truncated = True
                async for chunk in response.aiter_bytes():
                    if total + len(chunk) > cap:
                        chunks.append(chunk[: max(0, cap - total)])
                        total = cap
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= cap:
                        truncated = True
                        break
                status_code = response.status_code
        except httpx.TimeoutException as exc:
            raise TargetUnreachable(f"request timed out: {pinned.host}") from exc
        except httpx.HTTPError as exc:
            raise TargetUnreachable(
                f"request failed for {pinned.host}: {_safe_transport_error(exc)}"
            ) from exc

        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        result = HttpResponse(
            method=method,
            url=pinned.url,
            final_url=pinned.url,
            status_code=status_code,
            headers=raw_headers,
            body=b"".join(chunks),
            elapsed_ms=elapsed_ms,
            truncated=truncated,
            request_headers=list(headers.items()),
        )
        record = {
            "method": method,
            "url": redact_text(pinned.url, limit=2048),
            "status": status_code,
            "bytes": total,
            "ms": elapsed_ms,
            "truncated": truncated,
        }
        if len(self.request_log) < 500:
            self.request_log.append(record)
        log.debug("http_request", extra={"http": record})
        return result


def _safe_transport_error(exc: Exception) -> str:
    text = str(exc)
    # TLS errors include certificate details; keep the reason terse and non-sensitive.
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text.lower():
        return "TLS certificate verification failed"
    return redact_text(text, limit=200) or exc.__class__.__name__
