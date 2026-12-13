"""Bounded discovery: crawl same-origin HTML, inventory endpoints and fingerprints.

Discovery never submits forms, never follows state-changing links and never leaves the
origin host.  Results are normalised so plugins can analyse pages without doing their
own crawling.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit, urlunsplit

from sentinelforge.config import Settings
from sentinelforge.core.errors import ScopeViolation, TargetUnreachable
from sentinelforge.core.logging import get_logger
from sentinelforge.core.redaction import redact_text
from sentinelforge.core.scope import ScopeGuard, normalize_host
from sentinelforge.engine.http_client import HttpResponse, ScopedHttpClient

log = get_logger("discovery")

_STATE_CHANGING = (
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "delete",
    "remove",
    "destroy",
    "unsubscribe",
    "shutdown",
    "reset-password",
    "cancel",
)
_SKIP_SCHEMES = {"mailto", "tel", "javascript", "data", "blob", "ftp", "file", "ws", "wss"}
_MAX_ENDPOINTS = 500
_MAX_COMMENTS = 25


@dataclass(frozen=True)
class EndpointRecord:
    url: str
    path: str
    method: str
    depth: int
    discovered_from: str
    status_code: int | None = None
    content_type: str | None = None
    content_length: int | None = None
    title: str | None = None


@dataclass
class PageRecord:
    url: str
    path: str
    status_code: int
    headers: list[tuple[str, str]]
    body: bytes
    text: str
    content_type: str | None
    title: str | None
    technologies: list[str]
    comments: list[str]
    depth: int
    discovered_from: str | None
    elapsed_ms: float

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None

    def header_all(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]

    @property
    def is_html(self) -> bool:
        content_type = self.content_type or ""
        return content_type in {"text/html", "application/xhtml+xml"} or (
            not content_type and "<html" in self.text[:2048].lower()
        )


@dataclass
class DiscoveryResult:
    base_url: str
    host: str
    pages: list[PageRecord] = field(default_factory=list)
    endpoints: list[EndpointRecord] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    requests_made: int = 0

    @property
    def primary(self) -> PageRecord | None:
        return self.pages[0] if self.pages else None


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.title_parts: list[str] = []
        self.generator: str | None = None
        self.comments: list[str] = []
        self._in_title = False
        self._in_script = False
        self.nofollow = False
        self.technologies: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {key.lower(): (value or "") for key, value in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "script":
            self._in_script = True
            src = attr.get("src", "")
            if src:
                self.links.append(src)
                self._script_hint(src)
        elif tag in {"a", "area"}:
            href = attr.get("href", "")
            if href:
                self.links.append(href)
        elif tag in {"form"}:
            action = attr.get("action", "")
            if action:
                self.links.append(action)
        elif tag in {"iframe", "frame"}:
            src = attr.get("src", "")
            if src:
                self.links.append(src)
        elif tag == "meta":
            name = attr.get("name", "").lower()
            if name == "generator":
                self.generator = attr.get("content", "") or None
            if name == "robots" and "nofollow" in attr.get("content", "").lower():
                self.nofollow = True
            if name == "frontend-version" and attr.get("content"):
                self.technologies.add(f"Frontend {attr['content']}")
        elif tag == "link":
            href = attr.get("href", "")
            if href:
                self.links.append(href)
            if "wp-content" in href or "wp-includes" in href:
                self.technologies.add("WordPress")
        elif tag == "img":
            src = attr.get("src", "")
            if src:
                self.links.append(src)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data.strip())

    def handle_comment(self, data: str) -> None:
        comment = data.strip()
        if comment and len(self.comments) < _MAX_COMMENTS:
            self.comments.append(redact_text(comment, limit=600))

    def _script_hint(self, src: str) -> None:
        lowered = src.lower()
        if "_next/static" in lowered:
            self.technologies.add("Next.js")
        elif "nuxt" in lowered:
            self.technologies.add("Nuxt")
        elif "react" in lowered:
            self.technologies.add("React")
        elif "vue" in lowered:
            self.technologies.add("Vue.js")
        elif "angular" in lowered:
            self.technologies.add("Angular")
        elif "jquery" in lowered:
            self.technologies.add("jQuery")


def identify_technologies(
    headers: list[tuple[str, str]], body: str, generator: str | None
) -> list[str]:
    """Passive fingerprinting only: no extra requests, no active probing."""
    found: set[str] = set()
    header_map: dict[str, str] = {}
    for key, value in headers:
        lowered = key.lower()
        header_map[lowered] = header_map.get(lowered, "") + " " + value
    server = header_map.get("server", "").lower()
    powered = header_map.get("x-powered-by", "").lower()
    cookies = header_map.get("set-cookie", "").lower()

    if "nginx" in server:
        found.add("nginx")
    if "apache" in server:
        found.add("Apache HTTP Server")
    if "iis" in server or "microsoft-httpapi" in server:
        found.add("Microsoft IIS")
    if "cloudflare" in server:
        found.add("Cloudflare")
    if "gunicorn" in server:
        found.add("Gunicorn")
    if "uvicorn" in server:
        found.add("Uvicorn")
    if "php" in powered:
        found.add("PHP")
    if "express" in powered:
        found.add("Express")
    if "asp.net" in powered:
        found.add("ASP.NET")
    if "phpsessid" in cookies:
        found.add("PHP")
    if "jsessionid" in cookies:
        found.add("Java")
    if "csrftoken" in cookies:
        found.add("Django")
    if "laravel_session" in cookies:
        found.add("Laravel")
    if "_rails" in cookies or "_session_id" in cookies:
        found.add("Ruby on Rails")
    lowered = body.lower()
    if "wp-content" in lowered or "wp-includes" in lowered:
        found.add("WordPress")
    if "__next_data__" in lowered:
        found.add("Next.js")
    if "ng-version" in lowered:
        found.add("Angular")
    if "data-v-" in lowered:
        found.add("Vue.js")
    if "django" in lowered:
        found.add("Django")
    if generator:
        found.add(generator)
    return sorted(found)


class Discovery:
    def __init__(self, guard: ScopeGuard, client: ScopedHttpClient, settings: Settings) -> None:
        self.guard = guard
        self.client = client
        self.settings = settings

    async def run(self) -> DiscoveryResult:
        base_url = self.guard.normalize_url(self.guard.descriptor.base_url)
        start = urlsplit(base_url)
        host = normalize_host(start.hostname or "")
        result = DiscoveryResult(base_url=base_url, host=host)

        queue: list[tuple[str, int, str | None]] = [(base_url, 0, None)]
        seen: set[str] = set()
        endpoint_seen: set[str] = set()
        technologies: set[str] = set()
        robots_url = urlunsplit((start.scheme, start.netloc, "/robots.txt", "", ""))
        if robots_url != base_url:
            await self._robots(robots_url, result, endpoint_seen)

        while queue and len(result.pages) < self.settings.max_pages:
            url, depth, parent = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            if self._is_state_changing(url):
                continue
            try:
                response = await self.client.get(url, allow_redirects=True)
            except (TargetUnreachable, ScopeViolation) as exc:
                result.errors.append({"url": redact_text(url), "error": str(exc)})
                if not result.pages:
                    raise
                continue

            result.requests_made = self.client.budget.used
            final_url = response.final_url
            page = self._build_page(response, depth, parent)
            if page is None:
                # Non-HTML asset: inventory only.
                self._add_endpoint(result, response, depth, parent, endpoint_seen)
                continue

            result.pages.append(page)
            technologies.update(page.technologies)
            self._add_endpoint(result, response, depth, parent, endpoint_seen)

            if not page.is_html or depth >= self.settings.max_discovery_depth:
                continue
            parser = _PageParser()
            try:
                parser.feed(page.text)
            except Exception:  # malformed HTML must never abort a scan
                log.warning("html_parse_failed", extra={"url": page.url})
                continue
            if getattr(parser, "nofollow", False):
                continue
            for link in parser.links:
                try:
                    absolute = self.guard.normalize_url(link, base=final_url)
                except ScopeViolation:
                    continue
                parts = urlsplit(absolute)
                if normalize_host(parts.hostname or "") != host:
                    continue
                if self._is_state_changing(absolute):
                    continue
                self._inventory(result, absolute, depth + 1, final_url, endpoint_seen)
                if (
                    _looks_like_page(absolute)
                    and absolute not in seen
                    and len(result.pages) + len(queue) < self.settings.max_pages
                ):
                    queue.append((absolute, depth + 1, final_url))

        result.technologies = sorted(technologies)
        result.requests_made = self.client.budget.used
        log.info(
            "discovery_complete",
            extra={
                "pages": len(result.pages),
                "endpoints": len(result.endpoints),
                "errors": len(result.errors),
            },
        )
        return result

    async def _robots(self, url: str, result: DiscoveryResult, seen: set[str]) -> None:
        try:
            response = await self.client.get(url, allow_redirects=True, max_bytes=131_072)
        except (TargetUnreachable, ScopeViolation):
            return
        if response.status_code != 200 or not response.is_textual:
            return
        for line in response.text.splitlines():
            if line.lower().startswith("sitemap:"):
                target = line.split(":", 1)[1].strip()
                try:
                    normalized = self.guard.normalize_url(target)
                except ScopeViolation:
                    continue
                self._inventory(result, normalized, 0, url, seen)
        if result.pages:
            result.pages[0].technologies = sorted(
                set(result.pages[0].technologies) | {"robots.txt"}
            )

    def _build_page(
        self, response: HttpResponse, depth: int, parent: str | None
    ) -> PageRecord | None:
        content_type = response.content_type or ""
        is_html = content_type in {"text/html", "application/xhtml+xml"} or (
            not content_type and b"<html" in response.body[:4096].lower()
        )
        if not is_html:
            return None
        text = response.text
        parser = _PageParser()
        try:
            parser.feed(text)
        except Exception:
            parser = _PageParser()
        title = " ".join(part for part in parser.title_parts if part).strip()[:300] or None
        techs = identify_technologies(response.headers, text, parser.generator)
        techs = sorted(set(techs) | parser.technologies)
        return PageRecord(
            url=response.final_url,
            path=urlsplit(response.final_url).path or "/",
            status_code=response.status_code,
            headers=response.headers,
            body=response.body,
            text=text,
            content_type=content_type or None,
            title=title,
            technologies=techs,
            comments=parser.comments,
            depth=depth,
            discovered_from=parent,
            elapsed_ms=response.elapsed_ms,
        )

    def _add_endpoint(
        self,
        result: DiscoveryResult,
        response: HttpResponse,
        depth: int,
        parent: str | None,
        seen: set[str],
    ) -> None:
        if response.final_url in seen or len(result.endpoints) >= _MAX_ENDPOINTS:
            return
        seen.add(response.final_url)
        parts = urlsplit(response.final_url)
        result.endpoints.append(
            EndpointRecord(
                url=response.final_url,
                path=parts.path or "/",
                method="GET",
                depth=depth,
                discovered_from=parent or "",
                status_code=response.status_code,
                content_type=response.content_type,
                content_length=len(response.body),
                title=_title_of(response) if response.is_textual else None,
            )
        )

    def _inventory(
        self,
        result: DiscoveryResult,
        url: str,
        depth: int,
        parent: str,
        seen: set[str],
    ) -> None:
        if url in seen or len(result.endpoints) >= _MAX_ENDPOINTS:
            return
        seen.add(url)
        result.endpoints.append(
            EndpointRecord(
                url=url,
                path=urlsplit(url).path or "/",
                method="GET",
                depth=depth,
                discovered_from=parent,
            )
        )

    @staticmethod
    def _is_state_changing(url: str) -> bool:
        path = urlsplit(url).path.lower()
        return any(token in path for token in _STATE_CHANGING)


_ASSET_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".avif",
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".pdf",
    ".zip",
    ".gz",
    ".mp4",
    ".webm",
    ".mp3",
    ".wav",
    ".xml",
    ".json",
    ".txt",
    ".csv",
    ".xsl",
}


def _looks_like_page(url: str) -> bool:
    path = urlsplit(url).path.lower()
    suffix = "." + path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
    return suffix not in _ASSET_EXTENSIONS


def _title_of(response: HttpResponse) -> str | None:
    text = response.text[:4096]
    lowered = text.lower()
    start = lowered.find("<title")
    if start == -1:
        return None
    start = lowered.find(">", start)
    end = lowered.find("</title>", start)
    if start == -1 or end == -1:
        return None
    return " ".join(text[start + 1 : end].split())[:300] or None
