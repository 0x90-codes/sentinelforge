"""Passive information disclosure checks (headers, comments, generators, errors)."""

from __future__ import annotations

import re
from typing import ClassVar

from sentinelforge.core.redaction import redact_text
from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.helpers import curl, severity_for

_VERSION = re.compile(r"\d+(?:\.\d+){1,3}")
_GENERATOR = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']+)[\"']", re.IGNORECASE
)
_SOURCE_MAP = re.compile(r"sourceMappingURL=([^\s\"']+)", re.IGNORECASE)
_INTERESTING_COMMENT = re.compile(
    r"(todo|fixme|hack|xxx|password|passwd|secret|api[_-]?key|access[_-]?key|"
    r"internal only|do not deploy|debug|staging|backup)",
    re.IGNORECASE,
)
_ERROR_SIGNATURES = (
    "Traceback (most recent call last)",
    "SQLSTATE[",
    "java.lang.NullPointerException",
    "at org.springframework",
    "Microsoft OLE DB Provider",
    "Warning: mysqli_",
    "Warning: mysql_",
)


class InformationDisclosurePlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="information_disclosure",
        name="Passive information disclosure",
        version="1.0.0",
        description=(
            "Reviews response headers, generator metadata, HTML comments and error signatures for "
            "information that helps an attacker fingerprint or map the application."
        ),
        category="disclosure",
        order=70,
        documentation="docs/PLUGINS.md#information-disclosure",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        observations: list[Observation] = []
        notes: list[str] = []
        seen_headers: set[tuple[str, str]] = set()

        for page in ctx.pages[:15]:
            for header_name in (
                "server",
                "x-powered-by",
                "x-aspnet-version",
                "x-aspnetmvc-version",
                "x-debug-token",
                "x-debug-token-link",
            ):
                value = page.header(header_name)
                if not value:
                    continue
                signature = (header_name, value)
                if signature in seen_headers:
                    continue
                seen_headers.add(signature)
                is_version = bool(_VERSION.search(value))
                if not is_version and header_name == "server":
                    continue  # bare server names are already reported as technology inventory
                severity = severity_for(ctx, Severity.LOW, Severity.INFO)
                if header_name.startswith("x-debug-token"):
                    severity = Severity.MEDIUM
                observations.append(
                    Observation(
                        key="header_disclosure",
                        title=f"Response header discloses implementation details ({header_name})",
                        category="disclosure",
                        severity=severity,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            f"The response includes `{header_name}: {value}`. Version banners and debug "
                            "headers help an attacker match the deployment to known vulnerabilities and "
                            "confirm debug tooling."
                        ),
                        endpoint=page.url,
                        asset=ctx.target.host,
                        evidence={
                            "page": page.url,
                            "header": header_name,
                            "value": value,
                            "headers_observed": {
                                name: page.header(name)
                                for name in (
                                    "server",
                                    "x-powered-by",
                                    "x-aspnet-version",
                                    "x-debug-token",
                                )
                                if page.header(name)
                            },
                        },
                        reproduction=curl(page.url),
                        remediation=(
                            "Remove version banners and debug headers from production responses in the "
                            "web server and framework configuration."
                        ),
                        references=[
                            "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"
                        ],
                        dedupe_discriminator=header_name,
                    )
                )

        reported_pages = 0
        for page in ctx.pages:
            if page.is_html:
                generator = _GENERATOR.search(page.text[:100_000])
                if generator and _VERSION.search(generator.group(1)):
                    observations.append(
                        Observation(
                            key="generator_version_disclosure",
                            title="Generator metadata discloses a software version",
                            category="disclosure",
                            severity=severity_for(ctx, Severity.LOW, Severity.INFO),
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                f"A generator meta tag reports `{generator.group(1)}`. Exact versions let "
                                "attackers target known issues without active probing."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence={
                                "page": page.url,
                                "generator": generator.group(1)[:200],
                            },
                            reproduction=curl(page.url),
                            remediation="Remove version information from generator metadata.",
                            references=[
                                "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"
                            ],
                            dedupe_discriminator="generator",
                        )
                    )

                stack = next(
                    (sig for sig in _ERROR_SIGNATURES if sig.lower() in page.text.lower()), None
                )
                if stack:
                    observations.append(
                        Observation(
                            key="page_error_disclosure",
                            title="Page response contains framework error details",
                            category="disclosure",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                f"The response for {page.path} contains an error signature "
                                f"({stack!r}). Verbose errors expose internal paths and control flow."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence={
                                "page": page.url,
                                "status": page.status_code,
                                "signature": stack,
                                "excerpt": redact_text(page.text, limit=1200),
                            },
                            reproduction=curl(page.url),
                            remediation="Disable debug output and return generic error pages in production.",
                            references=["https://owasp.org/www-community/Improper_Error_Handling"],
                            dedupe_discriminator=f"error:{page.path}",
                        )
                    )

                source_map = _SOURCE_MAP.search(page.text[:200_000])
                if source_map:
                    observations.append(
                        Observation(
                            key="source_map_reference",
                            title="JavaScript source map is referenced",
                            category="disclosure",
                            severity=Severity.INFO,
                            confidence=Confidence.HIGH,
                            verification=Verification.POTENTIAL,
                            description=(
                                f"A sourceMappingURL reference was found ({source_map.group(1)}). If the "
                                "map is published it exposes original source code and comments."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence={
                                "page": page.url,
                                "source_mapping_url": source_map.group(1)[:500],
                            },
                            reproduction=curl(page.url),
                            remediation="Do not publish source maps in production; upload them to error monitoring only.",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Tools/Debugger/How_to/Use_a_source_map"
                            ],
                            dedupe_discriminator="source-map",
                        )
                    )

                interesting = [
                    comment for comment in page.comments if _INTERESTING_COMMENT.search(comment)
                ]
                if interesting and reported_pages < 3:
                    reported_pages += 1
                    observations.append(
                        Observation(
                            key="sensitive_html_comment",
                            title="HTML comments contain development or secret-related hints",
                            category="disclosure",
                            severity=Severity.LOW,
                            confidence=Confidence.LOW,
                            verification=Verification.POTENTIAL,
                            description=(
                                "HTML comments mention development, debug or secret-related terms. "
                                "Comments are visible to every client and often leak internal context."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence={
                                "page": page.url,
                                "comments": interesting[:5],
                            },
                            reproduction=curl(page.url),
                            remediation="Strip comments from production templates and review them for sensitive content.",
                            references=["https://owasp.org/www-community/Improper_Error_Handling"],
                            dedupe_discriminator=f"comments:{page.path}",
                        )
                    )

        if not observations:
            notes.append("no passive information disclosure signals were observed")
        return PluginOutput(observations=observations, notes=notes)
