"""HTTP security header analysis."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.helpers import (
    curl,
    header_profiles,
    page_evidence,
    security_headers_snapshot,
    severity_for,
)


@dataclass(frozen=True)
class _Rule:
    key: str
    header: str
    title: str
    severity_external: Severity
    severity_internal: Severity
    description: str
    remediation: str
    references: tuple[str, ...] = ()
    https_only: bool = False


_RULES: tuple[_Rule, ...] = (
    _Rule(
        key="missing_csp",
        header="content-security-policy",
        title="Content-Security-Policy header is not set",
        severity_external=Severity.MEDIUM,
        severity_internal=Severity.LOW,
        description=(
            "The response does not declare a Content-Security-Policy. Without a policy the "
            "browser has no restriction on script and resource execution, so a single "
            "injection flaw is more likely to become script execution."
        ),
        remediation=(
            "Deploy a restrictive Content-Security-Policy that defaults to 'self', avoids "
            "unsafe-inline/unsafe-eval, and uses nonces or hashes for legitimate inline scripts. "
            "Roll out in report-only mode first and monitor violations."
        ),
        references=("https://owasp.org/www-project-secure-headers/",),
    ),
    _Rule(
        key="missing_hsts",
        header="strict-transport-security",
        title="Strict-Transport-Security header is not set",
        severity_external=Severity.MEDIUM,
        severity_internal=Severity.LOW,
        description=(
            "HTTPS responses do not include Strict-Transport-Security, so a browser may still "
            "attempt plaintext HTTP on the next visit and expose the session to interception."
        ),
        remediation=(
            "Return `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all "
            "HTTPS responses after confirming the whole site is HTTPS-only."
        ),
        references=(
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
        ),
        https_only=True,
    ),
    _Rule(
        key="missing_nosniff",
        header="x-content-type-options",
        title="X-Content-Type-Options: nosniff is missing",
        severity_external=Severity.LOW,
        severity_internal=Severity.LOW,
        description=(
            "Without `nosniff`, browsers may MIME-sniff responses and execute content as a "
            "different type than declared, which can turn an upload or data endpoint into script."
        ),
        remediation="Send `X-Content-Type-Options: nosniff` on every response.",
        references=(
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        ),
    ),
    _Rule(
        key="missing_referrer_policy",
        header="referrer-policy",
        title="Referrer-Policy header is not set",
        severity_external=Severity.LOW,
        severity_internal=Severity.LOW,
        description=(
            "The response does not restrict the Referer header. URLs containing tokens or "
            "identifiers can leak to third-party origins through outbound links."
        ),
        remediation="Send `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
        references=("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",),
    ),
    _Rule(
        key="missing_permissions_policy",
        header="permissions-policy",
        title="Permissions-Policy header is not set",
        severity_external=Severity.INFO,
        severity_internal=Severity.INFO,
        description=(
            "No Permissions-Policy is declared, so powerful browser features (camera, "
            "microphone, geolocation) are not explicitly disabled for embedded content."
        ),
        remediation="Disable unused browser features, for example `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
        references=(
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        ),
    ),
    _Rule(
        key="missing_coop",
        header="cross-origin-opener-policy",
        title="Cross-Origin-Opener-Policy header is not set",
        severity_external=Severity.INFO,
        severity_internal=Severity.INFO,
        description=(
            "Cross-Origin-Opener-Policy is absent. Isolating the browsing context reduces the "
            "impact of cross-window attacks and speculative side channels."
        ),
        remediation="Send `Cross-Origin-Opener-Policy: same-origin` where popup-based OAuth flows allow it.",
        references=(
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
        ),
    ),
)

_FRAMING_REFERENCES = (
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors",
)


class SecurityHeadersPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="security_headers",
        name="Security header analysis",
        version="1.0.0",
        description=(
            "Checks CSP, HSTS, anti-sniffing, framing, referrer and browser-feature headers on "
            "discovered HTML responses. Groups identical header postures to avoid duplicate findings."
        ),
        category="headers",
        order=10,
        documentation="docs/PLUGINS.md#security-headers",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        observations: list[Observation] = []
        pages = [page for page in ctx.pages if page.is_html][:20]
        for profile in header_profiles(pages):
            sample = profile.sample
            scheme = sample.url.split(":", 1)[0].lower()
            observed = security_headers_snapshot(sample)
            for rule in _RULES:
                if rule.https_only and scheme != "https":
                    continue
                if profile.headers.get(rule.header):
                    continue
                observations.append(
                    Observation(
                        key=rule.key,
                        title=rule.title,
                        category="security-headers",
                        severity=severity_for(ctx, rule.severity_external, rule.severity_internal),
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=rule.description,
                        endpoint=sample.url,
                        asset=ctx.target.host,
                        evidence=page_evidence(
                            sample,
                            {
                                "missing_header": rule.header,
                                "observed_security_headers": observed,
                                "pages_sharing_posture": len(profile.pages),
                            },
                        ),
                        reproduction=curl(sample.url, method="GET"),
                        remediation=rule.remediation,
                        references=list(rule.references),
                        dedupe_discriminator=rule.header,
                    )
                )

            # Framing protection is satisfied by either X-Frame-Options or CSP frame-ancestors.
            xfo = (sample.header("x-frame-options") or "").strip().upper()
            csp = (sample.header("content-security-policy") or "").lower()
            has_frame_ancestors = "frame-ancestors" in csp
            if not has_frame_ancestors and xfo not in {"DENY", "SAMEORIGIN"}:
                invalid = bool(xfo)
                observations.append(
                    Observation(
                        key="missing_frame_protection" if not invalid else "invalid_frame_options",
                        title=(
                            "Framing protection is missing"
                            if not invalid
                            else "X-Frame-Options uses an invalid or obsolete value"
                        ),
                        category="security-headers",
                        severity=severity_for(ctx, Severity.MEDIUM, Severity.LOW),
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "Neither X-Frame-Options nor CSP frame-ancestors restricts framing, so "
                            "the page can be embedded by third-party origins and used for clickjacking."
                            if not invalid
                            else f"X-Frame-Options is set to {xfo!r}, which modern browsers do not "
                            "enforce as a framing restriction."
                        ),
                        endpoint=sample.url,
                        asset=ctx.target.host,
                        evidence=page_evidence(
                            sample,
                            {
                                "x_frame_options": sample.header("x-frame-options"),
                                "csp_frame_ancestors": has_frame_ancestors,
                            },
                        ),
                        reproduction=curl(sample.url),
                        remediation=(
                            "Send `X-Frame-Options: DENY` (or `SAMEORIGIN` when framing is required) "
                            "and add `frame-ancestors 'none'` to the Content-Security-Policy."
                        ),
                        references=list(_FRAMING_REFERENCES),
                        dedupe_discriminator="framing",
                    )
                )

            # Value-quality checks for headers that are present.
            hsts = sample.header("strict-transport-security")
            if scheme == "https" and hsts is not None:
                max_age = _max_age(hsts)
                if max_age is not None and max_age == 0:
                    observations.append(
                        Observation(
                            key="hsts_max_age_zero",
                            title="Strict-Transport-Security disables itself with max-age=0",
                            category="security-headers",
                            severity=severity_for(ctx, Severity.MEDIUM, Severity.LOW),
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                "The HSTS header is present but uses max-age=0, which tells browsers "
                                "to forget the HSTS policy and permits future plaintext requests."
                            ),
                            endpoint=sample.url,
                            asset=ctx.target.host,
                            evidence=page_evidence(sample, {"strict_transport_security": hsts}),
                            reproduction=curl(sample.url),
                            remediation="Use a positive max-age (at least 15552000, ideally 31536000).",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"
                            ],
                            dedupe_discriminator="hsts-max-age",
                        )
                    )
                elif max_age is not None and max_age < 15_552_000:
                    observations.append(
                        Observation(
                            key="hsts_short_max_age",
                            title="Strict-Transport-Security max-age is shorter than 180 days",
                            category="security-headers",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                f"The HSTS max-age is {max_age} seconds. Short lifetimes leave a window "
                                "in which browsers will still accept plaintext HTTP."
                            ),
                            endpoint=sample.url,
                            asset=ctx.target.host,
                            evidence=page_evidence(sample, {"strict_transport_security": hsts}),
                            reproduction=curl(sample.url),
                            remediation="Raise max-age to 31536000 seconds once HTTPS is guaranteed.",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"
                            ],
                            dedupe_discriminator="hsts-short",
                        )
                    )

            xcto = (sample.header("x-content-type-options") or "").strip().lower()
            if xcto and xcto != "nosniff":
                observations.append(
                    Observation(
                        key="invalid_nosniff",
                        title="X-Content-Type-Options is set to a non-standard value",
                        category="security-headers",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            f"X-Content-Type-Options is {xcto!r}; only `nosniff` is defined and "
                            "enforced by browsers."
                        ),
                        endpoint=sample.url,
                        asset=ctx.target.host,
                        evidence=page_evidence(sample, {"x_content_type_options": xcto}),
                        reproduction=curl(sample.url),
                        remediation="Set `X-Content-Type-Options: nosniff`.",
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"
                        ],
                        dedupe_discriminator="xcto",
                    )
                )

            referrer = (sample.header("referrer-policy") or "").strip().lower()
            if referrer == "unsafe-url":
                observations.append(
                    Observation(
                        key="unsafe_referrer_policy",
                        title="Referrer-Policy sends full URLs to other origins",
                        category="security-headers",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "`unsafe-url` sends the full URL, including path and query, as the Referer "
                            "on cross-origin requests. Tokens embedded in URLs can leak."
                        ),
                        endpoint=sample.url,
                        asset=ctx.target.host,
                        evidence=page_evidence(sample, {"referrer_policy": referrer}),
                        reproduction=curl(sample.url),
                        remediation="Use `strict-origin-when-cross-origin` or `no-referrer`.",
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"
                        ],
                        dedupe_discriminator="referrer-unsafe",
                    )
                )

        if not observations:
            return PluginOutput(notes=["all checked security headers were present and valid"])
        return PluginOutput(observations=observations)


def _max_age(value: str) -> int | None:
    for part in value.split(";"):
        name, _, raw = part.strip().partition("=")
        if name.strip().lower() == "max-age":
            try:
                return int(raw.strip())
            except ValueError:
                return None
    return None
