"""Content-Security-Policy quality analysis (presence is handled by the header plugin)."""

from __future__ import annotations

from typing import ClassVar

from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.discovery import PageRecord
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.helpers import curl, severity_for


class CSPPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="content_security_policy",
        name="Content-Security-Policy analysis",
        version="1.0.0",
        description=(
            "Parses enforcing and report-only CSP policies, flagging unsafe sources, missing "
            "restrictions and policies that are observed but not enforced."
        ),
        category="headers",
        order=50,
        documentation="docs/PLUGINS.md#content-security-policy",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        observations: list[Observation] = []
        seen_values: set[tuple[str, ...]] = set()
        for page in ctx.pages:
            policies = [value for value in page.header_all("content-security-policy") if value]
            report_only = [
                value for value in page.header_all("content-security-policy-report-only") if value
            ]
            key = tuple([*policies, "|", *report_only])
            if key in seen_values:
                continue
            seen_values.add(key)

            if report_only and not policies:
                observations.append(
                    Observation(
                        key="csp_report_only",
                        title="Content-Security-Policy is report-only and not enforced",
                        category="security-headers",
                        severity=severity_for(ctx, Severity.MEDIUM, Severity.LOW),
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "A Content-Security-Policy-Report-Only header is present but no enforcing "
                            "Content-Security-Policy is returned. Report-only policies observe "
                            "violations without blocking them."
                        ),
                        endpoint=page.url,
                        asset=ctx.target.host,
                        evidence={
                            "page": page.url,
                            "report_only_policies": report_only,
                            "enforcing_policies": policies,
                        },
                        reproduction=curl(page.url),
                        remediation=(
                            "After validating the report data, send the policy as "
                            "Content-Security-Policy so violations are actually blocked."
                        ),
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
                        dedupe_discriminator="report-only",
                    )
                )
                continue
            if not policies:
                continue

            directives = _parse_policies(policies)
            script_sources = directives.get("script-src") or directives.get("default-src") or []
            has_nonce_or_hash = any(
                source.startswith("'nonce-")
                or source.startswith("'sha256-")
                or source.startswith("'sha384-")
                for source in script_sources
            )
            evidence = {
                "page": page.url,
                "policies": policies,
                "directives": {name: values for name, values in directives.items()},
            }
            reproduction = curl(page.url)

            if not script_sources:
                observations.append(
                    Observation(
                        key="csp_missing_script_restriction",
                        title="CSP does not restrict script sources",
                        category="security-headers",
                        severity=severity_for(ctx, Severity.MEDIUM, Severity.LOW),
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "The policy defines neither script-src nor default-src, so script execution "
                            "is unrestricted. Other directives do not mitigate script injection."
                        ),
                        endpoint=page.url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation="Add `script-src 'self'` (with nonces/hashes as needed) or a restrictive default-src.",
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
                        dedupe_discriminator="script-restriction",
                    )
                )
            else:
                if "unsafe-inline" in script_sources:
                    severity = (
                        Severity.LOW
                        if has_nonce_or_hash
                        else severity_for(ctx, Severity.MEDIUM, Severity.LOW)
                    )
                    observations.append(
                        Observation(
                            key="csp_unsafe_inline",
                            title="CSP permits inline scripts with 'unsafe-inline'",
                            category="security-headers",
                            severity=severity,
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                "The policy includes `'unsafe-inline'`, so injected inline script tags are "
                                "allowed to execute. "
                                + (
                                    "A nonce or hash is also present; per CSP3 browsers ignore "
                                    "unsafe-inline when a nonce/hash is supplied, which makes the policy "
                                    "inconsistent but limits the practical impact."
                                    if has_nonce_or_hash
                                    else "This defeats the primary XSS mitigation of CSP."
                                )
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence=evidence,
                            reproduction=reproduction,
                            remediation=(
                                "Remove `'unsafe-inline'` and use nonces or hashes for required inline "
                                "scripts, or move scripts to external files."
                            ),
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src"
                            ],
                            dedupe_discriminator="unsafe-inline",
                        )
                    )
                if "unsafe-eval" in script_sources:
                    observations.append(
                        Observation(
                            key="csp_unsafe_eval",
                            title="CSP permits eval() with 'unsafe-eval'",
                            category="security-headers",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                "`'unsafe-eval'` allows string-to-code compilation (eval, Function, "
                                "setTimeout(string)). It removes a significant layer of XSS mitigation."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence=evidence,
                            reproduction=reproduction,
                            remediation="Remove 'unsafe-eval' and refactor code that relies on dynamic evaluation.",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src"
                            ],
                            dedupe_discriminator="unsafe-eval",
                        )
                    )
                broad = [
                    source
                    for source in script_sources
                    if source in {"*", "http:", "https:", "data:", "blob:"}
                ]
                if broad:
                    observations.append(
                        Observation(
                            key="csp_broad_script_sources",
                            title="CSP allows script from broad or scheme-wide sources",
                            category="security-headers",
                            severity=severity_for(ctx, Severity.MEDIUM, Severity.LOW),
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                "The script policy contains wildcard or scheme-wide sources "
                                f"({', '.join(broad)}), which allow script from arbitrary hosts."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence={**evidence, "broad_sources": broad},
                            reproduction=reproduction,
                            remediation="List only the specific script origins required by the application.",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src"
                            ],
                            dedupe_discriminator="broad-sources",
                        )
                    )

            if "base-uri" not in directives:
                observations.append(
                    Observation(
                        key="csp_missing_base_uri",
                        title="CSP does not restrict base-uri",
                        category="security-headers",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "Without `base-uri`, an injected `<base>` tag can redirect relative script "
                            "and form URLs to an attacker-controlled origin."
                        ),
                        endpoint=page.url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation="Add `base-uri 'none'` (or 'self').",
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/base-uri"
                        ],
                        dedupe_discriminator="base-uri",
                    )
                )
            if "object-src" not in directives and "default-src" not in directives:
                observations.append(
                    Observation(
                        key="csp_missing_object_src",
                        title="CSP does not restrict plugin/object content",
                        category="security-headers",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "Neither `object-src` nor `default-src` is defined, so legacy plugin "
                            "content (object/embed/applet) is unrestricted."
                        ),
                        endpoint=page.url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation="Add `object-src 'none'`.",
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/object-src"
                        ],
                        dedupe_discriminator="object-src",
                    )
                )
            if "frame-ancestors" not in directives:
                observations.append(
                    Observation(
                        key="csp_missing_frame_ancestors",
                        title="CSP does not declare frame-ancestors",
                        category="security-headers",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "No `frame-ancestors` directive is present. Framing may still be blocked by "
                            "X-Frame-Options; see the framing-protection finding for the combined check."
                        ),
                        endpoint=page.url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation="Add `frame-ancestors 'none'` when the page must not be framed.",
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors"
                        ],
                        dedupe_discriminator="frame-ancestors",
                    )
                )
            if page.url.startswith("https://") and "upgrade-insecure-requests" not in directives:
                observations.append(
                    Observation(
                        key="csp_missing_upgrade_insecure",
                        title="CSP does not upgrade insecure subresource requests",
                        category="security-headers",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "`upgrade-insecure-requests` is absent. Any remaining http:// subresource "
                            "will be requested over plaintext instead of being upgraded."
                        ),
                        endpoint=page.url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation="Add `upgrade-insecure-requests` after confirming all subresources support HTTPS.",
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/upgrade-insecure-requests"
                        ],
                        dedupe_discriminator="upgrade-insecure",
                    )
                )

        return PluginOutput(
            observations=observations,
            notes=[f"evaluated {len(seen_values)} distinct CSP configuration(s)"],
        )


def _parse_policies(policies: list[str]) -> dict[str, list[str]]:
    """Union directives from multiple enforcing policies (all policies apply)."""
    directives: dict[str, list[str]] = {}
    for policy in policies:
        for part in policy.split(";"):
            tokens = part.split()
            if not tokens:
                continue
            name = tokens[0].lower()
            values = [token.strip() for token in tokens[1:]]
            directives.setdefault(name, [])
            for value in values:
                if value not in directives[name]:
                    directives[name].append(value)
    return directives


def _csp_pages(ctx: ScanContext) -> list[PageRecord]:
    return [page for page in ctx.pages if page.header("content-security-policy")]
