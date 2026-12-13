"""CORS policy review using a single unambiguous probe origin."""

from __future__ import annotations

from typing import ClassVar
from urllib.parse import urlsplit

from sentinelforge.core.errors import ScopeViolation, TargetUnreachable
from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.helpers import curl

PROBE_ORIGIN = "https://sentinelforge.invalid"


class CorsPolicyPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="cors_policy",
        name="CORS policy review",
        version="1.0.0",
        description=(
            "Sends a GET request with a clearly non-production Origin header to a bounded set of "
            "discovered endpoints and evaluates Access-Control-Allow-Origin/Credentials combinations."
        ),
        category="cors",
        order=40,
        documentation="docs/PLUGINS.md#cors-policy",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        observations: list[Observation] = []
        candidates = self._candidates(ctx)
        notes: list[str] = []
        if not candidates:
            return PluginOutput(notes=["no endpoints suitable for a CORS probe"])
        for url in candidates:
            try:
                response = await ctx.get(
                    url, headers={"Origin": PROBE_ORIGIN}, allow_redirects=False
                )
            except (TargetUnreachable, ScopeViolation) as exc:
                notes.append(f"CORS probe skipped for {url}: {exc}")
                continue
            acao = response.header("access-control-allow-origin")
            acac = (response.header("access-control-allow-credentials") or "").lower() == "true"
            if not acao:
                continue
            wildcard = acao.strip() == "*"
            reflected = acao.strip().rstrip("/") == PROBE_ORIGIN
            null_origin = acao.strip().lower() == "null"
            acam = response.header("access-control-allow-methods")
            evidence = {
                "request_origin": PROBE_ORIGIN,
                "status": response.status_code,
                "access_control_allow_origin": acao,
                "access_control_allow_credentials": acac,
                "access_control_allow_methods": acam,
                "vary": response.header("vary"),
            }
            reproduction = curl(url, headers={"Origin": PROBE_ORIGIN})

            if wildcard and acac:
                observations.append(
                    Observation(
                        key="cors_wildcard_with_credentials",
                        title="CORS allows any origin together with credentials",
                        category="cors",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "The endpoint returns `Access-Control-Allow-Origin: *` and "
                            "`Access-Control-Allow-Credentials: true`. Browsers reject this exact "
                            "combination, but its presence indicates the CORS policy is not "
                            "understood and is likely to be widened incorrectly."
                        ),
                        endpoint=url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation=(
                            "Never combine a wildcard origin with credentials. Maintain an explicit "
                            "allowlist of trusted origins and echo only exact matches."
                        ),
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
                        dedupe_discriminator="wildcard-credentials",
                    )
                )
            elif (reflected or null_origin) and acac:
                observations.append(
                    Observation(
                        key="cors_reflected_origin_with_credentials",
                        title="CORS reflects arbitrary origins with credentials enabled",
                        category="cors",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "The endpoint echoes the supplied Origin and allows credentials. Any "
                            "origin can therefore make authenticated cross-site requests and read "
                            "responses, which is a direct data-exfiltration path."
                        ),
                        endpoint=url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation=(
                            "Validate Origin against a strict allowlist and return a fixed origin; "
                            "never reflect arbitrary input. Restrict credentialed CORS to endpoints "
                            "that genuinely require it."
                        ),
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
                            "https://portswigger.net/web-security/cors",
                        ],
                        dedupe_discriminator="reflected-credentials",
                    )
                )
            elif reflected:
                observations.append(
                    Observation(
                        key="cors_reflected_origin",
                        title="CORS reflects arbitrary origins",
                        category="cors",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        verification=Verification.CONFIRMED,
                        description=(
                            "The endpoint echoes an arbitrary Origin in Access-Control-Allow-Origin. "
                            "Without credentials the impact is limited to data that is already public, "
                            "but reflection usually indicates allowlist validation is missing."
                        ),
                        endpoint=url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation=(
                            "Validate the Origin header against an explicit allowlist and return a "
                            "fixed value only for known origins."
                        ),
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
                        dedupe_discriminator="reflected",
                    )
                )
            elif wildcard:
                observations.append(
                    Observation(
                        key="cors_wildcard_origin",
                        title="CORS permits requests from any origin",
                        category="cors",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        verification=Verification.POTENTIAL,
                        description=(
                            "The endpoint returns `Access-Control-Allow-Origin: *`. This is expected "
                            "for deliberately public APIs, but should be confirmed as intentional if "
                            "the data is not public."
                        ),
                        endpoint=url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation=(
                            "If the endpoint is not public, replace the wildcard with an explicit "
                            "origin allowlist."
                        ),
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
                        dedupe_discriminator="wildcard",
                    )
                )
            if (
                reflected
                and acam
                and any(method in acam.upper().split(",") for method in ("PUT", "DELETE", "PATCH"))
            ):
                observations.append(
                    Observation(
                        key="cors_permits_state_changing_methods",
                        title="Reflected CORS origin is combined with state-changing methods",
                        category="cors",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        verification=Verification.POTENTIAL,
                        description=(
                            "The CORS policy reflects arbitrary origins and advertises PUT/DELETE/PATCH. "
                            "Combined with credentials this widens cross-site modification of data."
                        ),
                        endpoint=url,
                        asset=ctx.target.host,
                        evidence=evidence,
                        reproduction=reproduction,
                        remediation="Use a strict origin allowlist and advertise only required methods.",
                        references=["https://portswigger.net/web-security/cors"],
                        dedupe_discriminator=f"methods:{acam}",
                    )
                )
        if not observations:
            notes.append("no permissive CORS policy was observed on the probed endpoints")
        return PluginOutput(observations=observations, notes=notes)

    def _candidates(self, ctx: ScanContext) -> list[str]:
        candidates: list[str] = []
        seen_paths: set[str] = set()
        for endpoint in ctx.discovery.endpoints:
            if endpoint.status_code is None or not (200 <= endpoint.status_code < 400):
                continue
            if ctx.discovery.primary and endpoint.url == ctx.discovery.primary.url:
                pass
            path = urlsplit(endpoint.url).path or "/"
            if path in seen_paths:
                continue
            seen_paths.add(path)
            candidates.append(endpoint.url)
            if len(candidates) >= 8:
                break
        return candidates
