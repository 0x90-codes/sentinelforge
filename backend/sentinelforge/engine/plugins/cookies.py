"""Cookie attribute analysis. Cookie values never leave the response."""

from __future__ import annotations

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
    is_session_cookie,
    parse_set_cookie,
    severity_for,
)


class CookieSecurityPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="cookie_security",
        name="Cookie security attributes",
        version="1.0.0",
        description=(
            "Audits Set-Cookie attributes (Secure, HttpOnly, SameSite, cookie prefixes) for every "
            "cookie observed during discovery. Values are always redacted."
        ),
        category="session",
        order=30,
        documentation="docs/PLUGINS.md#cookie-security",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        observations: list[Observation] = []
        seen: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
        for page in ctx.pages[:15]:
            scheme = page.url.split(":", 1)[0].lower()
            for raw in page.header_all("set-cookie"):
                cookie = parse_set_cookie(raw)
                if cookie is None:
                    continue
                signature = (cookie.name, tuple(sorted(cookie.attributes.items())))
                if signature in seen:
                    continue
                seen.add(signature)
                session_cookie = is_session_cookie(cookie.name)
                sanitized = cookie.sanitized()
                evidence = {
                    "page": page.url,
                    "cookie_name": cookie.name,
                    "attributes": cookie.attributes,
                    "set_cookie_redacted": sanitized,
                    "scheme": scheme,
                }
                reproduction = f"curl -sS -D - -o /dev/null '{page.url}' | grep -i '^set-cookie:'"

                if scheme == "https" and not cookie.secure:
                    observations.append(
                        Observation(
                            key="cookie_missing_secure",
                            title=f"Cookie '{cookie.name}' lacks the Secure attribute",
                            category="session",
                            severity=severity_for(
                                ctx,
                                Severity.MEDIUM if session_cookie else Severity.LOW,
                                Severity.LOW,
                            ),
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                f"The cookie `{cookie.name}` can be sent over plaintext HTTP because "
                                "Secure is not set. Session cookies without Secure are exposed to "
                                "network interception and cookie-injection attacks."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence=evidence,
                            reproduction=reproduction,
                            remediation=(
                                "Add `Secure` to the cookie. For cookies that must not be sent by "
                                "scripts also add `HttpOnly`, and use the `__Host-` prefix where possible."
                            ),
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#security",
                                "https://owasp.org/www-community/controls/SecureCookieAttribute",
                            ],
                            dedupe_discriminator=cookie.name,
                        )
                    )

                if not cookie.httponly:
                    observations.append(
                        Observation(
                            key="cookie_missing_httponly",
                            title=f"Cookie '{cookie.name}' is readable from JavaScript",
                            category="session",
                            severity=severity_for(
                                ctx,
                                Severity.MEDIUM if session_cookie else Severity.LOW,
                                Severity.LOW,
                            ),
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                f"`{cookie.name}` does not set HttpOnly, so any cross-site scripting "
                                "flaw can read it. Session and authentication cookies should never be "
                                "accessible to script."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence=evidence,
                            reproduction=reproduction,
                            remediation=(
                                "Set `HttpOnly` on session and authentication cookies."
                                if session_cookie
                                else "Set `HttpOnly` unless client-side JavaScript genuinely needs the value."
                            ),
                            references=[
                                "https://owasp.org/www-community/HttpOnly",
                            ],
                            dedupe_discriminator=cookie.name,
                        )
                    )

                samesite = (cookie.samesite or "").lower()
                if samesite == "none" and not cookie.secure:
                    observations.append(
                        Observation(
                            key="cookie_samesite_none_insecure",
                            title=f"Cookie '{cookie.name}' uses SameSite=None without Secure",
                            category="session",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description=(
                                "`SameSite=None` requires `Secure`. Without it the cookie may be "
                                "rejected by modern browsers or sent in cross-site plaintext requests."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence=evidence,
                            reproduction=reproduction,
                            remediation="Either add `Secure` or use `SameSite=Lax`/`Strict`.",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite"
                            ],
                            dedupe_discriminator=cookie.name,
                        )
                    )
                elif not samesite:
                    observations.append(
                        Observation(
                            key="cookie_missing_samesite",
                            title=f"Cookie '{cookie.name}' does not declare SameSite",
                            category="session",
                            severity=Severity.LOW if session_cookie else Severity.INFO,
                            confidence=Confidence.HIGH,
                            verification=Verification.POTENTIAL,
                            description=(
                                f"`{cookie.name}` has no explicit SameSite attribute. Browser defaults "
                                "vary, and a permissive value weakens cross-site request forgery defences."
                            ),
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence=evidence,
                            reproduction=reproduction,
                            remediation="Declare `SameSite=Lax` (or `Strict` where practical).",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite"
                            ],
                            dedupe_discriminator=cookie.name,
                        )
                    )

                lowered_name = cookie.name.lower()
                if lowered_name.startswith("__host-"):
                    path = cookie.attributes.get("path", "")
                    if not cookie.secure or path != "/" or "domain" in cookie.attributes:
                        observations.append(
                            Observation(
                                key="cookie_prefix_violation",
                                title=f"Cookie '{cookie.name}' violates the __Host- prefix contract",
                                category="session",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                verification=Verification.CONFIRMED,
                                description=(
                                    "The `__Host-` prefix requires Secure, Path=/ and no Domain "
                                    "attribute. A browser will reject a cookie that does not comply, "
                                    "which can break session handling."
                                ),
                                endpoint=page.url,
                                asset=ctx.target.host,
                                evidence=evidence,
                                reproduction=reproduction,
                                remediation="Set Secure, Path=/ and remove Domain for __Host- cookies.",
                                references=[
                                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#cookie_prefixes"
                                ],
                                dedupe_discriminator=cookie.name,
                            )
                        )
                elif lowered_name.startswith("__secure-") and not cookie.secure:
                    observations.append(
                        Observation(
                            key="cookie_prefix_violation",
                            title=f"Cookie '{cookie.name}' violates the __Secure- prefix contract",
                            category="session",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            verification=Verification.CONFIRMED,
                            description="The `__Secure-` prefix requires the Secure attribute.",
                            endpoint=page.url,
                            asset=ctx.target.host,
                            evidence=evidence,
                            reproduction=reproduction,
                            remediation="Add Secure to the cookie.",
                            references=[
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#cookie_prefixes"
                            ],
                            dedupe_discriminator=cookie.name,
                        )
                    )

        if not observations:
            return PluginOutput(notes=["no insecure cookie attributes were observed"])
        return PluginOutput(observations=observations)
