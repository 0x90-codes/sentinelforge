"""TLS configuration assessment.

The plugin opens read-only TLS connections to the already-validated IP and records the
negotiated protocol, cipher and certificate.  It never sends application data.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from sentinelforge.core.errors import PluginFailure, TargetUnreachable
from sentinelforge.core.logging import get_logger
from sentinelforge.core.redaction import redact_text
from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.helpers import severity_for

log = get_logger("plugins.tls")

_WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")
_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}


@dataclass
class _TlsResult:
    protocol: str
    cipher: tuple[str, str, int]
    der_certificate: bytes | None
    verify_error: str | None


class TlsConfigurationPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="tls_configuration",
        name="TLS configuration",
        version="1.0.0",
        description=(
            "Inspects the TLS certificate, negotiated protocol and cipher of HTTPS targets. "
            "Flags invalid or expiring certificates, obsolete protocol versions and weak ciphers."
        ),
        category="transport",
        order=20,
        requires=(),
        documentation="docs/PLUGINS.md#tls-configuration",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        parts = urlsplit(ctx.guard.descriptor.base_url)
        host = ctx.guard.descriptor.host
        port = ctx.guard.descriptor.port
        observations: list[Observation] = []
        notes: list[str] = []

        if parts.scheme != "https":
            observations.append(
                Observation(
                    key="plaintext_http",
                    title="Target is served over plaintext HTTP",
                    category="transport",
                    severity=severity_for(ctx, Severity.MEDIUM, Severity.INFO),
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        "The assessment scope uses http://. Traffic, session cookies and credentials "
                        "can be read or modified by anyone on the network path."
                    ),
                    endpoint=ctx.guard.descriptor.base_url,
                    asset=host,
                    evidence={
                        "scheme": parts.scheme,
                        "url": ctx.guard.descriptor.base_url,
                        "note": "TLS-specific checks were not performed for a plaintext target.",
                    },
                    reproduction=f"curl -sS -D - {ctx.guard.descriptor.base_url} -o /dev/null",
                    remediation=(
                        "Serve the application exclusively over HTTPS, redirect HTTP to HTTPS and "
                        "enable HSTS after confirming all subresources use HTTPS."
                    ),
                    references=[
                        "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure"
                    ],
                    dedupe_discriminator="http",
                )
            )
            return PluginOutput(observations=observations, notes=notes)

        try:
            verified = await self._probe(ctx, verify=True)
        except (ssl.SSLError, OSError) as exc:
            log.info("tls_verified_probe_failed", extra={"error": str(exc)})
            verified = None
        try:
            unverified = await self._probe(ctx, verify=False)
        except (ssl.SSLError, OSError, TargetUnreachable) as exc:
            raise PluginFailure(f"TLS handshake failed for {host}:{port}") from exc

        if unverified is None:
            raise PluginFailure(f"TLS handshake produced no certificate for {host}:{port}")

        cert_info = _certificate_info(unverified.der_certificate)
        verify_error = verified.verify_error if verified else "TLS certificate verification failed"
        if verified is None and verify_error is None:
            verify_error = "TLS certificate verification failed"

        if verify_error:
            reason = _classify_verify_error(verify_error)
            observations.append(
                Observation(
                    key="invalid_certificate",
                    title=_verify_title(reason),
                    category="transport",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        f"TLS certificate validation failed ({reason}). Clients cannot verify that "
                        "they are communicating with the intended service, and browsers will show a "
                        "certificate warning unless the certificate is explicitly trusted."
                    ),
                    endpoint=ctx.guard.descriptor.base_url,
                    asset=host,
                    evidence={
                        "url": ctx.guard.descriptor.base_url,
                        "verification_error": redact_text(verify_error, limit=500),
                        "reason": reason,
                        "certificate": cert_info,
                    },
                    reproduction=(
                        f"openssl s_client -connect {host}:{port} -servername {host} < /dev/null "
                        "2>&1 | head -40"
                    ),
                    remediation=(
                        "Install a certificate issued by a publicly trusted CA (or the organisation's "
                        "trusted internal CA) whose subject/SAN covers this hostname, and keep the "
                        "chain complete."
                    ),
                    references=[
                        "https://owasp.org/www-community/controls/Certificate_and_Public_Key_Pinning"
                    ],
                    metadata={"reason": reason},
                    dedupe_discriminator=reason,
                )
            )

        days_left = cert_info.get("days_until_expiry")
        if isinstance(days_left, int) and days_left <= 30:
            severity = Severity.HIGH if days_left <= 7 else Severity.MEDIUM
            observations.append(
                Observation(
                    key="certificate_expiring",
                    title="TLS certificate expires soon"
                    if days_left >= 0
                    else "TLS certificate has expired",
                    category="transport",
                    severity=severity,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        f"The leaf certificate expires in {days_left} day(s) "
                        f"({cert_info.get('not_after')}). Automated renewal may be failing."
                    ),
                    endpoint=ctx.guard.descriptor.base_url,
                    asset=host,
                    evidence={"url": ctx.guard.descriptor.base_url, "certificate": cert_info},
                    reproduction=(
                        f"echo | openssl s_client -connect {host}:{port} -servername {host} "
                        "2>/dev/null | openssl x509 -noout -dates"
                    ),
                    remediation="Renew the certificate and verify the automated renewal path.",
                    references=["https://letsencrypt.org/docs/expiration-emails/"],
                    dedupe_discriminator="expiry",
                )
            )

        protocol = unverified.protocol
        if protocol in _WEAK_PROTOCOLS:
            observations.append(
                Observation(
                    key="weak_tls_protocol",
                    title=f"Obsolete TLS protocol is accepted ({protocol})",
                    category="transport",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        f"The server negotiated {protocol}, which is deprecated and vulnerable to "
                        "known downgrade and padding-oracle attacks."
                    ),
                    endpoint=ctx.guard.descriptor.base_url,
                    asset=host,
                    evidence={"protocol": protocol, "cipher": unverified.cipher[0]},
                    reproduction=(
                        f"openssl s_client -connect {host}:{port} -servername {host} "
                        f"-{protocol.replace('TLSv', 'tls1_').replace('.', '_')}"
                    ),
                    remediation="Require TLS 1.2 or newer and disable TLS 1.0/1.1 at the listener.",
                    references=["https://datatracker.ietf.org/doc/rfc8996/"],
                    dedupe_discriminator=protocol,
                )
            )

        # Probe explicitly for TLS 1.0/1.1 support when the default handshake chose a modern version.
        legacy = await self._probe_legacy(ctx)
        if legacy is not None:
            observations.append(
                Observation(
                    key="legacy_tls_supported",
                    title=f"Server accepts legacy TLS ({legacy.protocol})",
                    category="transport",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        f"A handshake restricted to TLS 1.0/1.1 succeeded using {legacy.protocol}, even "
                        "though modern clients normally negotiate TLS 1.2 or 1.3."
                    ),
                    endpoint=ctx.guard.descriptor.base_url,
                    asset=host,
                    evidence={"negotiated_protocol": legacy.protocol, "cipher": legacy.cipher[0]},
                    reproduction=(
                        f"openssl s_client -connect {host}:{port} -servername {host} -tls1_1"
                    ),
                    remediation="Disable TLS 1.0 and TLS 1.1; require TLS 1.2+ with modern cipher suites.",
                    references=["https://datatracker.ietf.org/doc/rfc8996/"],
                    dedupe_discriminator="legacy-probe",
                )
            )

        cipher_name = unverified.cipher[0]
        if any(marker in cipher_name.upper() for marker in _WEAK_CIPHER_MARKERS):
            observations.append(
                Observation(
                    key="weak_cipher_suite",
                    title=f"Weak TLS cipher negotiated ({cipher_name})",
                    category="transport",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        f"The negotiated cipher suite {cipher_name} uses primitives considered weak "
                        "or deprecated for HTTPS."
                    ),
                    endpoint=ctx.guard.descriptor.base_url,
                    asset=host,
                    evidence={"cipher": list(unverified.cipher)},
                    reproduction=f"nmap --script ssl-enum-ciphers -p {port} {host}",
                    remediation="Restrict the listener to AEAD cipher suites (AES-GCM/ChaCha20-Poly1305).",
                    references=[
                        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
                    ],
                    dedupe_discriminator=cipher_name,
                )
            )

        if not observations:
            notes.append(
                f"TLS verification succeeded; negotiated {unverified.protocol} with {cipher_name}."
            )
        return PluginOutput(observations=observations, notes=notes)

    async def _probe(self, ctx: ScanContext, *, verify: bool) -> _TlsResult | None:
        host = ctx.guard.descriptor.host
        port = ctx.guard.descriptor.port
        addresses = await ctx.guard.resolve(host, port)
        ip = next((addr for addr in addresses if ":" not in addr), addresses[0])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = verify
        context.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        await ctx.http.acquire_raw_connection(host, port)
        verify_error: str | None = None
        writer = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=ip,
                    port=port,
                    ssl=context,
                    server_hostname=host if context.check_hostname else None,
                ),
                timeout=ctx.settings.request_timeout_seconds,
            )
        except ssl.SSLCertVerificationError as exc:
            if not verify:
                raise
            verify_error = exc.verify_message or str(exc)
            # Retry without verification to collect certificate metadata.
            insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            insecure.check_hostname = False
            insecure.verify_mode = ssl.CERT_NONE
            insecure.minimum_version = ssl.TLSVersion.TLSv1_2
            await ctx.http.acquire_raw_connection(host, port)
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, ssl=insecure, server_hostname=host),
                timeout=ctx.settings.request_timeout_seconds,
            )
        finally:
            pass
        if writer is None:
            raise PluginFailure(f"TLS connection to {host}:{port} failed")
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                raise PluginFailure("TLS socket did not expose SSL metadata")
            result = _TlsResult(
                protocol=ssl_object.version() or "unknown",
                cipher=ssl_object.cipher() or ("unknown", "unknown", 0),
                der_certificate=ssl_object.getpeercert(binary_form=True),
                verify_error=verify_error,
            )
        finally:
            writer.close()
            with contextlib.suppress(TimeoutError, OSError):
                await asyncio.wait_for(writer.wait_closed(), timeout=3.0)
        return result

    async def _probe_legacy(self, ctx: ScanContext) -> _TlsResult | None:
        host = ctx.guard.descriptor.host
        port = ctx.guard.descriptor.port
        addresses = await ctx.guard.resolve(host, port)
        ip = next((addr for addr in addresses if ":" not in addr), addresses[0])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            return None
        try:
            await ctx.http.acquire_raw_connection(host, port)
        except Exception:
            return None
        writer = None
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port, ssl=context, server_hostname=host),
                timeout=ctx.settings.request_timeout_seconds,
            )
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                return None
            return _TlsResult(
                protocol=ssl_object.version() or "unknown",
                cipher=ssl_object.cipher() or ("unknown", "unknown", 0),
                der_certificate=None,
                verify_error=None,
            )
        except (ssl.SSLError, OSError, TimeoutError):
            return None
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(TimeoutError, OSError):
                    await asyncio.wait_for(writer.wait_closed(), timeout=3.0)


def _certificate_info(der: bytes | None) -> dict[str, Any]:
    if not der:
        return {}
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return {}
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:  # pragma: no cover - older cryptography
        not_after = cert.not_valid_after.replace(tzinfo=UTC)
    not_before = getattr(cert, "not_valid_before_utc", None)
    if not_before is None:  # pragma: no cover
        not_before = cert.not_valid_before.replace(tzinfo=UTC)
    now = datetime.now(UTC)
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    return {
        "subject": subject,
        "issuer": issuer,
        "self_signed": subject == issuer,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": (not_after - now).days,
        "san": san[:50],
        "serial": format(cert.serial_number, "x"),
        "sha256_fingerprint": fingerprint,
        "signature_algorithm": cert.signature_algorithm_oid._name,
    }


def _classify_verify_error(message: str) -> str:
    lowered = message.lower()
    if "expired" in lowered:
        return "expired"
    if "not yet valid" in lowered or "not valid yet" in lowered:
        return "not_yet_valid"
    if "hostname" in lowered or "doesn't match" in lowered or "not match" in lowered:
        return "hostname_mismatch"
    if "self-signed" in lowered or "self signed" in lowered:
        return "self_signed"
    if "unable to get local issuer" in lowered or "unable to get issuer" in lowered:
        return "untrusted_chain"
    return "untrusted"


def _verify_title(reason: str) -> str:
    return {
        "expired": "TLS certificate has expired",
        "not_yet_valid": "TLS certificate is not yet valid",
        "hostname_mismatch": "TLS certificate does not match the hostname",
        "self_signed": "TLS certificate is self-signed",
        "untrusted_chain": "TLS certificate chain is not trusted",
        "untrusted": "TLS certificate could not be verified",
    }.get(reason, "TLS certificate could not be verified")
