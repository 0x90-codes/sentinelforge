"""Bounded misconfiguration checks: exposed metadata files and verbose errors.

Every probe is a single GET to a fixed, well-known path.  Response bodies for
sensitive-path checks are inspected in memory for a signature and are never stored;
only the signature result and key names are persisted.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import ClassVar
from urllib.parse import urljoin, urlsplit

from sentinelforge.core.errors import BudgetExceeded, ScopeViolation, TargetUnreachable
from sentinelforge.core.redaction import redact_text
from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.http_client import HttpResponse
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    ScanContext,
)
from sentinelforge.engine.plugins.helpers import curl

_ERROR_SIGNATURES = (
    "Traceback (most recent call last)",
    "SQLSTATE[",
    "java.lang.NullPointerException",
    "at org.springframework",
    "Microsoft OLE DB Provider",
    "Warning: mysqli_",
    "Warning: mysql_",
    "Stack trace:",
    "Whoops, looks like something went wrong",
    "DEBUG = True",
)
_SENSITIVE_LINK = (".env", ".sql", ".bak", ".zip", ".tar", ".gz", ".log", ".pem", ".key", ".git")


@dataclass(frozen=True)
class _Probe:
    key: str
    path: str
    title: str
    description: str
    severity: Severity
    remediation: str
    references: tuple[str, ...] = ()


_PROBES = (
    _Probe(
        key="exposed_git_metadata",
        path="/.git/HEAD",
        title="Git metadata is exposed",
        description=(
            "The `.git/HEAD` file is served by the web application. Published repository metadata "
            "allows an attacker to reconstruct source code, configuration and potentially secrets "
            "from the object store."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Deny access to dotfiles and to the .git directory at the web server or reverse proxy, "
            "and deploy build artefacts instead of a checked-out repository."
        ),
        references=("https://owasp.org/www-project-web-security-testing-guide/",),
    ),
    _Probe(
        key="exposed_env_file",
        path="/.env",
        title="Environment file is exposed",
        description=(
            "A file with environment-variable syntax is served at /.env. Such files commonly hold "
            "database credentials, API keys and signing secrets; their exposure can lead to full "
            "application compromise."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Block access to .env files at the web server, store secrets outside the document root, "
            "and rotate every credential that may have been exposed."
        ),
        references=("https://owasp.org/www-community/attacks/Unrestricted_File_Upload",),
    ),
    _Probe(
        key="exposed_server_status",
        path="/server-status",
        title="Server status endpoint is publicly reachable",
        description=(
            "The Apache mod_status page is publicly accessible. It discloses current requests, "
            "client addresses and internal worker information."
        ),
        severity=Severity.MEDIUM,
        remediation="Restrict /server-status to localhost or remove mod_status from public virtual hosts.",
        references=("https://httpd.apache.org/docs/2.4/mod/mod_status.html",),
    ),
    _Probe(
        key="exposed_actuator_env",
        path="/actuator/env",
        title="Spring Boot Actuator environment endpoint is exposed",
        description=(
            "The Actuator /env endpoint returns configuration properties, which frequently include "
            "credentials, connection strings and internal hostnames."
        ),
        severity=Severity.HIGH,
        remediation=(
            "Disable or secure Actuator endpoints, expose them only on management interfaces, and "
            "enable Spring Security authorization for management routes."
        ),
        references=("https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",),
    ),
)


class MisconfigurationPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="security_misconfiguration",
        name="Security misconfiguration",
        version="1.0.0",
        description=(
            "Probes four fixed well-known paths for exposed repository metadata, environment files, "
            "server-status and Actuator endpoints, and checks a non-existent path for verbose errors. "
            "Sensitive response bodies are never persisted."
        ),
        category="misconfiguration",
        order=60,
        requires=(),
        documentation="docs/PLUGINS.md#security-misconfiguration",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        parts = urlsplit(ctx.guard.descriptor.base_url)
        origin = f"{parts.scheme}://{parts.netloc}"
        observations: list[Observation] = []
        notes: list[str] = []

        for probe in _PROBES:
            if ctx.http.budget.remaining < 2:
                notes.append(
                    "request budget reached; remaining misconfiguration probes were skipped"
                )
                break
            url = urljoin(origin + "/", probe.path.lstrip("/"))
            try:
                response = await ctx.get(url, allow_redirects=False, max_bytes=256 * 1024)
            except (TargetUnreachable, ScopeViolation, BudgetExceeded) as exc:
                notes.append(f"probe {probe.path} could not be completed: {exc}")
                continue
            matched, keys = _match_probe(probe.key, response)
            if not matched:
                continue
            evidence: dict[str, object] = {
                "request": {"method": "GET", "url": url},
                "status": response.status_code,
                "content_type": response.content_type,
                "content_length": len(response.body),
                "signature_matched": probe.key,
                "body_stored": False,
            }
            if keys:
                evidence["keys_observed"] = keys
            observations.append(
                Observation(
                    key=probe.key,
                    title=probe.title,
                    category="misconfiguration",
                    severity=probe.severity,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=probe.description,
                    endpoint=url,
                    asset=ctx.target.host,
                    evidence=evidence,
                    reproduction=curl(url),
                    remediation=probe.remediation,
                    references=list(probe.references),
                    dedupe_discriminator=probe.path,
                )
            )

        # Verbose error handling: request a random path that should not exist.
        if ctx.http.budget.remaining >= 2:
            marker = uuid.uuid4().hex[:16]
            url = urljoin(origin + "/", f"sentinelforge-nonexistent-{marker}")
            try:
                response = await ctx.get(url, allow_redirects=False, max_bytes=256 * 1024)
                matched_signature = next(
                    (sig for sig in _ERROR_SIGNATURES if sig.lower() in response.text.lower()),
                    None,
                )
                if matched_signature:
                    excerpt = redact_text(response.text, limit=1200)
                    observations.append(
                        Observation(
                            key="verbose_error_page",
                            title="Application returns verbose error details",
                            category="misconfiguration",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            verification=Verification.CONFIRMED,
                            description=(
                                "A request for a non-existent path returned a framework stack trace or "
                                "database error. Error details reveal file paths, framework versions and "
                                "sometimes query or credential fragments."
                            ),
                            endpoint=url,
                            asset=ctx.target.host,
                            evidence={
                                "status": response.status_code,
                                "content_type": response.content_type,
                                "signature": matched_signature,
                                "excerpt": excerpt,
                            },
                            reproduction=curl(url),
                            remediation=(
                                "Disable debug mode in production, return a generic error page and log "
                                "details server-side with a correlation ID."
                            ),
                            references=["https://owasp.org/www-community/Improper_Error_Handling"],
                            dedupe_discriminator="verbose-error",
                        )
                    )
            except (TargetUnreachable, ScopeViolation, BudgetExceeded) as exc:
                notes.append(f"verbose-error probe could not be completed: {exc}")

        return PluginOutput(observations=observations, notes=notes)


def _match_probe(key: str, response: HttpResponse) -> tuple[bool, list[str]]:
    if response.status_code != 200:
        return False, []
    text = response.text
    if key == "exposed_git_metadata":
        head = text[:512].lstrip()
        return head.startswith("ref:") or "refs/heads/" in head, []
    if key == "exposed_env_file":
        keys = _env_keys(text)
        return len(keys) >= 2, keys
    if key == "exposed_server_status":
        return "apache server status" in text.lower(), []
    if key == "exposed_actuator_env":
        try:
            payload = json.loads(text[:200_000])
        except (ValueError, TypeError):
            return False, []
        if isinstance(payload, dict) and "propertySources" in payload:
            names = []
            for source in payload.get("propertySources", [])[:10]:
                if isinstance(source, dict) and isinstance(source.get("name"), str):
                    names.append(source["name"][:160])
            return True, names
    return False, []


def _env_keys(text: str) -> list[str]:
    keys: list[str] = []
    for line in text.splitlines()[:200]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name = stripped.split("=", 1)[0].strip()
        if name.isupper() and name.replace("_", "").isalnum() and len(name) >= 3:
            keys.append(name)
        if len(keys) >= 20:
            break
    return keys
