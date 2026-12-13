"""Dependency vulnerability auditing for publicly served manifests.

Offline checks use the bundled advisory subset (accurate, version-exact).  Live OSV
lookups are opt-in because they disclose package inventory to a third party.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from importlib.resources import files
from typing import Any, ClassVar
from urllib.parse import urljoin, urlsplit

import httpx

from sentinelforge.core.errors import BudgetExceeded, ScopeViolation, TargetUnreachable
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
from sentinelforge.engine.plugins.helpers import curl
from sentinelforge.engine.versioning import Version, in_range, parse_exact

log = get_logger("plugins.dependencies")

_OSV_ENDPOINT = "https://api.osv.dev/v1/querybatch"
_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([0-9][^\s;#]*)")
_MAX_DEPENDENCIES = 500
_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    manifest: str
    declared: str


@dataclass(frozen=True)
class Advisory:
    id: str
    aliases: tuple[str, ...]
    ecosystem: str
    package: str
    summary: str
    severity: Severity
    fixed: str | None
    reference: str | None
    source: str


class DependencyAuditPlugin(Plugin):
    metadata: ClassVar[PluginMetadata] = PluginMetadata(
        id="dependency_audit",
        name="Dependency vulnerability audit",
        version="1.0.0",
        description=(
            "Reads publicly served package.json/package-lock.json and requirements.txt files, "
            "extracts exact versions and matches them against a bundled advisory subset. "
            "Optional OSV lookups add broader coverage."
        ),
        category="dependencies",
        order=90,
        requires=(),
        documentation="docs/PLUGINS.md#dependency-audit",
    )

    async def run(self, ctx: ScanContext) -> PluginOutput:
        parts = urlsplit(ctx.guard.descriptor.base_url)
        origin = f"{parts.scheme}://{parts.netloc}"
        notes: list[str] = []
        dependencies: dict[tuple[str, str], Dependency] = {}

        manifests = (
            ("package.json", "npm-declared"),
            ("package-lock.json", "npm-lock"),
            ("requirements.txt", "pypi"),
        )
        for filename, kind in manifests:
            url = urljoin(origin + "/", filename)
            try:
                response = await ctx.get(url, allow_redirects=False, max_bytes=1_048_576)
            except (TargetUnreachable, ScopeViolation, BudgetExceeded) as exc:
                notes.append(f"{filename}: not retrieved ({exc})")
                continue
            if response.status_code != 200:
                notes.append(f"{filename}: HTTP {response.status_code}")
                continue
            try:
                parsed = _parse_manifest(kind, response.text, url)
            except ValueError as exc:
                notes.append(f"{filename}: could not parse ({exc})")
                continue
            if not parsed:
                notes.append(f"{filename}: no exact versions found")
                continue
            notes.append(f"{filename}: {len(parsed)} exact dependencies")
            for dependency in parsed:
                key = (dependency.ecosystem, dependency.name.lower())
                existing = dependencies.get(key)
                # Lockfile/requirements entries are authoritative over declared ranges.
                if existing is None or kind in {"npm-lock", "pypi"}:
                    dependencies[key] = dependency

        if not dependencies:
            notes.append("no publicly served dependency manifests with exact versions were found")
            return PluginOutput(notes=notes)

        local = _load_local_advisories()
        matched: dict[tuple[str, str, str], tuple[Dependency, dict[str, Any]]] = {}
        for dependency in dependencies.values():
            version = parse_exact(dependency.version)
            if version is None:
                continue
            for advisory in local:
                if _matches(dependency, version, advisory):
                    matched[(dependency.ecosystem, dependency.name.lower(), advisory["id"])] = (
                        dependency,
                        advisory,
                    )

        osv_notes = []
        if ctx.settings.osv_enabled:
            osv_matches, osv_note = await self._osv_lookup(list(dependencies.values()))
            if osv_note:
                osv_notes.append(osv_note)
            known_ids = {advisory["id"] for advisory in local} | {
                alias for advisory in local for alias in advisory.get("aliases", [])
            }
            for dependency, advisory in osv_matches:
                if advisory["id"] in known_ids or any(
                    alias in known_ids for alias in advisory.get("aliases", [])
                ):
                    continue
                matched[(dependency.ecosystem, dependency.name.lower(), advisory["id"])] = (
                    dependency,
                    advisory,
                )
        else:
            osv_notes.append(
                "OSV live lookup disabled (SENTINELFORGE_OSV_ENABLED=false); offline advisory "
                "subset only"
            )

        observations: list[Observation] = []
        for (ecosystem, package, advisory_id), (dependency, advisory) in sorted(matched.items()):
            fixed = advisory.get("fixed")
            severity = Severity(advisory.get("severity", "medium"))
            aliases = advisory.get("aliases", [])
            reference = (advisory.get("references") or [None])[0]
            observations.append(
                Observation(
                    key="vulnerable_dependency",
                    title=f"Vulnerable dependency: {package} {dependency.version}",
                    category="dependencies",
                    severity=severity,
                    confidence=Confidence.HIGH,
                    verification=Verification.CONFIRMED,
                    description=(
                        f"The served manifest declares {package} {dependency.version}, which is "
                        f"affected by {advisory_id}"
                        + (f" ({', '.join(aliases)})" if aliases else "")
                        + f": {advisory.get('summary', 'known vulnerability')}. "
                        "This finding is based on the declared version in a publicly served manifest; "
                        "the actually deployed build may differ."
                    ),
                    endpoint=dependency.manifest,
                    asset=ctx.target.host,
                    evidence={
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": dependency.version,
                        "manifest": dependency.manifest,
                        "declared_as": dependency.declared,
                        "advisory_id": advisory_id,
                        "aliases": aliases,
                        "fixed_version": fixed,
                        "summary": advisory.get("summary", ""),
                        "source": advisory.get("source", "local"),
                        "body_stored": False,
                    },
                    reproduction=(
                        f"{curl(dependency.manifest)}  # inspect {package} version; "
                        + (
                            f"then compare with {reference}"
                            if reference
                            else "consult the advisory database"
                        )
                    ),
                    remediation=(
                        f"Upgrade {package} to {fixed} or later"
                        if fixed
                        else f"Upgrade {package} to a release that contains the advisory fix"
                    ),
                    references=list(advisory.get("references", [])),
                    dedupe_discriminator=f"{ecosystem}:{package}:{advisory_id}",
                )
            )

        notes.extend(osv_notes)
        notes.append(
            f"audited {len(dependencies)} exact dependencies; {len(observations)} advisory match(es)"
        )
        return PluginOutput(observations=observations, notes=notes)

    async def _osv_lookup(
        self, dependencies: list[Dependency]
    ) -> tuple[list[tuple[Dependency, dict[str, Any]]], str | None]:
        queries = []
        ordered: list[Dependency] = []
        for dependency in dependencies[:_MAX_DEPENDENCIES]:
            queries.append(
                {
                    "package": {"name": dependency.name, "ecosystem": dependency.ecosystem},
                    "version": dependency.version,
                }
            )
            ordered.append(dependency)
        if not queries:
            return [], None
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(10.0), follow_redirects=False, trust_env=False
            ) as client:
                response = await client.post(_OSV_ENDPOINT, json={"queries": queries})
            if response.status_code != 200:
                return [], f"OSV lookup returned HTTP {response.status_code}"
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            return [], f"OSV lookup failed: {redact_text(str(exc), limit=200)}"

        results = payload.get("results", [])
        matches: list[tuple[Dependency, dict[str, Any]]] = []
        for dependency, result in zip(ordered, results, strict=False):
            for vuln in result.get("vulns", []) if isinstance(result, dict) else []:
                advisory = _normalize_osv(vuln, dependency)
                if advisory is not None:
                    matches.append((dependency, advisory))
        return matches, f"OSV lookup returned {len(matches)} match(es)"


def _parse_manifest(kind: str, text: str, url: str) -> list[Dependency]:
    if kind in {"npm-declared", "npm-lock"}:
        try:
            payload = json.loads(text)
        except ValueError as exc:
            raise ValueError("invalid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("manifest is not an object")
        dependencies: list[Dependency] = []
        if kind == "npm-declared":
            for section in ("dependencies", "devDependencies"):
                block = payload.get(section)
                if not isinstance(block, dict):
                    continue
                for name, spec in block.items():
                    if not isinstance(name, str) or not isinstance(spec, str):
                        continue
                    version = parse_exact(spec)
                    if version is None:
                        continue
                    dependencies.append(
                        Dependency("npm", name, str(version), url, f"{section}:{spec}")
                    )
            return dependencies

        packages = payload.get("packages")
        if isinstance(packages, dict):
            for path, meta in packages.items():
                if not isinstance(meta, dict) or not isinstance(path, str):
                    continue
                name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
                version = meta.get("version")
                if not isinstance(name, str) or not isinstance(version, str):
                    continue
                parsed = parse_exact(version)
                if parsed is not None:
                    dependencies.append(Dependency("npm", name, str(parsed), url, "package-lock"))
            return dependencies
        legacy = payload.get("dependencies")
        if isinstance(legacy, dict):
            return _walk_lock_v1(legacy, url)
        return []

    dependencies = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQUIREMENT.match(line)
        if not match:
            continue
        name, version_text = match.group(1), match.group(2)
        exact = parse_exact(version_text)
        if exact is not None:
            dependencies.append(
                Dependency("pypi", _canonical_pypi(name), str(exact), url, line[:120])
            )
    return dependencies


def _walk_lock_v1(dependencies: dict[str, Any], url: str, depth: int = 0) -> list[Dependency]:
    if depth > 4:
        return []
    found: list[Dependency] = []
    for name, meta in dependencies.items():
        if not isinstance(meta, dict):
            continue
        version = meta.get("version")
        if isinstance(name, str) and isinstance(version, str):
            parsed = parse_exact(version)
            if parsed is not None:
                found.append(Dependency("npm", name, str(parsed), url, "package-lock v1"))
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            found.extend(_walk_lock_v1(nested, url, depth + 1))
    return found


def _canonical_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _load_local_advisories() -> list[dict[str, Any]]:
    resource = files("sentinelforge.engine.data").joinpath("advisories.json")
    payload = json.loads(resource.read_text(encoding="utf-8"))
    advisories = payload.get("advisories", [])
    return advisories if isinstance(advisories, list) else []


def _matches(dependency: Dependency, version: Version, advisory: dict[str, Any]) -> bool:
    ecosystem = advisory.get("ecosystem")
    package = advisory.get("package", "")
    if ecosystem != dependency.ecosystem:
        return False
    if dependency.ecosystem == "pypi":
        if _canonical_pypi(str(package)) != _canonical_pypi(dependency.name):
            return False
    elif str(package).lower() != dependency.name.lower():
        return False
    ranges = advisory.get("ranges") or [{}]
    return any(
        in_range(version, introduced=item.get("introduced"), fixed=item.get("fixed"))
        for item in ranges
        if isinstance(item, dict)
    )


def _normalize_osv(vuln: dict[str, Any], dependency: Dependency) -> dict[str, Any] | None:
    advisory_id = vuln.get("id")
    if not isinstance(advisory_id, str):
        return None
    fixed_versions: list[Version] = []
    for affected in vuln.get("affected", []):
        package = affected.get("package", {}) if isinstance(affected, dict) else {}
        if str(package.get("name", "")).lower() != dependency.name.lower():
            continue
        for item in affected.get("ranges", []):
            if not isinstance(item, dict):
                continue
            for event in item.get("events", []):
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    parsed = parse_exact(event["fixed"])
                    if parsed is not None:
                        fixed_versions.append(parsed)
    fixed = str(min(fixed_versions)) if fixed_versions else None

    severity = _osv_severity(vuln)
    references = [
        item.get("url")
        for item in vuln.get("references", [])
        if isinstance(item, dict) and isinstance(item.get("url"), str)
    ][:10]
    return {
        "id": advisory_id,
        "aliases": [alias for alias in vuln.get("aliases", []) if isinstance(alias, str)][:10],
        "summary": vuln.get("summary") or "known vulnerability",
        "severity": severity.value,
        "fixed": fixed,
        "references": references,
        "source": "osv",
    }


def _osv_severity(vuln: dict[str, Any]) -> Severity:
    database_specific = vuln.get("database_specific") or {}
    if isinstance(database_specific, dict):
        raw = str(database_specific.get("severity", "")).lower()
        if raw in _SEVERITY_MAP:
            return _SEVERITY_MAP[raw]
    for item in vuln.get("severity", []):
        if isinstance(item, dict) and isinstance(item.get("score"), str):
            score = _cvss3_base_score(item["score"])
            if score is not None:
                if score >= 9.0:
                    return Severity.CRITICAL
                if score >= 7.0:
                    return Severity.HIGH
                if score >= 4.0:
                    return Severity.MEDIUM
                if score > 0:
                    return Severity.LOW
    return Severity.MEDIUM


_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _cvss3_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.x base score from a vector string."""
    if not vector.startswith("CVSS:3"):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        key, _, value = part.partition(":")
        metrics[key] = value
    try:
        scope_changed = metrics["S"] == "C"
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        ui = _UI[metrics["UI"]]
        confidentiality = _CIA[metrics["C"]]
        integrity = _CIA[metrics["I"]]
        availability = _CIA[metrics["A"]]
    except KeyError:
        return None
    iss = 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))
    impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15) if scope_changed else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        score = min(1.08 * (impact + exploitability), 10)
    else:
        score = min(impact + exploitability, 10)
    return math.ceil(score * 10) / 10
