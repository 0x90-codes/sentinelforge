"""Minimal, dependency-free semantic-version comparison for advisories.

Only exact versions are compared.  Ranges such as ``^4.17.0`` are intentionally not
resolved: guessing an installed version would create false findings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_VERSION_RE = re.compile(
    r"^(?:=|v)?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


@dataclass(frozen=True)
class Version:
    release: tuple[int, int, int]
    prerelease: tuple[str, ...] = ()

    def __str__(self) -> str:
        base = ".".join(str(part) for part in self.release)
        return f"{base}-{'.'.join(self.prerelease)}" if self.prerelease else base

    def __lt__(self, other: Version) -> bool:
        if self.release != other.release:
            return self.release < other.release
        return _compare_prerelease(self.prerelease, other.prerelease) < 0

    def __le__(self, other: Version) -> bool:
        return self == other or self < other

    def __ge__(self, other: Version) -> bool:
        return self == other or other < self


def parse_exact(raw: str) -> Version | None:
    """Return a Version only when ``raw`` denotes one exact release."""
    if not raw:
        return None
    match = _VERSION_RE.match(raw.strip())
    if not match:
        return None
    major, minor, patch = (int(match.group(i)) for i in (1, 2, 3))
    prerelease = tuple(match.group(4).split(".")) if match.group(4) else ()
    return Version((major, minor, patch), prerelease)


def _compare_prerelease(left: tuple[str, ...], right: tuple[str, ...]) -> int:
    if left == right:
        return 0
    if not left:
        return 1  # a release outranks any prerelease
    if not right:
        return -1
    for a, b in zip(left, right, strict=False):
        if a == b:
            continue
        a_num, b_num = a.isdigit(), b.isdigit()
        if a_num and b_num:
            return -1 if int(a) < int(b) else 1
        if a_num != b_num:
            return -1 if a_num else 1
        return -1 if a < b else 1
    return -1 if len(left) < len(right) else 1


def in_range(version: Version, *, introduced: str | None, fixed: str | None) -> bool:
    if introduced:
        lower = parse_exact(introduced)
        if lower is not None and version < lower:
            return False
    if fixed:
        upper = parse_exact(fixed)
        if upper is not None and not version < upper:
            return False
    return True
