"""Secret redaction applied before anything is persisted, logged or reported.

The assessment engine may legitimately observe cookies, authorization headers and
error pages that contain credentials.  Evidence must stay useful without leaking
those values, so every text/header blob passes through this module first.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-amz-security-token",
}

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Private keys (multi-line bodies).
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
        "[REDACTED PRIVATE KEY]",
    ),
    # Common cloud / SaaS token shapes.
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED API KEY]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED SLACK TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED GOOGLE KEY]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED JWT]",
    ),
    # Bearer / basic credentials inside free text.
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    # key=value / key: value pairs where the key smells like a secret.
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|"
            r"client[_-]?secret|private[_-]?key|session[_-]?id|refresh[_-]?token)\b"
            r"(\s*[=:]\s*)(['\"]?)([^\s'\"&,;]{4,})\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
    # Connection strings with inline credentials.
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), r"\1[REDACTED]@"),
]


def redact_text(value: str, *, limit: int | None = 20_000) -> str:
    """Return text with recognised secrets replaced.

    ``limit`` truncates (after redaction) so an oversized error page cannot bloat a
    report.  Pass ``None`` when the caller already enforces its own bound.
    """
    if not value:
        return ""
    for pattern, replacement in _PATTERNS:
        value = pattern.sub(replacement, value)
    if limit is not None and len(value) > limit:
        value = value[:limit] + "\n[truncated]"
    return value


def redact_headers(headers: dict[str, str] | list[tuple[str, str]]) -> dict[str, str]:
    items = headers.items() if isinstance(headers, dict) else headers
    safe: dict[str, str] = {}
    for name, value in items:
        lowered = name.lower()
        if lowered in _SENSITIVE_HEADERS:
            if lowered == "set-cookie":
                # Show cookie names and attributes, never values.
                safe[name] = _redact_set_cookie(value)
            elif lowered == "cookie":
                names = ", ".join(
                    part.split("=", 1)[0].strip() for part in value.split(";") if part.strip()
                )
                safe[name] = f"{REDACTED} (names: {names})" if names else REDACTED
            else:
                safe[name] = REDACTED
        else:
            safe[name] = redact_text(value)
    return safe


def _redact_set_cookie(value: str) -> str:
    parts = [part.strip() for part in value.split(";")]
    if not parts:
        return REDACTED
    name = parts[0].split("=", 1)[0].strip() or "cookie"
    attributes = "; ".join(
        part for part in parts[1:] if "=" not in part or part.split("=", 1)[0].lower() != "expires"
    )
    return f"{name}={REDACTED}" + (f"; {attributes}" if attributes else "")


def redact_mapping(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact strings inside JSON-compatible structures."""
    if depth > 8:
        return "[depth-limit]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {
            str(key): (
                REDACTED
                if str(key).lower() in _SENSITIVE_HEADERS or "secret" in str(key).lower()
                else redact_mapping(item, depth=depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_mapping(item, depth=depth + 1) for item in value]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value))


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
