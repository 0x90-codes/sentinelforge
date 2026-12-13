"""Core domain vocabulary shared by the engine, API and reports."""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return _SEVERITY_WEIGHT[self]

    @property
    def rank(self) -> int:
        """Higher rank = more severe (handy for sorting)."""
        return _SEVERITY_WEIGHT[self]


_SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Verification(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    INFORMATIONAL = "informational"


class FindingStatus(StrEnum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


class AssessmentStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


ACTIVE_ASSESSMENT_STATUSES = {AssessmentStatus.QUEUED, AssessmentStatus.RUNNING}


class TargetKind(StrEnum):
    LOCAL = "local"
    PRIVATE = "private"
    EXTERNAL = "external"


class PluginRunStatus(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    SKIPPED = "skipped"


class EventType(StrEnum):
    CREATED = "created"
    OBSERVED = "observed"
    SEVERITY_CHANGED = "severity_changed"
    CONFIDENCE_CHANGED = "confidence_changed"
    REOPENED = "reopened"
    RESOLVED = "resolved"
    STATUS_CHANGED = "status_changed"


class DiffKind(StrEnum):
    NEW = "new"
    PERSISTING = "persisting"
    RESOLVED = "resolved"
    RECURRING = "recurring"
    CHANGED = "changed"


MAX_SEVERITY_BY_PROFILE: dict[str, set[Severity]] = {
    # "standard" is the safe default; "deep" enables slightly more probing modules.
    "standard": {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO},
}
