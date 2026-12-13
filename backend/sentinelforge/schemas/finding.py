"""Finding API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from sentinelforge.domain import FindingStatus
from sentinelforge.schemas.common import ORMModel


class FindingRead(ORMModel):
    id: str
    fingerprint: str
    target_id: str
    plugin_id: str
    title: str
    category: str
    description: str
    severity: str
    confidence: str
    verification: str
    asset: str
    endpoint: str
    evidence: dict[str, Any]
    reproduction: str
    remediation: str
    references: list[str]
    status: str
    status_note: str | None
    first_seen: datetime
    last_seen: datetime
    resolved_at: datetime | None
    seen_count: int
    last_assessment_id: str | None


class FindingSummary(ORMModel):
    id: str
    target_id: str
    title: str
    category: str
    severity: str
    confidence: str
    verification: str
    status: str
    endpoint: str
    plugin_id: str
    first_seen: datetime
    last_seen: datetime
    seen_count: int


class FindingUpdate(BaseModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=4000)


class OccurrenceRead(ORMModel):
    assessment_id: str
    assessment_name: str | None = None
    observed_at: datetime
    severity: str
    confidence: str
    verification: str


class FindingEventRead(ORMModel):
    id: str
    assessment_id: str | None
    event_type: str
    detail: dict[str, Any]
    created_at: datetime


class FindingDetail(FindingRead):
    occurrences: list[OccurrenceRead] = Field(default_factory=list)
    events: list[FindingEventRead] = Field(default_factory=list)
    target_name: str | None = None
