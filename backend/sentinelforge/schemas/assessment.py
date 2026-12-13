"""Assessment, plugin-run and diff API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from sentinelforge.schemas.common import ORMModel


class AssessmentCreate(BaseModel):
    target_id: str
    name: str | None = Field(default=None, max_length=160)
    plugin_ids: list[str] | None = None
    profile: Literal["standard"] = "standard"
    baseline_id: str | None = None
    auto_start: bool = True


class AssessmentRead(ORMModel):
    id: str
    target_id: str
    target_name: str
    target_kind: str
    name: str
    status: str
    profile: str
    plugin_ids: list[str]
    baseline_id: str | None
    summary: dict[str, Any]
    request_count: int
    finding_count: int
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class PluginRunRead(ORMModel):
    id: str
    plugin_id: str
    plugin_version: str
    status: str
    error: str | None
    notes: list[str]
    findings_count: int
    requests_count: int
    duration_ms: float | None
    started_at: datetime | None
    finished_at: datetime | None


class EndpointRead(ORMModel):
    url: str
    path: str
    method: str
    status_code: int | None
    content_type: str | None
    content_length: int | None
    server: str | None
    title: str | None
    technologies: list[str]
    depth: int
    discovered_from: str | None


class DiffItem(BaseModel):
    kind: str
    finding_id: str
    fingerprint: str
    title: str
    severity: str
    confidence: str
    verification: str
    endpoint: str
    status: str
    first_seen: str
    last_seen: str
    previous_severity: str | None = None
    previous_confidence: str | None = None
    previous_verification: str | None = None


class DiffRead(BaseModel):
    mode: str = "initial"
    baseline_id: str | None = None
    baseline_name: str | None = None
    baseline_finished_at: str | None = None
    counts: dict[str, int] = Field(default_factory=dict)
    new: list[DiffItem] = Field(default_factory=list)
    resolved: list[DiffItem] = Field(default_factory=list)
    recurring: list[DiffItem] = Field(default_factory=list)
    persisting: list[DiffItem] = Field(default_factory=list)
    changed: list[DiffItem] = Field(default_factory=list)
    severity_delta: dict[str, int] = Field(default_factory=dict)
    note: str | None = None


class AssessmentDetail(AssessmentRead):
    diff: DiffRead | None = None
    plugin_runs: list[PluginRunRead] = Field(default_factory=list)
    endpoint_count: int = 0
    settings_snapshot: dict[str, Any] = Field(default_factory=dict)
