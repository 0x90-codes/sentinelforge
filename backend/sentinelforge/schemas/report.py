"""Report and system API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, cast

from pydantic import BaseModel, Field

from sentinelforge.schemas.common import ORMModel

ReportFormat = Literal["json", "markdown", "html"]


class ReportCreate(BaseModel):
    assessment_id: str
    formats: list[ReportFormat] = Field(
        default_factory=lambda: cast(list[ReportFormat], ["json", "markdown", "html"])
    )


class ReportRead(ORMModel):
    id: str
    assessment_id: str
    assessment_name: str | None = None
    format: str
    filename: str
    size_bytes: int
    created_at: datetime
    download_url: str | None = None


class PluginInfo(BaseModel):
    id: str
    name: str
    version: str
    description: str
    category: str
    author: str
    documentation: str
    requires: list[str]
    safe_methods: list[str]


class LimitsInfo(BaseModel):
    max_requests_per_assessment: int
    requests_per_second: float
    request_timeout_seconds: float
    max_response_bytes: int
    max_pages: int
    max_discovery_depth: int
    max_redirects: int
    plugin_timeout_seconds: float
    assessment_timeout_seconds: float
    allow_private_targets: bool
    osv_enabled: bool


class SystemInfo(BaseModel):
    name: str
    version: str
    auth_enabled: bool
    data_dir: str
    database_backend: str
    limits: LimitsInfo
    plugins: list[PluginInfo]


class HealthResponse(BaseModel):
    status: str
    version: str
    database: str


class DashboardTotals(BaseModel):
    targets: int
    assessments: int
    completed_assessments: int
    active_assessments: int
    open_findings: int
    total_findings: int
    open_by_severity: dict[str, int]
    risk_score: int


class TrendPoint(BaseModel):
    assessment_id: str
    name: str
    finished_at: datetime | None
    total: int
    by_severity: dict[str, int]
    risk_score: int


class RecentChange(BaseModel):
    assessment_id: str
    assessment_name: str
    target_name: str
    finished_at: datetime | None
    new: int
    resolved: int
    recurring: int
    changed: int
    baseline_name: str | None = None


class DashboardSummary(BaseModel):
    totals: DashboardTotals
    severity_distribution: dict[str, int]
    verification_distribution: dict[str, int]
    recent_assessments: list[dict[str, Any]]
    recent_findings: list[dict[str, Any]]
    trend: list[TrendPoint]
    recent_changes: list[RecentChange]
    targets: list[dict[str, Any]]


class AuditRead(ORMModel):
    id: str
    created_at: datetime
    actor: str
    action: str
    object_type: str
    object_id: str | None
    detail: dict[str, Any]
    source_ip: str | None
