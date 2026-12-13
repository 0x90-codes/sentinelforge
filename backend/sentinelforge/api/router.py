"""API v1 router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from sentinelforge.api import assessments, dashboard, findings, reports, system, targets

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(system.router)
api_router.include_router(targets.router)
api_router.include_router(assessments.router)
api_router.include_router(findings.router)
api_router.include_router(reports.router)
api_router.include_router(dashboard.router)
