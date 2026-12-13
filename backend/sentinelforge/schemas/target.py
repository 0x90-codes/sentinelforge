"""Target API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from sentinelforge.domain import TargetKind
from sentinelforge.schemas.common import ORMModel


class TargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    base_url: str = Field(min_length=8, max_length=2048)
    kind: TargetKind | None = None
    allowed_hosts: list[str] = Field(default_factory=list, max_length=50)
    authorization_reference: str | None = Field(default=None, max_length=512)
    authorized_by: str | None = Field(default=None, max_length=200)
    authorization_note: str | None = Field(default=None, max_length=4000)
    authorization_confirmed: bool = False
    allow_insecure_tls: bool = False
    is_active: bool = True

    @field_validator("name")
    @classmethod
    def _name_strip(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("name cannot be blank")
        return value


class TargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    allowed_hosts: list[str] | None = Field(default=None, max_length=50)
    authorization_reference: str | None = Field(default=None, max_length=512)
    authorized_by: str | None = Field(default=None, max_length=200)
    authorization_note: str | None = Field(default=None, max_length=4000)
    authorization_confirmed: bool | None = None
    allow_insecure_tls: bool | None = None
    is_active: bool | None = None


class TargetRead(ORMModel):
    id: str
    name: str
    base_url: str
    host: str
    kind: str
    allowed_hosts: list[str]
    authorization_reference: str | None
    authorized_by: str | None
    authorization_note: str | None
    authorized_at: datetime | None
    authorization_confirmed: bool
    allow_insecure_tls: bool
    is_active: bool
    created_at: datetime
    updated_at: datetime
    assessment_count: int = 0
    open_findings: int = 0
    scope_status: Literal["authorized", "needs_authorization", "lab"] = "authorized"
