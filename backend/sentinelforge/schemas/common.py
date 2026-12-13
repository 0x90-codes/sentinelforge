"""Shared Pydantic helpers."""

from __future__ import annotations

from typing import TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


class Message(BaseModel):
    message: str
