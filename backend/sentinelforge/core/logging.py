"""Structured JSON logging with request/assessment correlation."""

from __future__ import annotations

import contextvars
import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from sentinelforge.core.redaction import redact_text

_assessment_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "assessment_id", default=None
)
_component: contextvars.ContextVar[str | None] = contextvars.ContextVar("component", default=None)

_BUILTIN_ATTRS = {
    "name",
    "msg",
    "args",
    "levelname",
    "levelno",
    "pathname",
    "filename",
    "module",
    "exc_info",
    "exc_text",
    "stack_info",
    "lineno",
    "funcName",
    "created",
    "msecs",
    "relativeCreated",
    "thread",
    "threadName",
    "processName",
    "process",
    "taskName",
    "message",
    "asctime",
}


def set_log_context(assessment_id: str | None = None, component: str | None = None) -> None:
    if assessment_id is not None:
        _assessment_id.set(assessment_id)
    if component is not None:
        _component.set(component)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": redact_text(record.getMessage(), limit=4000),
        }
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info), limit=8000)
        aid = _assessment_id.get()
        if aid:
            payload["assessment_id"] = aid
        component = _component.get()
        if component:
            payload["component"] = component
        for key, value in record.__dict__.items():
            if key not in _BUILTIN_ATTRS and not key.startswith("_"):
                payload[key] = (
                    value
                    if isinstance(value, (int, float, bool))
                    else redact_text(str(value), limit=1000)
                )
        return json.dumps(payload, separators=(",", ":"), default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)
    root.setLevel(level.upper())
    for noisy in ("httpx", "httpcore", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"sentinelforge.{name}")
