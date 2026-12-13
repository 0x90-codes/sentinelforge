"""Render and persist JSON, Markdown and HTML reports."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from sentinelforge.core.errors import ValidationError
from sentinelforge.db.models import Report

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_MEDIA_TYPES = {
    "json": "application/json",
    "markdown": "text/markdown; charset=utf-8",
    "html": "text/html; charset=utf-8",
}
_EXTENSIONS = {"json": "json", "markdown": "md", "html": "html"}
_FORMAT_ALIASES = {"md": "markdown", "htm": "html"}


def normalize_format(value: str) -> str:
    normalized = _FORMAT_ALIASES.get(value.lower(), value.lower())
    if normalized not in _MEDIA_TYPES:
        raise ValidationError(f"unsupported report format: {value}")
    return normalized


def media_type(fmt: str) -> str:
    return _MEDIA_TYPES[normalize_format(fmt)]


def extension(fmt: str) -> str:
    return _EXTENSIONS[normalize_format(fmt)]


def render_report(context: dict[str, Any], fmt: str) -> str:
    fmt = normalize_format(fmt)
    if fmt == "json":
        return json.dumps(context, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "j2")),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["pretty_json"] = lambda value: json.dumps(value, indent=2, ensure_ascii=False)
    env.filters["md_escape"] = _md_escape
    template = env.get_template("report.html.j2" if fmt == "html" else "report.md.j2")
    return template.render(**context)


def _md_escape(value: str) -> str:
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|>])", r"\\\1", str(value))


def filename_for(context: dict[str, Any], fmt: str) -> str:
    target = re.sub(r"[^a-z0-9]+", "-", str(context["target"]["name"]).lower()).strip("-")
    target = target[:48] or "target"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    assessment = str(context["assessment"]["id"])[:8]
    return f"sentinelforge-{target}-{assessment}-{stamp}.{extension(fmt)}"


def write_report(context: dict[str, Any], fmt: str, directory: Path) -> tuple[str, int]:
    fmt = normalize_format(fmt)
    directory.mkdir(parents=True, exist_ok=True)
    content = render_report(context, fmt)
    filename = filename_for(context, fmt)
    path = directory / filename
    path.write_text(content, encoding="utf-8", newline="\n")
    return filename, path.stat().st_size


def build_report_rows(assessment_id: str, generated: list[tuple[str, str, int]]) -> list[Report]:
    return [
        Report(
            assessment_id=assessment_id,
            format=fmt,
            filename=filename,
            size_bytes=size,
        )
        for fmt, filename, size in generated
    ]


def to_dict(context: dict[str, Any]) -> dict[str, Any]:
    return dict(context)
