"""Database initialisation helpers."""

from __future__ import annotations

import asyncio
from pathlib import Path

from sentinelforge.config import Settings
from sentinelforge.core.logging import get_logger

log = get_logger("db")


def migration_directory() -> Path:
    """Alembic scripts ship inside the package so installed wheels can migrate."""
    return Path(__file__).resolve().parents[1] / "migrations"


def _upgrade(settings: Settings) -> None:
    from alembic import command
    from alembic.config import Config

    script = migration_directory()
    settings.ensure_directories()
    if not (script / "env.py").is_file():
        raise RuntimeError(
            "database migration scripts are missing from the installed package; "
            "reinstall SentinelForge or run the migrations from a source checkout"
        )
    config = Config()
    config.set_main_option("script_location", str(script))
    config.set_main_option("sqlalchemy.url", settings.sync_database_url)
    command.upgrade(config, "head")


async def ensure_database(settings: Settings) -> None:
    """Bring the configured SQLite database to the latest schema revision."""
    await asyncio.to_thread(_upgrade, settings)
    log.info(
        "database_ready",
        extra={"backend": "sqlite" if "sqlite" in settings.resolved_database_url else "other"},
    )
