"""Application configuration.

Every runtime knob is an environment variable with the ``SENTINELFORGE_`` prefix so
deployments never need to edit source.  Limits default to values that keep a single
assessment bounded and non-disruptive.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

VERSION = "1.0.0"
APP_NAME = "SentinelForge"
USER_AGENT = f"SentinelForge/{VERSION} (authorized-security-assessment)"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINELFORGE_",
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173"

    # Storage
    data_dir: Path = Path("./data")
    frontend_dist: Path | None = None
    database_url: str | None = None

    # API authentication (disabled when empty / unset)
    api_token: SecretStr | None = None

    # Assessment bounds
    max_requests_per_assessment: int = Field(default=250, ge=1, le=10_000)
    requests_per_second: float = Field(default=4.0, gt=0, le=50)
    request_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    max_response_bytes: int = Field(default=1_048_576, ge=1024, le=50_000_000)
    max_pages: int = Field(default=25, ge=1, le=500)
    max_discovery_depth: int = Field(default=2, ge=0, le=5)
    max_redirects: int = Field(default=3, ge=0, le=10)
    max_concurrency: int = Field(default=4, ge=1, le=16)
    plugin_timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    assessment_timeout_seconds: float = Field(default=600.0, gt=0, le=3600)
    allowed_ports: str = "80,443"

    # Scope policy
    allow_private_targets: bool = True
    osv_enabled: bool = False

    # Reporting
    report_retention_days: int = Field(default=365, ge=1)

    @field_validator("api_token", mode="before")
    @classmethod
    def _blank_token_is_none(cls, value: object) -> object:
        if isinstance(value, SecretStr):
            return None if not value.get_secret_value().strip() else value
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def allowed_port_set(self) -> set[int]:
        ports: set[int] = set()
        for raw in self.allowed_ports.split(","):
            raw = raw.strip()
            if raw.isdigit():
                ports.add(int(raw))
        return ports

    @property
    def resolved_data_dir(self) -> Path:
        return self.data_dir.expanduser().resolve()

    @property
    def reports_dir(self) -> Path:
        return self.resolved_data_dir / "reports"

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite+aiosqlite:///{self.resolved_data_dir / 'sentinelforge.db'}"

    @property
    def sync_database_url(self) -> str:
        """Alembic operates on the same SQLite file through a synchronous driver."""
        return self.resolved_database_url.replace("+aiosqlite", "")

    @property
    def auth_enabled(self) -> bool:
        return self.api_token is not None

    def ensure_directories(self) -> None:
        self.resolved_data_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
