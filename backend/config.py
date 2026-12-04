"""Application configuration loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Centralized settings for AGENTGATE."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "AGENTGATE"
    app_env: str = "development"
    debug: bool = False

    # Security & JWT
    jwt_secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 120

    # Database
    database_url: str = f"sqlite:///{(BASE_DIR / 'agentgate.db').as_posix()}"

    # Sandbox & file-tool constraints
    sandbox_root: Path = BASE_DIR / "demo_workspace" / "sample_files"
    allowed_extensions: str = ".txt,.md,.pdf,.csv,.json"
    max_read_bytes: int = 1_048_576  # 1 MiB cap for controlled file reads

    # Human approval configuration
    approval_ttl_seconds: int = 300

    # Rate limiting (per actor/IP per window)
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60

    # Optional bootstrap credentials (supplied via environment only, never hardcoded)
    default_admin_username: str = "admin"
    default_admin_password: str = ""
    default_user_username: str = "analyst"
    default_user_password: str = ""

    # Optional LLM integration (gateway never depends on it)
    llm_api_key: str = ""
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = 15.0

    # External Tool Integrations (Olostep)
    olostep_api_key: str = ""
    olostep_base_url: str = "https://api.olostep.com/v1"
    olostep_timeout_seconds: float = 15.0

    # Dashboard API target
    agentgate_api_url: str = "http://127.0.0.1:8000"

    # CORS configuration (comma-separated explicit origins)
    cors_allowed_origins: str = "http://127.0.0.1:8000,http://localhost:8000"

    # Optional SMTP Email Configuration (for OTP delivery)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_use_tls: bool = True

    @field_validator("database_url", mode="before")
    @classmethod
    def sanitize_database_url(cls, value: str | None) -> str:
        if not value:
            return f"sqlite:///{(BASE_DIR / 'agentgate.db').as_posix()}"
        cleaned = str(value).strip()
        if cleaned.startswith("DATABASE_URL="):
            cleaned = cleaned[len("DATABASE_URL="):].strip()
        return cleaned

    @field_validator("jwt_secret_key", mode="before")
    @classmethod
    def ensure_non_empty_secret(cls, value: str | None) -> str:
        if not value or not str(value).strip():
            return secrets.token_urlsafe(48)
        return str(value).strip()

    @field_validator("sandbox_root", mode="before")
    @classmethod
    def resolve_sandbox_path(cls, value: str | Path) -> Path:
        path = Path(value)
        if not path.is_absolute():
            path = (BASE_DIR / path).resolve()
        return path

    @property
    def allowed_extension_set(self) -> set[str]:
        return {
            ext.strip().lower() if ext.strip().startswith(".") else f".{ext.strip().lower()}"
            for ext in self.allowed_extensions.split(",")
            if ext.strip()
        }

    @property
    def allowed_subdirs(self) -> List[str]:
        return ["documents", "reports", "data", "archive", "notes", "inbox"]

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_allowed_origins.split(",") if origin.strip()]

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
