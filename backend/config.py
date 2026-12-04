"""Environment-backed application settings."""

from pathlib import Path
from typing import Literal, Optional

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Loads configuration from environment variables and .env."""

    database_url: str = f"sqlite:///{(ROOT_DIR / 'cyberrisk.db').as_posix()}"
    cors_origins: list[str] = [
        "http://localhost:3000",
        "https://dashboard-mauve-beta-dsd44xijen.vercel.app",
    ]

    # Secrets for upcoming threat-intel & AI phases
    gemini_api_key: Optional[str] = None
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_timeout_seconds: float = 20.0
    gemini_max_output_tokens: int = 1500
    virustotal_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None

    # Threat Intelligence timeout, caching, and rate-limiting
    threat_intel_timeout_seconds: float = 10.0
    threat_intel_cache_ttl_seconds: int = 3600
    threat_intel_rate_limit_requests: int = 30
    threat_intel_rate_limit_window_seconds: int = 60

    # Optional SOC API key for Incident Management write/export endpoints
    app_env: Literal["development", "production"] = "development"
    soc_api_key: Optional[str] = None

    # NIST NVD API v2 settings (Step 5H Vulnerability Assessment)
    nvd_api_key: Optional[str] = None
    nvd_timeout_seconds: float = 12.0
    nvd_cache_ttl_seconds: int = 3600

    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()


def reload_settings() -> Settings:
    """Reload settings from .env into the module-level settings singleton."""
    fresh = Settings()
    for field_name in fresh.model_fields:
        setattr(settings, field_name, getattr(fresh, field_name))
    return settings
