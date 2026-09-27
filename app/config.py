"""
Centralised application configuration using pydantic-settings.

Why pydantic-settings?
  1. Type validation — DATABASE_URL must be a string, PORT must be an integer.
     A typo in an env var fails at startup, not mid-request.
  2. Default values — sensible defaults for development, overridden in production.
  3. Documentation — every setting is documented in one place.
  4. IDE support — settings.database_url has autocomplete; os.environ.get() does not.
  5. Test isolation — tests can override settings without touching environment.

The Settings class is instantiated once at module level and imported
everywhere. This is the Singleton pattern — one source of truth for
all configuration. Never call os.environ.get() directly in application
code; always use settings.<field>.


"""
from functools import lru_cache
from pathlib import Path 
from typing import Any, Optional
from typing_extensions import Self
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parent.parent /"scans"


class Settings(BaseSettings):
    """
        All application settings with types, defaults, and validation.
        Values are read from environment variables (case-insensitive).
    """
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore"
    )

    # ___Authentication___
    scanner_api_key: str = Field(
        ...,
        description="API Key for authenticating scanner requests"
    )

    # ___Database___
    database_url: str = Field(
        default="postgresql+asyncpg://${DB_USERNAME}:${DB_PASSWORD}@postgres:5432/${DB_USERNAME}",
        description="Async PostgreSQL connection URL (asyncpg driver)"
    )
    database_url_sync: str = Field(
        default="postgresql://${DB_USERNAME}:${DB_PASSWORD}@postgres:5432/${DB_USERNAME}",
        description="Sync PostgreSQL connection URL for Alembic migrations"
    )

    # ___Storage___
    scan_dir: str = Field(
        default="",
        description="Overide scan storage directory (default: app/../scans)"
    )

    # ___Redis___
    redis_url: str = Field(
        default="redis://redis:6379/0",
        description="Redis connection URL for Celery task queue"
    )

    # ___Server___
    host: str = Field(default="0.0.0.0", description="Bind address")
    port: int = Field(default=8000, description="Bind port")
    debug: bool = Field(default=False, description="Enable debug mode")
    workers: int = Field(default=1, description="Number of Uvicorn workers")

    # ── Scanning ──────────────────────────────────────────────────────────
    scan_timeout_seconds: int = Field(
        default=300,
        description="Maximum seconds before a Nuclei scan is killed"
    )
    max_concurrent_scans: int = Field(
        default=4,
        description="Maximum scans running simultaneously"
    )
    scan_dir: str = Field(
        default="",
        description="Override scan storage directory (default: app/../scans)"
    )

    # ── Enrichment ────────────────────────────────────────────────────────
    nvd_api_key: Optional[str] = Field(
        default=None,
        description="NVD API key — increases rate limit from 5/30s to 50/30s"
    )

    # ── Logging ───────────────────────────────────────────────────────────
    log_level: str = Field(
        default="INFO",
        description="Logging level: DEBUG, INFO, WARNING, ERROR, CRITICAL"
    )

    # ── Metrics ───────────────────────────────────────────────────────────
    metrics_enabled: bool = Field(
        default=True,
        description="Enable Prometheus metrics endpoint at /metrics"
    )

    # ── Environment ───────────────────────────────────────────────────────
    environment: str = Field(
        default="development",
        description="Deployment environment: development, staging, production"
    )
    testing: bool = Field(
        default=False,
        description="Enable test mode (NullPool, in-memory storage mock)"
    )


    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v:str) -> str:
        valid = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in valid:
            raise ValueError(f"log_level must be one of {valid}")
        return v.upper()


    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v:str) -> str:
        valid = {"development", "staging", "production"}
        if v.lower() not in valid:
            raise ValueError(f"environment must be one of {valid}")
        return v.lower()

    @field_validator("scan_dir")
    @classmethod
    def validate_scan_dir(cls, v: str) -> str:
        """
        If scan_dir is explicitly set it must be absolute.
            Empty string is valid — storage.py interprets it as
            'use the default location relative to storage.py'.
            This keeps the settings contract explicit while allowing
            the storage module to own its own default path logic.
        """
        if v and not Path(v).is_absolute():
            raise ValueError (
                f"scan_dir must be an absolute path, got: '{v}'. "
                f"Leave empty to use the default location."
            )
        return v


@lru_cache
def get_settings() -> Settings:
    """
    Return the singleton Settings instance.

    @lru_cache ensures this is only instantiated once per process.
    In tests, call get_settings.cache_clear() to reset between tests
    if you need to test different configurations.
    """
    return Settings()  # type: ignore[call-arg]

# Module-level convenience alias
# Import this in all modules: from app.config import settings
settings = get_settings()