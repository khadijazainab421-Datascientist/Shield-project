"""Application configuration.

Every setting is read from the environment; `.env.example` documents the full
list. A production start fails when a development or test setting is present
(plan Section 5.7).
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.constants import AI_HARD_TIME_LIMIT_SECONDS, AUDIT_PURGE_BATCH_DEFAULT, AUDIT_PURGE_BATCH_HARD_MAX

BACKEND_ROOT = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_ROOT.parent

AppEnv = Literal["development", "test", "production"]


def _env_files() -> tuple[Path, ...]:
    files = [PROJECT_ROOT / ".env"]
    if os.environ.get("APP_ENV", "development") != "production":
        files.append(BACKEND_ROOT / ".env.development")
    return tuple(files)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_env_files(),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    # --- Application ---------------------------------------------------------
    APP_ENV: AppEnv = "development"
    APP_NAME: str = "CyberShield"
    APP_BASE_URL: str = "http://localhost:3000"
    LOG_LEVEL: str = "INFO"
    LOG_JSON: bool = True
    API_DOCS_ENABLED: bool | None = None

    # --- Database ------------------------------------------------------------
    DATABASE_URL: str = ""
    MIGRATION_DATABASE_URL: str = ""
    RETENTION_DATABASE_URL: str = ""
    DB_APP_PASSWORD: str = ""
    DB_RETENTION_PASSWORD: str = ""
    DB_POOL_SIZE: int = Field(default=5, ge=1, le=50)
    DB_MAX_OVERFLOW: int = Field(default=10, ge=0, le=50)
    DB_ECHO: bool = False

    # --- Redis and Celery ------------------------------------------------------
    REDIS_URL: str = ""
    CELERY_BROKER_URL: str = ""
    CELERY_RESULT_BACKEND: str = ""
    RATE_LIMIT_BACKEND: Literal["redis", "memory"] = "redis"
    CELERY_TASK_ALWAYS_EAGER: bool = False

    # --- Assessment worker (WP5-B) ------------------------------------------------
    # The worker connects as its own restricted role. When this is empty the
    # worker refuses to start, so that an operator can never accidentally run
    # it with the full application credentials.
    WORKER_DATABASE_URL: str = ""
    DB_WORKER_PASSWORD: str = ""
    SCAN_QUEUE: str = "scans"
    MAINTENANCE_QUEUE: str = "maintenance"
    SCAN_SOFT_TIME_LIMIT_SECONDS: int = Field(default=330, ge=30, le=3600)
    SCAN_HARD_TIME_LIMIT_SECONDS: int = Field(default=360, ge=60, le=3600)
    # `acks_late` redelivers an unacknowledged task after the broker's
    # visibility timeout. It must exceed the hard time limit with a margin for
    # the final database commit, or a healthy long scan would be redelivered.
    SCAN_VISIBILITY_TIMEOUT_SECONDS: int = Field(default=480, ge=120, le=7200)
    # A running scan whose heartbeat is older than this has lost its worker.
    SCAN_STALE_AFTER_SECONDS: int = Field(default=120, ge=30, le=3600)
    SCAN_RECONCILE_INTERVAL_SECONDS: int = Field(default=60, ge=10, le=3600)
    MONITOR_SWEEP_INTERVAL_SECONDS: int = Field(default=60, ge=10, le=3600)
    MONITOR_MAX_PER_ORGANIZATION: int = Field(default=25, ge=1, le=1000)
    SCAN_HEARTBEAT_INTERVAL_SECONDS: int = Field(default=10, ge=1, le=300)
    SCAN_TASK_MAX_RETRIES: int = Field(default=3, ge=0, le=10)
    SCAN_TASK_RETRY_DELAY_SECONDS: int = Field(default=5, ge=1, le=300)
    WORKER_CONCURRENCY: int = Field(default=1, ge=1, le=2)

    # --- Report worker (WP9) --------------------------------------------------------
    # The report task runs on a queue of its own, with its own time limits. The
    # broker's visibility timeout is shared by every task (above), so it must
    # also exceed the report hard limit.
    REPORTS_QUEUE: str = "reports"
    REPORT_SOFT_TIME_LIMIT_SECONDS: int = Field(default=60, ge=10, le=600)
    REPORT_HARD_TIME_LIMIT_SECONDS: int = Field(default=90, ge=20, le=900)
    # A queued or generating report older than this has lost its worker: a
    # redelivered message may take it over, and a new request for the same
    # assessment records it as failed.
    REPORT_STALE_AFTER_SECONDS: int = Field(default=300, ge=60, le=3600)
    # A retry applies only to a database failure before the report was claimed.
    REPORT_TASK_MAX_RETRIES: int = Field(default=3, ge=0, le=10)
    REPORT_TASK_RETRY_DELAY_SECONDS: int = Field(default=5, ge=1, le=300)

    # --- AI analyst -----------------------------------------------------------------
    # The analyst is off until a model is named. The key is read by the worker
    # that consumes the `ai` queue; without one the SDK's own lookup applies.
    AI_MODEL: str = ""
    ANTHROPIC_API_KEY: SecretStr = SecretStr("")
    AI_RATE_LIMIT_PER_DAY: int = Field(default=10, ge=1, le=1000)

    # --- Sessions and authentication ---------------------------------------------
    SESSION_COOKIE_NAME: str = "cybershield_session"
    CSRF_COOKIE_NAME: str = "cybershield_csrf"
    COOKIE_SECURE: bool = False
    COOKIE_DOMAIN: str | None = None
    SESSION_IDLE_TIMEOUT_HOURS: int = Field(default=12, ge=1, le=168)
    SESSION_ABSOLUTE_TIMEOUT_DAYS: int = Field(default=7, ge=1, le=90)
    PASSWORD_MIN_LENGTH: int = Field(default=12, ge=12, le=128)
    LOGIN_MAX_FAILED_ATTEMPTS: int = Field(default=5, ge=3, le=20)
    LOGIN_LOCKOUT_MINUTES: int = Field(default=15, ge=1, le=1440)
    ARGON2_MEMORY_COST: int = Field(default=65536, ge=8192, le=1048576)
    ARGON2_TIME_COST: int = Field(default=3, ge=1, le=16)
    ARGON2_PARALLELISM: int = Field(default=4, ge=1, le=16)
    EMAIL_TOKEN_TTL_HOURS: int = Field(default=24, ge=1, le=168)
    RESET_TOKEN_TTL_MINUTES: int = Field(default=60, ge=5, le=1440)

    # --- Mail ---------------------------------------------------------------------
    MAIL_TRANSPORT: Literal["outbox", "smtp"] = "outbox"
    OUTBOX_DIR: Path = PROJECT_ROOT / ".dev-outbox"
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_STARTTLS: bool = True
    SMTP_FROM_EMAIL: str = "security@example.com"
    SMTP_FROM_NAME: str = "CyberShield"

    # --- Storage --------------------------------------------------------------------
    REPORT_STORAGE_DIR: Path = BACKEND_ROOT / "var" / "reports"
    REPORT_MAX_BYTES: int = Field(default=10 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)

    # --- Retention --------------------------------------------------------------------
    AUDIT_RETENTION_MONTHS: int = Field(default=24, ge=1, le=240)
    SCAN_RETENTION_MONTHS: int = Field(default=12, ge=1, le=240)
    AUDIT_PURGE_BATCH_SIZE: int = Field(default=AUDIT_PURGE_BATCH_DEFAULT, ge=1, le=AUDIT_PURGE_BATCH_HARD_MAX)

    # --- Ownership verification ---------------------------------------------------------
    VERIFICATION_CHALLENGE_TTL_HOURS: int = Field(default=24, ge=1, le=168)
    VERIFICATION_MAX_ATTEMPTS: int = Field(default=5, ge=1, le=20)

    # --- Assessments ----------------------------------------------------------------------
    SCAN_MAX_ADDITIONAL_ASSETS: int = Field(default=3, ge=0, le=3)
    SCAN_BASE_TIMEOUT_SECONDS: int = Field(default=120, ge=10, le=1800)
    SCAN_EXTRA_HOST_TIMEOUT_SECONDS: int = Field(default=60, ge=10, le=1800)
    SCAN_CONNECT_TIMEOUT_SECONDS: float = Field(default=5.0, ge=0.5, le=60)
    SCAN_READ_TIMEOUT_SECONDS: float = Field(default=10.0, ge=0.5, le=120)
    SCAN_MAX_BODY_BYTES: int = Field(default=256 * 1024, ge=1024, le=4 * 1024 * 1024)
    SCAN_MAX_REDIRECTS: int = Field(default=5, ge=0, le=10)
    SCANNER_USER_AGENT: str = "CyberShield-Assessment/1.0"

    # --- Rate limits ------------------------------------------------------------------------
    LOGIN_RATE_LIMIT_PER_MINUTE: int = Field(default=5, ge=1, le=1000)
    REGISTRATION_RATE_LIMIT_PER_HOUR: int = Field(default=10, ge=1, le=1000)
    PASSWORD_RESET_RATE_LIMIT_PER_HOUR: int = Field(default=5, ge=1, le=1000)
    VERIFICATION_RATE_LIMIT_PER_HOUR: int = Field(default=10, ge=1, le=1000)
    SCAN_RATE_LIMIT_PER_HOUR: int = Field(default=5, ge=1, le=1000)
    REPORT_RATE_LIMIT_PER_HOUR: int = Field(default=20, ge=1, le=1000)
    # The findings API (WP6). Every read route of the package shares one
    # allowance and triage updates have their own. Each member has an
    # allowance of their own, so one member can never lock the others out; the
    # organization limit is the ceiling for all members together.
    FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR: int = Field(default=600, ge=1, le=100_000)
    FINDINGS_READ_RATE_LIMIT_PER_HOUR: int = Field(default=6000, ge=1, le=100_000)
    FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR: int = Field(default=120, ge=1, le=100_000)
    FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR: int = Field(default=1200, ge=1, le=100_000)
    # The dashboard API (WP8). The three read routes share one allowance, with
    # the same member-then-organization pattern as the findings API. The member
    # allowance covers the page's 15-second poll of the summary while an
    # assessment runs (240 requests per hour).
    DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR: int = Field(default=1200, ge=1, le=100_000)
    DASHBOARD_READ_RATE_LIMIT_PER_HOUR: int = Field(default=12_000, ge=1, le=100_000)
    # Per member only: the feed is personal, and the bell reads it once a minute
    # (60 requests per hour and open tab).
    NOTIFICATIONS_RATE_LIMIT_PER_MEMBER_PER_HOUR: int = Field(default=1200, ge=1, le=100_000)
    AUDIT_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR: int = Field(default=600, ge=1, le=100_000)
    # Both routes confirm the user's password, so a stolen session could be used
    # to guess it there. Each is limited per user.
    ORGANIZATION_DELETE_RATE_LIMIT_PER_HOUR: int = Field(default=5, ge=1, le=1000)
    PASSWORD_CHANGE_RATE_LIMIT_PER_HOUR: int = Field(default=5, ge=1, le=1000)

    # --- Egress ------------------------------------------------------------------------------
    EGRESS_ALLOW_LOOPBACK_FOR_TESTS: bool = False

    # --- Product text (owner-provided) ---------------------------------------------------------
    ABUSE_CONTACT_EMAIL: str = "abuse@example.com"
    LEGAL_AUP_PATH: Path | None = None

    # --- Other ----------------------------------------------------------------------------------
    CORS_ORIGINS: str = ""
    DEMO_SEED_ENABLED: bool = False
    MAX_REQUEST_BODY_BYTES: int = Field(default=1024 * 1024, ge=1024, le=10 * 1024 * 1024)
    TRUSTED_PROXY: bool = False
    # Space-separated origins that may frame the static service index at `/`
    # (a development preview pane). Empty means no origin may frame it. A
    # production start fails when this is set.
    PREVIEW_FRAME_ANCESTORS: str = ""

    # --- Validators --------------------------------------------------------------------------------

    @field_validator("APP_BASE_URL")
    @classmethod
    def _strip_base_url(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("REPORT_STORAGE_DIR")
    @classmethod
    def _absolute_report_storage_dir(cls, value: Path) -> Path:
        """A relative directory is resolved against `backend/`.

        The API reads report files and the worker writes them. A relative path
        would depend on the directory each process was started from, so the two
        could resolve it to different places.
        """
        return value if value.is_absolute() else (BACKEND_ROOT / value).resolve()

    @field_validator("CORS_ORIGINS")
    @classmethod
    def _no_wildcard_origin(cls, value: str) -> str:
        origins = [item.strip() for item in value.split(",") if item.strip()]
        if "*" in origins:
            raise ValueError("CORS_ORIGINS must not contain '*'")
        return ",".join(origins)

    @field_validator("PREVIEW_FRAME_ANCESTORS")
    @classmethod
    def _explicit_frame_ancestors(cls, value: str) -> str:
        origins = value.split()
        for origin in origins:
            parts = urlsplit(origin)
            try:
                port = parts.port
            except ValueError as exc:
                raise ValueError("PREVIEW_FRAME_ANCESTORS contains an origin with an invalid port") from exc
            if (
                parts.scheme not in {"http", "https"}
                or not parts.hostname
                or parts.path
                or parts.query
                or parts.fragment
                or parts.username is not None
                or parts.password is not None
                or port == 0
                or origin != f"{parts.scheme}://{parts.netloc}"
            ):
                raise ValueError(
                    "PREVIEW_FRAME_ANCESTORS must be a space-separated list of origins "
                    "such as 'https://example.com' (no wildcard, no path, no credentials)"
                )
        return " ".join(origins)

    @model_validator(mode="after")
    def _validate_environment(self) -> Settings:
        if not self.DATABASE_URL:
            raise ValueError("DATABASE_URL is required")
        if self.APP_ENV == "production":
            problems: list[str] = []
            if self.MAIL_TRANSPORT == "outbox":
                problems.append("MAIL_TRANSPORT=outbox is a development transport and is refused in production")
            if self.EGRESS_ALLOW_LOOPBACK_FOR_TESTS:
                problems.append("EGRESS_ALLOW_LOOPBACK_FOR_TESTS is a test-only setting and is refused in production")
            if self.DEMO_SEED_ENABLED:
                problems.append("DEMO_SEED_ENABLED is a development-only setting and is refused in production")
            if self.CELERY_TASK_ALWAYS_EAGER:
                problems.append("CELERY_TASK_ALWAYS_EAGER is a test-only setting and is refused in production")
            if not self.WORKER_DATABASE_URL:
                problems.append(
                    "WORKER_DATABASE_URL is required in production: the assessment worker "
                    "must connect as its own restricted role"
                )
            if self.SCAN_HARD_TIME_LIMIT_SECONDS <= self.SCAN_SOFT_TIME_LIMIT_SECONDS:
                problems.append("SCAN_HARD_TIME_LIMIT_SECONDS must exceed SCAN_SOFT_TIME_LIMIT_SECONDS")
            if self.SCAN_VISIBILITY_TIMEOUT_SECONDS <= self.SCAN_HARD_TIME_LIMIT_SECONDS:
                problems.append(
                    "SCAN_VISIBILITY_TIMEOUT_SECONDS must exceed SCAN_HARD_TIME_LIMIT_SECONDS "
                    "so that a healthy assessment is never redelivered"
                )
            if self.SCAN_STALE_AFTER_SECONDS <= self.SCAN_HEARTBEAT_INTERVAL_SECONDS * 3:
                problems.append("SCAN_STALE_AFTER_SECONDS must exceed three heartbeat intervals")
            if self.SCAN_RECONCILE_INTERVAL_SECONDS >= self.SCAN_STALE_AFTER_SECONDS:
                problems.append("SCAN_RECONCILE_INTERVAL_SECONDS must be shorter than SCAN_STALE_AFTER_SECONDS")
            if self.REPORT_HARD_TIME_LIMIT_SECONDS <= self.REPORT_SOFT_TIME_LIMIT_SECONDS:
                problems.append("REPORT_HARD_TIME_LIMIT_SECONDS must exceed REPORT_SOFT_TIME_LIMIT_SECONDS")
            if self.REPORT_STALE_AFTER_SECONDS <= self.REPORT_HARD_TIME_LIMIT_SECONDS:
                problems.append(
                    "REPORT_STALE_AFTER_SECONDS must exceed REPORT_HARD_TIME_LIMIT_SECONDS "
                    "so that a healthy report task is never taken over"
                )
            if self.SCAN_VISIBILITY_TIMEOUT_SECONDS <= self.REPORT_HARD_TIME_LIMIT_SECONDS:
                problems.append(
                    "SCAN_VISIBILITY_TIMEOUT_SECONDS must exceed REPORT_HARD_TIME_LIMIT_SECONDS "
                    "so that a healthy report task is never redelivered"
                )
            if self.AI_MODEL and self.SCAN_VISIBILITY_TIMEOUT_SECONDS <= AI_HARD_TIME_LIMIT_SECONDS:
                problems.append(
                    f"SCAN_VISIBILITY_TIMEOUT_SECONDS must exceed {AI_HARD_TIME_LIMIT_SECONDS} "
                    "so that a healthy AI analysis is never redelivered"
                )
            if self.RATE_LIMIT_BACKEND != "redis":
                problems.append("RATE_LIMIT_BACKEND must be 'redis' in production")
            if not self.COOKIE_SECURE:
                problems.append("COOKIE_SECURE must be true in production")
            if not self.APP_BASE_URL.startswith("https://"):
                problems.append("APP_BASE_URL must use https in production")
            if not self.REDIS_URL and not self.CELERY_BROKER_URL:
                problems.append("REDIS_URL or CELERY_BROKER_URL is required in production")
            if self.API_DOCS_ENABLED is True:
                problems.append("API_DOCS_ENABLED must not be true in production")
            if self.PREVIEW_FRAME_ANCESTORS:
                problems.append("PREVIEW_FRAME_ANCESTORS is a preview-only setting and is refused in production")
            if self.MAIL_TRANSPORT == "smtp" and not (self.SMTP_HOST and self.SMTP_FROM_EMAIL):
                problems.append("SMTP_HOST and SMTP_FROM_EMAIL are required when MAIL_TRANSPORT=smtp")
            if problems:
                raise ValueError("invalid production configuration: " + "; ".join(problems))
        if self.APP_ENV != "production" and self.MAIL_TRANSPORT == "smtp" and not self.SMTP_HOST:
            raise ValueError("SMTP_HOST is required when MAIL_TRANSPORT=smtp")
        return self

    @model_validator(mode="after")
    def _member_limits_fit_the_organization_limits(self) -> Settings:
        """A member limit above the organization limit would let one member use the whole allowance."""
        if self.FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR > self.FINDINGS_READ_RATE_LIMIT_PER_HOUR:
            raise ValueError(
                "FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR must not exceed FINDINGS_READ_RATE_LIMIT_PER_HOUR"
            )
        if self.FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR > self.FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR:
            raise ValueError(
                "FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR must not exceed FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR"
            )
        if self.DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR > self.DASHBOARD_READ_RATE_LIMIT_PER_HOUR:
            raise ValueError(
                "DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR must not exceed DASHBOARD_READ_RATE_LIMIT_PER_HOUR"
            )
        return self

    # --- Derived values ---------------------------------------------------------------------------------

    @property
    def is_production(self) -> bool:
        return self.APP_ENV == "production"

    @property
    def is_test(self) -> bool:
        return self.APP_ENV == "test"

    @property
    def docs_enabled(self) -> bool:
        if self.API_DOCS_ENABLED is not None:
            return self.API_DOCS_ENABLED
        return self.APP_ENV != "production"

    @property
    def broker_url(self) -> str:
        return self.CELERY_BROKER_URL or self.REDIS_URL

    @property
    def result_backend(self) -> str:
        return self.CELERY_RESULT_BACKEND or self.REDIS_URL

    @property
    def cors_origins(self) -> list[str]:
        return [item.strip() for item in self.CORS_ORIGINS.split(",") if item.strip()]

    @property
    def session_idle_timeout_seconds(self) -> int:
        return self.SESSION_IDLE_TIMEOUT_HOURS * 3600

    @property
    def session_absolute_timeout_seconds(self) -> int:
        return self.SESSION_ABSOLUTE_TIMEOUT_DAYS * 86400


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings(_env_file=_env_files())  # type: ignore[call-arg]
