"""Configuration: defaults, bounds, and the production refusals (WP0)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import BACKEND_ROOT, Settings, get_settings
from app.core.constants import AUDIT_PURGE_BATCH_DEFAULT, AUDIT_PURGE_BATCH_HARD_MAX
from tests.support.settings import production_settings


def test_a_valid_production_configuration_is_accepted() -> None:
    settings = Settings(**production_settings())
    assert settings.is_production is True
    assert settings.docs_enabled is False  # documentation is restricted in production
    assert settings.broker_url == settings.REDIS_URL
    assert settings.result_backend == settings.REDIS_URL


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"MAIL_TRANSPORT": "outbox"}, "MAIL_TRANSPORT=outbox"),
        ({"EGRESS_ALLOW_LOOPBACK_FOR_TESTS": True}, "EGRESS_ALLOW_LOOPBACK_FOR_TESTS"),
        ({"DEMO_SEED_ENABLED": True}, "DEMO_SEED_ENABLED"),
        ({"CELERY_TASK_ALWAYS_EAGER": True}, "CELERY_TASK_ALWAYS_EAGER"),
        ({"RATE_LIMIT_BACKEND": "memory"}, "RATE_LIMIT_BACKEND"),
        ({"COOKIE_SECURE": False}, "COOKIE_SECURE"),
        ({"APP_BASE_URL": "http://cybershield.example.com"}, "APP_BASE_URL"),
        ({"REDIS_URL": "", "CELERY_BROKER_URL": ""}, "REDIS_URL or CELERY_BROKER_URL"),
        ({"API_DOCS_ENABLED": True}, "API_DOCS_ENABLED"),
        ({"SMTP_HOST": ""}, "SMTP_HOST"),
        ({"WORKER_DATABASE_URL": ""}, "WORKER_DATABASE_URL is required in production"),
        (
            {"SCAN_HARD_TIME_LIMIT_SECONDS": 300, "SCAN_SOFT_TIME_LIMIT_SECONDS": 300},
            "SCAN_HARD_TIME_LIMIT_SECONDS must exceed SCAN_SOFT_TIME_LIMIT_SECONDS",
        ),
        (
            {"SCAN_VISIBILITY_TIMEOUT_SECONDS": 360, "SCAN_HARD_TIME_LIMIT_SECONDS": 360},
            "SCAN_VISIBILITY_TIMEOUT_SECONDS must exceed SCAN_HARD_TIME_LIMIT_SECONDS",
        ),
        (
            {"SCAN_STALE_AFTER_SECONDS": 30, "SCAN_HEARTBEAT_INTERVAL_SECONDS": 10},
            "SCAN_STALE_AFTER_SECONDS must exceed three heartbeat intervals",
        ),
        (
            {"SCAN_RECONCILE_INTERVAL_SECONDS": 120, "SCAN_STALE_AFTER_SECONDS": 120},
            "SCAN_RECONCILE_INTERVAL_SECONDS must be shorter than SCAN_STALE_AFTER_SECONDS",
        ),
        (
            {"REPORT_HARD_TIME_LIMIT_SECONDS": 60, "REPORT_SOFT_TIME_LIMIT_SECONDS": 60},
            "REPORT_HARD_TIME_LIMIT_SECONDS must exceed REPORT_SOFT_TIME_LIMIT_SECONDS",
        ),
        (
            {"REPORT_STALE_AFTER_SECONDS": 90, "REPORT_HARD_TIME_LIMIT_SECONDS": 90},
            "REPORT_STALE_AFTER_SECONDS must exceed REPORT_HARD_TIME_LIMIT_SECONDS",
        ),
        (
            {"SCAN_VISIBILITY_TIMEOUT_SECONDS": 120, "REPORT_HARD_TIME_LIMIT_SECONDS": 120},
            "SCAN_VISIBILITY_TIMEOUT_SECONDS must exceed REPORT_HARD_TIME_LIMIT_SECONDS",
        ),
        (
            {"AI_MODEL": "some-model", "SCAN_VISIBILITY_TIMEOUT_SECONDS": 330, "SCAN_HARD_TIME_LIMIT_SECONDS": 320},
            "SCAN_VISIBILITY_TIMEOUT_SECONDS must exceed 330",
        ),
    ],
)
def test_production_refuses_development_and_test_settings(overrides: dict[str, object], fragment: str) -> None:
    with pytest.raises(ValidationError) as info:
        Settings(**production_settings(**overrides))
    assert fragment in str(info.value)
    assert "invalid production configuration" in str(info.value)


def test_database_url_is_required() -> None:
    with pytest.raises(ValidationError) as info:
        Settings(_env_file=None, DATABASE_URL="")
    assert "DATABASE_URL is required" in str(info.value)


def test_documentation_flag() -> None:
    base = {"_env_file": None, "APP_ENV": "development", "DATABASE_URL": "postgresql+psycopg://x@/x"}
    assert Settings(**base).docs_enabled is True
    assert Settings(**base, API_DOCS_ENABLED=False).docs_enabled is False
    assert Settings(**production_settings(API_DOCS_ENABLED=False)).docs_enabled is False


def test_purge_batch_size_is_bounded_by_the_hard_maximum() -> None:
    base = {"_env_file": None, "APP_ENV": "development", "DATABASE_URL": "postgresql+psycopg://x@/x"}
    assert Settings(**base).AUDIT_PURGE_BATCH_SIZE == AUDIT_PURGE_BATCH_DEFAULT
    assert Settings(**base, AUDIT_PURGE_BATCH_SIZE=1).AUDIT_PURGE_BATCH_SIZE == 1
    assert (
        Settings(**base, AUDIT_PURGE_BATCH_SIZE=AUDIT_PURGE_BATCH_HARD_MAX).AUDIT_PURGE_BATCH_SIZE
        == AUDIT_PURGE_BATCH_HARD_MAX
    )
    for invalid in (0, AUDIT_PURGE_BATCH_HARD_MAX + 1):
        with pytest.raises(ValidationError):
            Settings(**base, AUDIT_PURGE_BATCH_SIZE=invalid)


def test_other_approved_bounds() -> None:
    base = {"_env_file": None, "APP_ENV": "development", "DATABASE_URL": "postgresql+psycopg://x@/x"}
    with pytest.raises(ValidationError):
        Settings(**base, PASSWORD_MIN_LENGTH=11)
    with pytest.raises(ValidationError):
        Settings(**base, SCAN_MAX_ADDITIONAL_ASSETS=4)
    with pytest.raises(ValidationError):
        Settings(**base, VERIFICATION_MAX_ATTEMPTS=0)
    assert Settings(**base, PASSWORD_MIN_LENGTH=12).PASSWORD_MIN_LENGTH == 12
    assert Settings(**base, SCAN_MAX_ADDITIONAL_ASSETS=3).SCAN_MAX_ADDITIONAL_ASSETS == 3


def test_cors_origins_are_explicit_and_never_a_wildcard() -> None:
    base = {"_env_file": None, "APP_ENV": "development", "DATABASE_URL": "postgresql+psycopg://x@/x"}
    with pytest.raises(ValidationError):
        Settings(**base, CORS_ORIGINS="*")
    with pytest.raises(ValidationError):
        Settings(**base, CORS_ORIGINS="https://app.example.com,*")
    settings = Settings(**base, CORS_ORIGINS="https://app.example.com, https://admin.example.com")
    assert settings.cors_origins == ["https://app.example.com", "https://admin.example.com"]


def test_the_report_settings_have_their_defaults_and_bounds() -> None:
    base = {"_env_file": None, "APP_ENV": "development", "DATABASE_URL": "postgresql+psycopg://x@/x"}
    settings = Settings(**base)
    assert settings.REPORTS_QUEUE == "reports"
    assert settings.REPORT_SOFT_TIME_LIMIT_SECONDS == 60
    assert settings.REPORT_HARD_TIME_LIMIT_SECONDS == 90
    assert settings.REPORT_STALE_AFTER_SECONDS == 300
    assert settings.REPORT_TASK_MAX_RETRIES == 3
    assert settings.REPORT_TASK_RETRY_DELAY_SECONDS == 5
    assert settings.REPORT_MAX_BYTES == 10 * 1024 * 1024
    assert settings.REPORT_RATE_LIMIT_PER_HOUR == 20
    for invalid in (
        {"REPORT_SOFT_TIME_LIMIT_SECONDS": 9},
        {"REPORT_HARD_TIME_LIMIT_SECONDS": 19},
        {"REPORT_STALE_AFTER_SECONDS": 59},
        {"REPORT_TASK_MAX_RETRIES": 11},
        {"REPORT_TASK_RETRY_DELAY_SECONDS": 0},
        {"REPORT_MAX_BYTES": 1023},
        {"REPORT_MAX_BYTES": 50 * 1024 * 1024 + 1},
        {"REPORT_RATE_LIMIT_PER_HOUR": 0},
    ):
        with pytest.raises(ValidationError):
            Settings(**base, **invalid)


def test_a_relative_report_storage_directory_is_resolved_against_the_backend_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The API reads report files and the worker writes them: both must resolve the same directory."""
    # The default, whatever the test session exported for the other suites.
    monkeypatch.delenv("REPORT_STORAGE_DIR", raising=False)
    base = {"_env_file": None, "APP_ENV": "development", "DATABASE_URL": "postgresql+psycopg://x@/x"}
    assert Settings(**base).REPORT_STORAGE_DIR == BACKEND_ROOT / "var" / "reports"
    assert Settings(**base, REPORT_STORAGE_DIR="var/other").REPORT_STORAGE_DIR == BACKEND_ROOT / "var" / "other"
    absolute = Settings(**base, REPORT_STORAGE_DIR=Path("/srv/reports")).REPORT_STORAGE_DIR
    assert absolute == Path("/srv/reports")


def test_settings_are_cached() -> None:
    assert get_settings() is get_settings()


def test_preview_frame_ancestors_must_be_explicit_origins() -> None:
    base = {"_env_file": None, "APP_ENV": "development", "DATABASE_URL": "postgresql+psycopg://x@/x"}
    for invalid in (
        "*",
        "https://pane.example/path",
        "pane.example",
        "ftp://pane.example",
        "https://u:p@pane.example",
        "https://pane.example:0",
    ):
        with pytest.raises(ValidationError):
            Settings(**base, PREVIEW_FRAME_ANCESTORS=invalid)
    settings = Settings(**base, PREVIEW_FRAME_ANCESTORS="  https://pane.example   http://localhost:5173 ")
    assert settings.PREVIEW_FRAME_ANCESTORS == "https://pane.example http://localhost:5173"
    assert Settings(**base).PREVIEW_FRAME_ANCESTORS == ""


def test_production_refuses_preview_frame_ancestors() -> None:
    with pytest.raises(ValidationError) as info:
        Settings(**production_settings(PREVIEW_FRAME_ANCESTORS="https://pane.example"))
    assert "PREVIEW_FRAME_ANCESTORS" in str(info.value)
    assert "invalid production configuration" in str(info.value)
