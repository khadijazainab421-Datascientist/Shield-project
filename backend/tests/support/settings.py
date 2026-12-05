"""Settings objects for tests."""

from __future__ import annotations

from typing import Any


def production_settings(**overrides: Any) -> dict[str, Any]:
    """Keyword arguments for a valid production configuration.

    The explicit empty environment file keeps the developer's own
    `backend/.env.development` and `.env` out of the settings object.
    """
    values: dict[str, Any] = {
        "_env_file": None,
        "APP_ENV": "production",
        "DATABASE_URL": "postgresql+psycopg://cybershield_app:app-secret@db:5432/cybershield",
        "MIGRATION_DATABASE_URL": "postgresql+psycopg://migrator:migration-secret@db:5432/cybershield",
        "RETENTION_DATABASE_URL": "postgresql+psycopg://audit_retention:retention-secret@db:5432/cybershield",
        "WORKER_DATABASE_URL": "postgresql+psycopg://cybershield_worker:worker-secret@db:5432/cybershield",
        "REDIS_URL": "redis://:redis-secret@redis:6379/0",
        "APP_BASE_URL": "https://cybershield.example.com",
        "COOKIE_SECURE": True,
        "RATE_LIMIT_BACKEND": "redis",
        "MAIL_TRANSPORT": "smtp",
        "SMTP_HOST": "smtp.example.com",
        "SMTP_FROM_EMAIL": "security@example.com",
        "EGRESS_ALLOW_LOOPBACK_FOR_TESTS": False,
        "DEMO_SEED_ENABLED": False,
        "CELERY_TASK_ALWAYS_EAGER": False,
        "API_DOCS_ENABLED": None,
    }
    values.update(overrides)
    return values
