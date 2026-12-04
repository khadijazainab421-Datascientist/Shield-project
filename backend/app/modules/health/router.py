"""Liveness and readiness probes.

Both routes are public: they are listed in `app.core.permissions.PUBLIC_ROUTES`
and need no session. They reveal no configuration values, only whether each
dependency answered.
"""

from __future__ import annotations

import redis
from fastapi import APIRouter, Request
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.core.errors import ServiceUnavailableError

router = APIRouter(tags=["health"])


def _settings(request: Request) -> Settings:
    """The settings the application was created with, not the process-wide cached ones."""
    settings: Settings | None = getattr(request.app.state, "settings", None)
    return settings if settings is not None else get_settings()


def _database_ok(settings: Settings) -> bool:
    from app.db.session import get_engine

    try:
        with get_engine(settings).connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def _redis_ok(settings: Settings) -> bool:
    if not settings.REDIS_URL:
        return False
    try:
        with redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=2, socket_timeout=2) as client:
            return bool(client.ping())
    except redis.RedisError:
        return False


@router.get("/health/live", summary="Liveness probe")
def live() -> dict[str, str]:
    """The process is running and able to answer requests."""
    return {"status": "ok"}


@router.get("/health/ready", summary="Readiness probe")
def ready(request: Request) -> dict[str, object]:
    """The process can reach its database and its Redis instance."""
    settings = _settings(request)
    checks = {
        "database": "ok" if _database_ok(settings) else "failed",
        "redis": "ok" if _redis_ok(settings) else "failed",
    }
    if "failed" in checks.values():
        raise ServiceUnavailableError("The service is not ready.", details={"checks": checks})
    return {"status": "ok", "checks": checks}
