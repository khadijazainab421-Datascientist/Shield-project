"""FastAPI dependencies shared by every module."""

from __future__ import annotations

from fastapi import Depends, Request

from app.core.config import Settings, get_settings
from app.core.middleware import client_ip
from app.core.rate_limit import RateLimiter, get_rate_limiter


def get_app_settings(request: Request) -> Settings:
    """The settings the application was created with (tests build one with test settings)."""
    settings: Settings | None = getattr(request.app.state, "settings", None)
    return settings if settings is not None else get_settings()


def get_limiter(settings: Settings = Depends(get_app_settings)) -> RateLimiter:
    return get_rate_limiter(settings)


def client_address(request: Request, settings: Settings) -> str:
    """The caller's address for rate limiting and audit records."""
    return client_ip(request.scope, request.headers, settings) or "unknown"


def user_agent(request: Request) -> str:
    return request.headers.get("user-agent", "")[:500]
