"""Session cookies.

The session cookie is `HttpOnly` and `SameSite=Lax`; the CSRF cookie is readable
by the frontend so that it can send the token back in the `X-CSRF-Token` header.
"""

from __future__ import annotations

from fastapi import Response

from app.core.config import Settings


def set_session_cookies(response: Response, *, session_token: str, csrf_token: str, settings: Settings) -> None:
    max_age = settings.session_absolute_timeout_seconds
    response.set_cookie(
        settings.SESSION_COOKIE_NAME,
        session_token,
        max_age=max_age,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )
    response.set_cookie(
        settings.CSRF_COOKIE_NAME,
        csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )


def clear_session_cookies(response: Response, settings: Settings) -> None:
    for name in (settings.SESSION_COOKIE_NAME, settings.CSRF_COOKIE_NAME):
        response.delete_cookie(name, path="/", domain=settings.COOKIE_DOMAIN, samesite="lax")
