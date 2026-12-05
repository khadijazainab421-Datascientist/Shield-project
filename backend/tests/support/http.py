"""HTTP helpers for API tests: register, sign in, and send the CSRF header."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi.testclient import TestClient

STRONG_PASSWORD = "a-long-enough-passphrase"
NEW_PASSWORD = "another-long-passphrase"

REGISTER_URL = "/api/v1/auth/register"
LOGIN_URL = "/api/v1/auth/login"
LOGOUT_URL = "/api/v1/auth/logout"
ME_URL = "/api/v1/auth/me"
CHANGE_PASSWORD_URL = "/api/v1/auth/change-password"
SESSIONS_URL = "/api/v1/auth/sessions"
VERIFY_EMAIL_URL = "/api/v1/auth/verify-email"
RESEND_VERIFICATION_URL = "/api/v1/auth/resend-verification"
FORGOT_PASSWORD_URL = "/api/v1/auth/forgot-password"
RESET_PASSWORD_URL = "/api/v1/auth/reset-password"

ORGANIZATION_URL = "/api/v1/organizations/current"
MEMBERS_URL = "/api/v1/organizations/current/members"

CSRF_COOKIE = "cybershield_csrf"
SESSION_COOKIE = "cybershield_session"


def unique_email() -> str:
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


def register_payload(
    *,
    email: str | None = None,
    password: str = STRONG_PASSWORD,
    full_name: str = "Test User",
    organization_name: str = "Test Organization",
) -> dict[str, str]:
    return {
        "email": email or unique_email(),
        "password": password,
        "full_name": full_name,
        "organization_name": organization_name,
    }


def register(client: TestClient, **overrides: str) -> Any:
    """Register a user; the client keeps the session and CSRF cookies."""
    return client.post(REGISTER_URL, json=register_payload(**overrides))


def login(client: TestClient, email: str, password: str = STRONG_PASSWORD) -> Any:
    return client.post(LOGIN_URL, json={"email": email, "password": password})


def csrf(client: TestClient) -> dict[str, str]:
    """The CSRF header for the session the client currently holds."""
    return {"X-CSRF-Token": client.cookies.get(CSRF_COOKIE, "")}


def sign_in(client: TestClient, **overrides: str) -> dict[str, Any]:
    """Register a new user and return the registration response body."""
    response = register(client, **overrides)
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body
