"""CSRF protection on state-changing requests (WP2; plan Section 5.7, control 4)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from tests.support.http import (
    CHANGE_PASSWORD_URL,
    CSRF_COOKIE,
    LOGIN_URL,
    LOGOUT_URL,
    ME_URL,
    SESSION_COOKIE,
    SESSIONS_URL,
    STRONG_PASSWORD,
    csrf,
    login,
    register_payload,
    sign_in,
    unique_email,
)

Request = Callable[[TestClient, dict[str, str]], Any]


def change_password(client: TestClient, headers: dict[str, str]) -> Any:
    return client.post(
        CHANGE_PASSWORD_URL,
        json={"current_password": STRONG_PASSWORD, "new_password": "another-long-passphrase"},
        headers=headers,
    )


def update_profile(client: TestClient, headers: dict[str, str]) -> Any:
    return client.patch(ME_URL, json={"full_name": "New Name"}, headers=headers)


def logout(client: TestClient, headers: dict[str, str]) -> Any:
    return client.post(LOGOUT_URL, headers=headers)


def revoke_session(client: TestClient, headers: dict[str, str]) -> Any:
    session_id = client.get(SESSIONS_URL).json()["items"][0]["id"]
    return client.delete(f"{SESSIONS_URL}/{session_id}", headers=headers)


STATE_CHANGING: list[tuple[str, Request]] = [
    ("POST /auth/change-password", change_password),
    ("PATCH /auth/me", update_profile),
    ("POST /auth/logout", logout),
    ("DELETE /auth/sessions/{id}", revoke_session),
]


@pytest.mark.parametrize(("name", "send"), STATE_CHANGING, ids=[name for name, _ in STATE_CHANGING])
def test_state_changing_requests_require_the_csrf_header(client: TestClient, name: str, send: Request) -> None:
    sign_in(client)

    missing = send(client, {})
    assert missing.status_code == 403, name
    assert missing.json()["error"]["code"] == "csrf_failed"

    wrong = send(client, {"X-CSRF-Token": "a" * 43})
    assert wrong.status_code == 403, name

    empty = send(client, {"X-CSRF-Token": ""})
    assert empty.status_code == 403, name

    assert send(client, csrf(client)).status_code == 200, name


def test_safe_methods_need_no_csrf_header(client: TestClient) -> None:
    sign_in(client)
    assert client.get(ME_URL).status_code == 200
    assert client.get(SESSIONS_URL).status_code == 200


def test_public_routes_need_no_csrf_header(client: TestClient) -> None:
    payload = register_payload()
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201
    client.cookies.clear()
    assert client.post(LOGIN_URL, json={"email": payload["email"], "password": STRONG_PASSWORD}).status_code == 200
    assert client.post("/api/v1/auth/forgot-password", json={"email": payload["email"]}).status_code == 202


def test_the_csrf_token_is_bound_to_the_session(client: TestClient, admin_session: Session) -> None:
    first = sign_in(client)
    second = sign_in(client)  # the client now holds the second user's session

    response = update_profile(client, {"X-CSRF-Token": first["csrf_token"]})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    assert admin_session.scalar(select(User).where(User.id == first["user"]["id"])).full_name == "Test User"  # type: ignore[union-attr]

    assert update_profile(client, {"X-CSRF-Token": second["csrf_token"]}).status_code == 200
    assert admin_session.scalar(select(User).where(User.id == second["user"]["id"])).full_name == "New Name"  # type: ignore[union-attr]
    assert admin_session.scalar(select(AuditLog).where(AuditLog.action == "profile.updated")) is not None


def test_cookie_attributes(client: TestClient, settings: Settings) -> None:
    response = sign_in_response(client)
    cookies = {header.split("=", 1)[0]: header for header in response.headers.get_list("set-cookie")}
    assert set(cookies) == {SESSION_COOKIE, CSRF_COOKIE}

    session_cookie = cookies[SESSION_COOKIE]
    assert "HttpOnly" in session_cookie
    assert "SameSite=lax" in session_cookie
    assert "Path=/" in session_cookie
    assert f"Max-Age={settings.session_absolute_timeout_seconds}" in session_cookie
    assert ("Secure" in session_cookie) is settings.COOKIE_SECURE

    csrf_cookie = cookies[CSRF_COOKIE]
    assert "HttpOnly" not in csrf_cookie  # the frontend reads it to send the header
    assert "SameSite=lax" in csrf_cookie
    assert ("Secure" in csrf_cookie) is settings.COOKIE_SECURE


def sign_in_response(client: TestClient) -> Any:
    response = client.post("/api/v1/auth/register", json=register_payload(email=unique_email()))
    assert response.status_code == 201
    return response


def test_login_also_rotates_the_csrf_token(client: TestClient) -> None:
    body = sign_in(client)
    email = body["user"]["email"]
    response = login(client, email)
    assert response.status_code == 200
    assert response.json()["csrf_token"] != body["csrf_token"]
    assert client.cookies[CSRF_COOKIE] == response.json()["csrf_token"]
