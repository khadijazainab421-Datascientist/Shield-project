"""Changing and resetting the password (WP2)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import verify_password
from app.modules.audit.models import AuditLog
from app.modules.auth.models import EmailToken, User, UserSession
from app.modules.organizations.models import Organization
from tests.support.factories import create_session, now
from tests.support.http import (
    CHANGE_PASSWORD_URL,
    ME_URL,
    NEW_PASSWORD,
    SESSION_COOKIE,
    STRONG_PASSWORD,
    csrf,
    login,
    sign_in,
)
from tests.support.mailer import RecordingMailer

RESET_URL = "/api/v1/auth/reset-password"
FORGOT_URL = "/api/v1/auth/forgot-password"


def test_change_password(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    response = client.post(
        CHANGE_PASSWORD_URL,
        json={"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD},
        headers=csrf(client),
    )
    assert response.status_code == 200
    assert "Other sessions have been signed out" in response.json()["message"]

    user = admin_session.get(User, body["user"]["id"])
    assert user is not None
    admin_session.refresh(user)
    assert verify_password(user.password_hash, NEW_PASSWORD, Settings(_env_file=None, DATABASE_URL="x"))  # type: ignore[call-arg]
    assert not verify_password(user.password_hash, STRONG_PASSWORD, Settings(_env_file=None, DATABASE_URL="x"))  # type: ignore[call-arg]
    assert user.password_changed_at is not None
    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "auth.password_changed"))
    assert audit is not None
    assert audit.actor_user_id == user.id
    assert str(audit.organization_id) == body["organization"]["id"]

    client.cookies.clear()
    assert login(client, body["user"]["email"], STRONG_PASSWORD).status_code == 401
    assert login(client, body["user"]["email"], NEW_PASSWORD).status_code == 200


def test_change_password_revokes_every_other_session_but_keeps_the_current_one(
    client: TestClient, admin_session: Session
) -> None:
    body = sign_in(client)
    current_cookie = client.cookies[SESSION_COOKIE]
    user = admin_session.get(User, body["user"]["id"])
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert user is not None and organization is not None
    other, other_token = create_session(admin_session, user, organization)
    admin_session.commit()

    response = client.post(
        CHANGE_PASSWORD_URL,
        json={"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD},
        headers=csrf(client),
    )
    assert response.status_code == 200
    assert client.get(ME_URL).status_code == 200

    admin_session.refresh(other)
    assert other.revoked_at is not None
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, other_token)
    assert client.get(ME_URL).status_code == 401

    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, current_cookie)
    assert client.get(ME_URL).status_code == 200


@pytest.mark.parametrize(
    ("payload", "status", "code"),
    [
        ({"current_password": "wrong-password-here", "new_password": NEW_PASSWORD}, 400, "invalid_password"),
        ({"current_password": STRONG_PASSWORD, "new_password": STRONG_PASSWORD}, 400, "password_unchanged"),
        ({"current_password": STRONG_PASSWORD, "new_password": "short"}, 422, "validation_error"),
        ({"current_password": STRONG_PASSWORD, "new_password": "password1234"}, 422, "validation_error"),
        ({"current_password": STRONG_PASSWORD}, 422, "validation_error"),
    ],
)
def test_change_password_rejects_bad_input(
    client: TestClient, admin_session: Session, payload: dict[str, str], status: int, code: str
) -> None:
    body = sign_in(client)
    response = client.post(CHANGE_PASSWORD_URL, json=payload, headers=csrf(client))
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    user = admin_session.get(User, body["user"]["id"])
    assert user is not None
    admin_session.refresh(user)
    assert user.password_changed_at is None
    # Nothing is audited but the registration and, when the password was wrong, the refusal.
    expected = ["auth.password_change_failed"] if code == "invalid_password" else []
    assert sorted(admin_session.scalars(select(AuditLog.action)).all()) == [*expected, "auth.register"]


def test_password_change_attempts_are_rate_limited_and_audited(
    client: TestClient, admin_session: Session, settings: Settings
) -> None:
    body = sign_in(client)
    wrong = {"current_password": "not the current password", "new_password": NEW_PASSWORD}
    for _ in range(settings.PASSWORD_CHANGE_RATE_LIMIT_PER_HOUR):
        response = client.post(CHANGE_PASSWORD_URL, json=wrong, headers=csrf(client))
        assert response.status_code == 400
        assert response.json()["error"]["code"] == "invalid_password"

    # Even the correct password is refused while the limit lasts.
    right = {"current_password": STRONG_PASSWORD, "new_password": NEW_PASSWORD}
    limited = client.post(CHANGE_PASSWORD_URL, json=right, headers=csrf(client))
    assert limited.status_code == 429
    assert limited.json()["error"]["details"]["bucket"] == "password-change"
    assert int(limited.headers["retry-after"]) >= 1

    denials = admin_session.scalars(select(AuditLog).where(AuditLog.action == "auth.password_change_failed")).all()
    assert len(denials) == settings.PASSWORD_CHANGE_RATE_LIMIT_PER_HOUR
    assert {str(row.actor_user_id) for row in denials} == {body["user"]["id"]}
    assert denials[0].meta == {"reason": "invalid_password"}

    # The limit belongs to the user: another account is not affected.
    client.cookies.clear()
    sign_in(client)
    assert client.post(CHANGE_PASSWORD_URL, json=right, headers=csrf(client)).status_code == 200


def test_password_reset_flow(client: TestClient, admin_session: Session, mailer: RecordingMailer) -> None:
    body = sign_in(client)
    email = body["user"]["email"]
    current_cookie = client.cookies[SESSION_COOKIE]

    requested = client.post(FORGOT_URL, json={"email": email})
    assert requested.status_code == 202
    token = mailer.last_token()
    assert mailer.last.to == email
    assert mailer.last_link().startswith("http://testserver/reset-password?token=")
    row = admin_session.scalar(select(EmailToken).where(EmailToken.purpose == "reset_password"))
    assert row is not None and row.used_at is None

    # A password that breaks the policy leaves the token usable.
    rejected = client.post(RESET_URL, json={"token": token, "new_password": "short"})
    assert rejected.status_code == 422
    admin_session.refresh(row)
    assert row.used_at is None

    response = client.post(RESET_URL, json={"token": token, "new_password": NEW_PASSWORD})
    assert response.status_code == 200
    assert response.json() == {"message": "Your password has been reset. You can sign in now."}
    admin_session.refresh(row)
    assert row.used_at is not None

    # Every session is revoked, including the one this client holds.
    session_row = admin_session.get(UserSession, body["session_id"])
    assert session_row is not None
    admin_session.refresh(session_row)
    assert session_row.revoked_at is not None
    assert client.get(ME_URL).status_code == 401
    assert client.cookies.get(SESSION_COOKIE) == current_cookie

    client.cookies.clear()
    assert login(client, email, STRONG_PASSWORD).status_code == 401
    assert login(client, email, NEW_PASSWORD).status_code == 200

    # The token is single use.
    again = client.post(RESET_URL, json={"token": token, "new_password": "yet-another-passphrase"})
    assert again.status_code == 400
    assert again.json()["error"]["code"] == "invalid_token"

    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "auth.password_reset"))
    assert audit is not None
    assert str(audit.actor_user_id) == body["user"]["id"]
    assert str(audit.organization_id) == body["organization"]["id"]
    assert audit.meta == {"sessions_revoked": True}


def test_expired_reset_token_is_rejected(client: TestClient, admin_session: Session, mailer: RecordingMailer) -> None:
    body = sign_in(client)
    client.post(FORGOT_URL, json={"email": body["user"]["email"]})
    token = mailer.last_token()
    row = admin_session.scalar(select(EmailToken).where(EmailToken.purpose == "reset_password"))
    assert row is not None
    row.expires_at = now() - timedelta(seconds=1)
    admin_session.commit()

    response = client.post(RESET_URL, json={"token": token, "new_password": NEW_PASSWORD})
    assert response.status_code == 400
    assert response.json()["error"]["message"] == "This link is invalid or has expired."
    client.cookies.clear()
    assert login(client, body["user"]["email"], STRONG_PASSWORD).status_code == 200


def test_reset_token_cannot_be_used_for_email_verification(client: TestClient, mailer: RecordingMailer) -> None:
    body = sign_in(client)
    client.post(FORGOT_URL, json={"email": body["user"]["email"]})
    response = client.post("/api/v1/auth/verify-email", json={"token": mailer.last_token()})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_token"
    assert client.get(ME_URL).json()["user"]["email_verified"] is False


def test_password_reset_clears_a_lockout(client: TestClient, admin_session: Session, mailer: RecordingMailer) -> None:
    body = sign_in(client)
    email = body["user"]["email"]
    user = admin_session.get(User, body["user"]["id"])
    assert user is not None
    user.failed_login_attempts = 3
    user.locked_until = now() + timedelta(minutes=15)
    admin_session.commit()

    client.post(FORGOT_URL, json={"email": email})
    assert client.post(RESET_URL, json={"token": mailer.last_token(), "new_password": NEW_PASSWORD}).status_code == 200
    admin_session.refresh(user)
    assert user.failed_login_attempts == 0
    assert user.locked_until is None
    client.cookies.clear()
    assert login(client, email, NEW_PASSWORD).status_code == 200


def test_password_reset_endpoints_are_rate_limited(
    client: TestClient, settings: Settings, mailer: RecordingMailer
) -> None:
    body = sign_in(client)
    for _ in range(settings.PASSWORD_RESET_RATE_LIMIT_PER_HOUR):
        assert client.post(FORGOT_URL, json={"email": body["user"]["email"]}).status_code == 202
    limited = client.post(FORGOT_URL, json={"email": body["user"]["email"]})
    assert limited.status_code == 429
    assert limited.json()["error"]["details"]["bucket"] == "password-reset"
    assert client.post(RESET_URL, json={"token": mailer.last_token(), "new_password": NEW_PASSWORD}).status_code == 429
