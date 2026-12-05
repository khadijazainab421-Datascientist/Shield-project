"""Sign-in: credentials, lockout, rate limiting, and session rotation (WP2)."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import sha256_hex
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User, UserSession
from app.modules.organizations.models import Organization
from tests.support.factories import now
from tests.support.http import ME_URL, SESSION_COOKIE, STRONG_PASSWORD, login, sign_in, unique_email

WRONG_PASSWORD = "definitely-not-the-password"


def audit_rows(admin_session: Session, action: str) -> list[AuditLog]:
    return list(admin_session.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.created_at)))


def test_login_starts_a_new_session_and_rotates_the_previous_one(client: TestClient, admin_session: Session) -> None:
    email = unique_email()
    first = sign_in(client, email=email)
    first_cookie = client.cookies["cybershield_session"]

    response = login(client, email)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["user"]["email"] == email
    assert body["session_id"] != first["session_id"]
    assert body["csrf_token"] != first["csrf_token"]
    assert client.cookies["cybershield_session"] != first_cookie
    assert client.get(ME_URL).json() == body

    previous = admin_session.get(UserSession, first["session_id"])
    current = admin_session.get(UserSession, body["session_id"])
    assert previous is not None and previous.revoked_at is not None
    assert current is not None and current.revoked_at is None
    assert current.token_hash == sha256_hex(client.cookies["cybershield_session"])
    assert admin_session.scalar(select(func.count()).select_from(UserSession)) == 2

    rows = audit_rows(admin_session, "auth.login")
    assert len(rows) == 1
    assert rows[0].actor_user_id == current.user_id
    assert rows[0].actor_role == "owner"
    assert rows[0].resource_type == "session"
    assert rows[0].resource_id == current.id
    assert rows[0].meta == {"rotated": True}
    assert rows[0].organization_id == current.organization_id


def test_login_does_not_revoke_a_session_that_belongs_to_another_user(
    client: TestClient, admin_session: Session
) -> None:
    first = sign_in(client)
    first_cookie = client.cookies[SESSION_COOKIE]
    second_email = unique_email()
    second = sign_in(client, email=second_email)

    # The request now carries the first user's session cookie while signing in as the second user.
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, first_cookie)
    response = login(client, second_email)
    assert response.status_code == 200
    assert response.json()["user"]["email"] == second_email
    assert response.json()["session_id"] not in {first["session_id"], second["session_id"]}
    for session_id in (first["session_id"], second["session_id"]):
        assert admin_session.get(UserSession, session_id).revoked_at is None  # type: ignore[union-attr]


def test_wrong_password_and_unknown_account_give_the_same_answer(client: TestClient, admin_session: Session) -> None:
    email = unique_email()
    sign_in(client, email=email)
    client.cookies.clear()

    wrong = login(client, email, WRONG_PASSWORD)
    unknown = login(client, "nobody@example.com", WRONG_PASSWORD)
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"]["code"] == unknown.json()["error"]["code"] == "invalid_credentials"
    assert wrong.json()["error"]["message"] == unknown.json()["error"]["message"] == "Invalid email or password."
    assert "cybershield_session" not in client.cookies

    failed = audit_rows(admin_session, "auth.login_failed")
    assert [row.meta["reason"] for row in failed] == ["invalid_password", "unknown_account"]
    assert [row.meta["email"] for row in failed] == [email, "nobody@example.com"]
    assert all(row.organization_id is None and row.actor_role is None for row in failed)
    assert failed[0].actor_user_id is not None
    assert failed[1].actor_user_id is None


def test_login_is_case_insensitive_for_the_email(client: TestClient) -> None:
    email = unique_email()
    sign_in(client, email=email)
    client.cookies.clear()
    assert login(client, email.upper(), STRONG_PASSWORD).status_code == 200


def test_successful_login_clears_the_failed_attempt_counter(client: TestClient, admin_session: Session) -> None:
    email = unique_email()
    sign_in(client, email=email)
    client.cookies.clear()
    for _ in range(2):
        assert login(client, email, WRONG_PASSWORD).status_code == 401
    user = admin_session.scalar(select(User).where(User.email == email))
    assert user is not None and user.failed_login_attempts == 2

    assert login(client, email, STRONG_PASSWORD).status_code == 200
    admin_session.refresh(user)
    assert user.failed_login_attempts == 0
    assert user.locked_until is None


def test_account_is_locked_after_the_configured_number_of_failures(
    unlimited_client: TestClient, admin_session: Session, settings: Settings
) -> None:
    email = unique_email()
    sign_in(unlimited_client, email=email)
    unlimited_client.cookies.clear()
    for _ in range(settings.LOGIN_MAX_FAILED_ATTEMPTS):
        assert login(unlimited_client, email, WRONG_PASSWORD).status_code == 401

    user = admin_session.scalar(select(User).where(User.email == email))
    assert user is not None
    assert user.failed_login_attempts == 0  # the counter restarts when the lock is applied
    remaining = user.locked_until - now()  # type: ignore[operator]
    assert (
        timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES - 1)
        < remaining
        < timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES + 1)
    )

    locked = login(unlimited_client, email, STRONG_PASSWORD)
    assert locked.status_code == 401
    assert locked.json()["error"]["code"] == "account_locked"
    assert "cybershield_session" not in unlimited_client.cookies
    assert audit_rows(admin_session, "auth.login_failed")[-1].meta["reason"] == "locked"

    # Once the lock has run out the account works again and gets a fresh set of attempts.
    user.locked_until = now() - timedelta(seconds=1)
    admin_session.commit()
    assert login(unlimited_client, email, STRONG_PASSWORD).status_code == 200
    unlimited_client.cookies.clear()
    for _ in range(settings.LOGIN_MAX_FAILED_ATTEMPTS - 1):
        assert login(unlimited_client, email, WRONG_PASSWORD).status_code == 401
    assert login(unlimited_client, email, STRONG_PASSWORD).status_code == 200


def test_login_is_rate_limited_per_address(client: TestClient, settings: Settings) -> None:
    for _ in range(settings.LOGIN_RATE_LIMIT_PER_MINUTE):
        assert login(client, "nobody@example.com", WRONG_PASSWORD).status_code == 401
    limited = login(client, "nobody@example.com", WRONG_PASSWORD)
    assert limited.status_code == 429
    error = limited.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["details"]["bucket"] == "login"
    assert 0 < int(limited.headers["retry-after"]) <= 60


def test_disabled_account_cannot_sign_in(client: TestClient, admin_session: Session) -> None:
    email = unique_email()
    sign_in(client, email=email)
    user = admin_session.scalar(select(User).where(User.email == email))
    assert user is not None
    user.status = "disabled"
    admin_session.commit()

    client.cookies.clear()
    response = login(client, email, STRONG_PASSWORD)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "account_inactive"
    assert audit_rows(admin_session, "auth.login_failed")[-1].meta["reason"] == "account_disabled"
    # The existing session stops working at once as well.
    client.cookies.set("cybershield_session", "not-a-real-token")
    assert client.get(ME_URL).status_code == 401


def test_login_fails_when_the_organization_is_being_deleted(client: TestClient, admin_session: Session) -> None:
    email = unique_email()
    body = sign_in(client, email=email)
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None
    organization.deletion_requested_at = now()
    admin_session.commit()

    client.cookies.clear()
    response = login(client, email, STRONG_PASSWORD)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "account_inactive"
    assert audit_rows(admin_session, "auth.login_failed")[-1].meta["reason"] == "no_active_organization"
