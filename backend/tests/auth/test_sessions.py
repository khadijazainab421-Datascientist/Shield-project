"""Sessions: logout, the session list, revocation, and timeouts (WP2)."""

from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User, UserSession
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.factories import create_membership, create_organization, create_session, create_user, now
from tests.support.http import (
    CSRF_COOKIE,
    LOGOUT_URL,
    ME_URL,
    SESSION_COOKIE,
    SESSIONS_URL,
    csrf,
    sign_in,
)


def use_session(client: TestClient, raw_token: str) -> None:
    """Replace whatever the client holds with one session cookie."""
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, raw_token)


def test_me_requires_a_valid_session(client: TestClient) -> None:
    assert client.get(ME_URL).status_code == 401
    assert client.get(ME_URL).json()["error"]["code"] == "unauthenticated"
    use_session(client, "not-a-real-session-token")
    assert client.get(ME_URL).status_code == 401


def test_logout_revokes_the_session_and_clears_the_cookies(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    response = client.post(LOGOUT_URL, headers=csrf(client))
    assert response.status_code == 200
    assert response.json() == {"message": "You have been signed out."}
    assert SESSION_COOKIE not in client.cookies
    assert CSRF_COOKIE not in client.cookies
    assert client.get(ME_URL).status_code == 401

    row = admin_session.get(UserSession, body["session_id"])
    assert row is not None and row.revoked_at is not None
    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "auth.logout"))
    assert audit is not None
    assert audit.actor_user_id == row.user_id
    assert audit.resource_id == row.id
    assert audit.organization_id == row.organization_id


def test_logout_without_the_csrf_header_changes_nothing(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    response = client.post(LOGOUT_URL)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    assert admin_session.get(UserSession, body["session_id"]).revoked_at is None  # type: ignore[union-attr]
    assert client.get(ME_URL).status_code == 200


def test_session_list_shows_only_the_callers_active_sessions(
    client: TestClient, admin_session: Session, settings: Settings
) -> None:
    body = sign_in(client)
    user = admin_session.get(User, body["user"]["id"])
    assert user is not None

    other_org = create_organization(admin_session)
    other_user = create_user(admin_session)
    create_membership(admin_session, other_org, other_user)
    create_session(admin_session, other_user, other_org)
    revoked, _ = create_session(admin_session, user, admin_session.get(Organization, body["organization"]["id"]))  # type: ignore[arg-type]
    revoked.revoked_at = now()
    create_session(
        admin_session,
        user,
        admin_session.get(Organization, body["organization"]["id"]),  # type: ignore[arg-type]
        idle_for=timedelta(seconds=settings.session_idle_timeout_seconds + 60),
    )
    create_session(
        admin_session,
        user,
        admin_session.get(Organization, body["organization"]["id"]),  # type: ignore[arg-type]
        expires_in=timedelta(seconds=-1),
    )
    admin_session.commit()

    response = client.get(SESSIONS_URL)
    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["id"] for item in items] == [body["session_id"]]
    assert items[0]["current"] is True
    assert items[0]["ip_address"] == "testclient"
    assert items[0]["user_agent"] == "testclient"


def test_revoking_another_session_of_the_same_user(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    user = admin_session.get(User, body["user"]["id"])
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert user is not None and organization is not None
    other, other_token = create_session(admin_session, user, organization)
    admin_session.commit()

    response = client.delete(f"{SESSIONS_URL}/{other.id}", headers=csrf(client))
    assert response.status_code == 200
    assert response.json() == {"message": "Session revoked."}
    admin_session.refresh(other)  # the row was changed by another session
    assert other.revoked_at is not None
    assert client.get(ME_URL).status_code == 200  # the current session is untouched

    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "auth.session_revoked"))
    assert audit is not None
    assert audit.resource_id == other.id
    assert audit.meta == {"current": False}

    use_session(client, other_token)
    assert client.get(ME_URL).status_code == 401


def test_revoking_the_current_session_clears_the_cookies(client: TestClient) -> None:
    body = sign_in(client)
    response = client.delete(f"{SESSIONS_URL}/{body['session_id']}", headers=csrf(client))
    assert response.status_code == 200
    assert SESSION_COOKIE not in client.cookies
    assert client.get(ME_URL).status_code == 401


def test_a_session_of_another_user_cannot_be_found_or_revoked(client: TestClient, admin_session: Session) -> None:
    sign_in(client)
    other_org = create_organization(admin_session)
    other_user = create_user(admin_session)
    create_membership(admin_session, other_org, other_user)
    other, other_token = create_session(admin_session, other_user, other_org)
    admin_session.commit()

    response = client.delete(f"{SESSIONS_URL}/{other.id}", headers=csrf(client))
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    admin_session.refresh(other)
    assert other.revoked_at is None
    assert client.get(f"{SESSIONS_URL}/{uuid.uuid4()}", headers=csrf(client)).status_code == 405

    use_session(client, other_token)
    assert client.get(ME_URL).status_code == 200  # and it still works for its owner


def test_idle_timeout(client: TestClient, admin_session: Session, settings: Settings) -> None:
    sign_in(client)
    organization = create_organization(admin_session)
    user = create_user(admin_session)
    create_membership(admin_session, organization, user)
    row, token = create_session(admin_session, user, organization)
    admin_session.commit()

    use_session(client, token)
    assert client.get(ME_URL).status_code == 200

    row.last_seen_at = now() - timedelta(seconds=settings.session_idle_timeout_seconds + 1)
    admin_session.commit()
    response = client.get(ME_URL)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_absolute_timeout(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    row = admin_session.get(UserSession, body["session_id"])
    assert row is not None
    row.expires_at = now() - timedelta(seconds=1)
    admin_session.commit()
    assert client.get(ME_URL).status_code == 401
    assert client.get(SESSIONS_URL).status_code == 401
    assert client.post(LOGOUT_URL, headers=csrf(client)).status_code == 401


def test_last_seen_is_refreshed_at_most_once_per_interval(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    row = admin_session.get(UserSession, body["session_id"])
    assert row is not None
    original = row.last_seen_at

    assert client.get(ME_URL).status_code == 200
    admin_session.refresh(row)
    assert row.last_seen_at == original  # inside the interval nothing is written

    row.last_seen_at = now() - timedelta(minutes=5)
    admin_session.commit()
    assert client.get(ME_URL).status_code == 200
    admin_session.refresh(row)
    assert row.last_seen_at > now() - timedelta(minutes=1)


def test_a_removed_membership_invalidates_the_session_immediately(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    membership = admin_session.scalar(
        select(OrganizationMember).where(OrganizationMember.user_id == body["user"]["id"])
    )
    assert membership is not None
    admin_session.delete(membership)
    admin_session.commit()
    assert client.get(ME_URL).status_code == 401


def test_an_organization_pending_deletion_invalidates_every_session(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None
    organization.deletion_requested_at = now()
    admin_session.commit()
    assert client.get(ME_URL).status_code == 401


def test_only_the_hash_of_a_session_token_is_stored(client: TestClient, admin_session: Session) -> None:
    sign_in(client)
    raw = client.cookies[SESSION_COOKIE]
    assert len(raw) >= 43
    rows = admin_session.execute(
        select(UserSession.token_hash, UserSession.csrf_token, UserSession.ip_address, UserSession.user_agent)
    ).all()
    assert len(rows) == 1
    assert raw not in {value for row in rows for value in row}
    assert admin_session.scalar(select(func.count()).select_from(UserSession).where(UserSession.token_hash == raw)) == 0
