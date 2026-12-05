"""The signed-in user's profile (WP2)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.permissions import Role, permissions_for
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from tests.support.http import ME_URL, csrf, sign_in


def test_me_returns_the_profile_organization_role_and_permissions(client: TestClient) -> None:
    body = sign_in(client, full_name="Ada Lovelace", organization_name="Analytical Engines")
    response = client.get(ME_URL)
    assert response.status_code == 200
    assert response.json() == body
    assert response.json()["user"]["full_name"] == "Ada Lovelace"
    assert response.json()["organization"] == {
        "id": body["organization"]["id"],
        "name": "Analytical Engines",
        "slug": "analytical-engines",
        "created_at": body["organization"]["created_at"],
        "updated_at": body["organization"]["updated_at"],
    }
    assert response.json()["role"] == "owner"
    assert response.json()["permissions"] == permissions_for(Role.OWNER)
    assert response.headers["cache-control"] == "no-store"


def test_update_profile(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client)
    response = client.patch(ME_URL, json={"full_name": "  Grace Hopper  "}, headers=csrf(client))
    assert response.status_code == 200
    assert response.json()["user"]["full_name"] == "Grace Hopper"
    assert response.json()["user"]["email"] == body["user"]["email"]
    assert response.json()["session_id"] == body["session_id"]

    user = admin_session.get(User, body["user"]["id"])
    assert user is not None
    admin_session.refresh(user)
    assert user.full_name == "Grace Hopper"

    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "profile.updated"))
    assert audit is not None
    assert audit.actor_user_id == user.id
    assert audit.actor_role == "owner"
    assert audit.resource_type == "user"
    assert audit.resource_id == user.id
    assert str(audit.organization_id) == body["organization"]["id"]
    assert audit.meta == {"fields": ["full_name"]}


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"full_name": ""},
        {"full_name": "   "},
        {"full_name": "x" * 201},
        {"full_name": 42},
        {"full_name": "Ada", "email": "new@example.com"},  # the address cannot be changed here
        {"full_name": "Ada", "role": "admin"},
    ],
)
def test_update_profile_rejects_malformed_requests(
    client: TestClient, admin_session: Session, payload: dict[str, object]
) -> None:
    body = sign_in(client)
    response = client.patch(ME_URL, json=payload, headers=csrf(client))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"

    user = admin_session.get(User, body["user"]["id"])
    assert user is not None
    admin_session.refresh(user)
    assert user.full_name == "Test User"
    assert admin_session.scalar(select(func.count()).select_from(AuditLog)) == 1  # registration only
