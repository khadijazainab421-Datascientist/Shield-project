"""Tenant isolation for the organization endpoints (plan Sections 5.3 and 5.8).

`/organizations/current` has no path parameter, so the isolation property is
that a caller can only ever see and change their own organization, and that
row-level security hides every other organization's rows from the application
role.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.session import session_scope
from app.main import create_app
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.http import MEMBERS_URL, ORGANIZATION_URL, STRONG_PASSWORD, csrf, sign_in


def test_every_organization_endpoint_returns_only_the_callers_organization(
    make_client: Callable[[], TestClient], admin_session: Session, add_member: Callable[..., User]
) -> None:
    client_a = make_client()
    body_a = sign_in(client_a, organization_name="Organization A")
    add_member(body_a["organization"]["id"], "analyst", email="a-analyst@example.com")

    client_b = make_client()
    body_b = sign_in(client_b, organization_name="Organization B")
    add_member(body_b["organization"]["id"], "viewer", email="b-viewer@example.com")

    # Read: each caller sees their own organization and nothing else.
    assert client_a.get(ORGANIZATION_URL).json() == body_a["organization"]
    assert client_b.get(ORGANIZATION_URL).json() == body_b["organization"]
    members_a = client_a.get(MEMBERS_URL).json()["items"]
    members_b = client_b.get(MEMBERS_URL).json()["items"]
    assert {item["email"] for item in members_a} == {body_a["user"]["email"], "a-analyst@example.com"}
    assert {item["email"] for item in members_b} == {body_b["user"]["email"], "b-viewer@example.com"}
    assert "a-analyst@example.com" not in client_b.get(MEMBERS_URL).text

    # Update: B's owner changes B only.
    response = client_b.patch(ORGANIZATION_URL, json={"name": "Organization B Renamed"}, headers=csrf(client_b))
    assert response.status_code == 200
    admin_session.expire_all()
    organization_a = admin_session.get(Organization, body_a["organization"]["id"])
    assert organization_a is not None and organization_a.name == "Organization A"

    # Delete: A's owner deletes A; B keeps working.
    response = client_a.request(
        "DELETE",
        ORGANIZATION_URL,
        json={"password": STRONG_PASSWORD, "slug": body_a["organization"]["slug"]},
        headers=csrf(client_a),
    )
    assert response.status_code == 202
    assert client_b.get(ORGANIZATION_URL).status_code == 200
    assert {item["email"] for item in client_b.get(MEMBERS_URL).json()["items"]} == {
        body_b["user"]["email"],
        "b-viewer@example.com",
    }
    admin_session.expire_all()
    organization_b = admin_session.get(Organization, body_b["organization"]["id"])
    assert organization_b is not None and organization_b.deletion_requested_at is None


def test_no_organization_route_takes_an_organization_id(settings: Settings) -> None:
    document = create_app(settings).openapi()
    paths = sorted(path for path in document["paths"] if path.startswith("/api/v1/organizations"))
    assert paths == ["/api/v1/organizations/current", "/api/v1/organizations/current/members"]
    assert all("{" not in path for path in paths)


def test_row_level_security_hides_the_other_organization(
    make_client: Callable[[], TestClient], admin_session: Session, add_member: Callable[..., User]
) -> None:
    client_a = make_client()
    body_a = sign_in(client_a, organization_name="Organization A")
    add_member(body_a["organization"]["id"], "analyst", email="a-analyst@example.com")
    client_b = make_client()
    body_b = sign_in(client_b, organization_name="Organization B")
    add_member(body_b["organization"]["id"], "viewer", email="b-viewer@example.com")

    for body in (body_a, body_b):
        with session_scope(body["organization"]["id"]) as session:  # the application role
            organizations = list(session.scalars(select(Organization)))
            memberships = list(session.scalars(select(OrganizationMember)))
            audit_rows = list(session.scalars(select(AuditLog)))
            assert [str(row.id) for row in organizations] == [body["organization"]["id"]]
            assert {str(row.organization_id) for row in memberships} == {body["organization"]["id"]}
            assert {str(row.organization_id) for row in audit_rows} == {body["organization"]["id"]}
    # `users` carries no tenant data and has no policy; the member list is the
    # only place the API shows another user's address, and it is scoped above.
