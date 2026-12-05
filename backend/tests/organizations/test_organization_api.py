"""The organizations API: read and update the caller's organization (plan Section 5.5)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.audit.models import AuditLog
from app.modules.organizations.models import Organization
from tests.support.factories import create_organization
from tests.support.http import ORGANIZATION_URL, csrf, sign_in


def _audit_rows(admin_session: Session, organization_id: str, action: str) -> list[AuditLog]:
    return list(
        admin_session.scalars(
            select(AuditLog)
            .where(AuditLog.organization_id == organization_id, AuditLog.action == action)
            .order_by(AuditLog.created_at)
        )
    )


def test_current_returns_the_callers_organization(client: TestClient) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    response = client.get(ORGANIZATION_URL)
    assert response.status_code == 200
    assert response.json() == body["organization"]
    assert response.json()["slug"] == "analytical-engines"


def test_current_requires_a_session(client: TestClient) -> None:
    response = client.get(ORGANIZATION_URL)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_update_the_name(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    response = client.patch(ORGANIZATION_URL, json={"name": "Analytical Engines Ltd"}, headers=csrf(client))
    assert response.status_code == 200
    assert response.json()["name"] == "Analytical Engines Ltd"
    assert response.json()["slug"] == "analytical-engines"

    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None
    admin_session.refresh(organization)
    assert organization.name == "Analytical Engines Ltd"

    rows = _audit_rows(admin_session, body["organization"]["id"], "organization.updated")
    assert len(rows) == 1
    row = rows[0]
    assert row.actor_user_id is not None
    assert str(row.actor_user_id) == body["user"]["id"]
    assert row.actor_role == "owner"
    assert row.resource_type == "organization"
    assert str(row.resource_id) == body["organization"]["id"]
    assert row.source == "api"
    assert row.meta == {
        "fields": ["name"],
        "previous": {"name": "Analytical Engines"},
        "new": {"name": "Analytical Engines Ltd"},
    }


def test_update_the_slug_and_normalize_its_case(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    response = client.patch(ORGANIZATION_URL, json={"slug": "  Acme-Corp  "}, headers=csrf(client))
    assert response.status_code == 200
    assert response.json()["slug"] == "acme-corp"
    assert client.get(ORGANIZATION_URL).json()["slug"] == "acme-corp"
    assert admin_session.get(Organization, body["organization"]["id"]) is not None
    admin_session.expire_all()
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None and organization.slug == "acme-corp"
    rows = _audit_rows(admin_session, body["organization"]["id"], "organization.updated")
    assert len(rows) == 1
    assert rows[0].meta == {
        "fields": ["slug"],
        "previous": {"slug": "analytical-engines"},
        "new": {"slug": "acme-corp"},
    }


def test_update_the_name_and_the_slug_together(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    response = client.patch(ORGANIZATION_URL, json={"name": "Acme", "slug": "acme"}, headers=csrf(client))
    assert response.status_code == 200
    assert response.json()["name"] == "Acme"
    assert response.json()["slug"] == "acme"
    rows = _audit_rows(admin_session, body["organization"]["id"], "organization.updated")
    assert len(rows) == 1
    assert rows[0].meta["fields"] == ["name", "slug"]


def test_a_slug_that_another_organization_uses_is_refused(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    create_organization(admin_session, name="Acme", slug="acme")
    admin_session.commit()  # the request below waits for the unique index to see this row
    response = client.patch(ORGANIZATION_URL, json={"slug": "acme"}, headers=csrf(client))
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "conflict"
    assert response.json()["error"]["details"] == {"field": "slug"}

    admin_session.expire_all()
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None and organization.slug == "analytical-engines"
    assert _audit_rows(admin_session, body["organization"]["id"], "organization.updated") == []


@pytest.mark.parametrize(
    "slug",
    ["Acme Corp", "-acme", "acme-", "acme_corp", "acme.corp", "a" * 101, "", "   "],
)
def test_a_slug_that_does_not_match_the_format_is_refused(client: TestClient, slug: str) -> None:
    sign_in(client, organization_name="Analytical Engines")
    response = client.patch(ORGANIZATION_URL, json={"slug": slug}, headers=csrf(client))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"unknown": "field"},
        {"name": "   "},
        {"name": "x" * 201},
        {"id": "00000000-0000-0000-0000-000000000000"},
        {"name": "Acme", "slug": "Bad Slug"},
    ],
)
def test_an_invalid_body_is_refused(client: TestClient, payload: dict[str, str]) -> None:
    sign_in(client, organization_name="Analytical Engines")
    response = client.patch(ORGANIZATION_URL, json=payload, headers=csrf(client))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_update_requires_the_csrf_header(client: TestClient) -> None:
    sign_in(client, organization_name="Analytical Engines")
    response = client.patch(ORGANIZATION_URL, json={"name": "Renamed"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    assert client.get(ORGANIZATION_URL).json()["name"] == "Analytical Engines"


def test_unchanged_values_write_no_audit_row(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    response = client.patch(
        ORGANIZATION_URL,
        json={"name": "Analytical Engines", "slug": "analytical-engines"},
        headers=csrf(client),
    )
    assert response.status_code == 200
    assert response.json() == body["organization"]
    assert _audit_rows(admin_session, body["organization"]["id"], "organization.updated") == []
