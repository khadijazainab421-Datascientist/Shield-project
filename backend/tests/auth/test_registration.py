"""Registration (WP2)."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import sha256_hex
from app.modules.audit.models import AuditLog
from app.modules.auth.models import EmailToken, User, UserSession
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.http import REGISTER_URL, STRONG_PASSWORD, register, register_payload, unique_email
from tests.support.mailer import RecordingMailer

SLUG = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")


def test_registration_creates_the_account_organization_and_session(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    email = unique_email()
    response = register(client, email=email, full_name="Ada Lovelace", organization_name="Analytical Engines")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["user"]["email"] == email
    assert body["user"]["full_name"] == "Ada Lovelace"
    assert body["user"]["email_verified"] is False
    assert body["organization"]["name"] == "Analytical Engines"
    assert body["organization"]["slug"] == "analytical-engines"
    assert body["role"] == "owner"
    assert "organization.delete" in body["permissions"]
    assert body["csrf_token"] == client.cookies["cybershield_csrf"]

    user = admin_session.scalar(select(User).where(User.email == email))
    assert user is not None
    assert user.password_hash.startswith("$argon2id$")
    assert user.password_hash != STRONG_PASSWORD
    assert user.email_verified_at is None
    membership = admin_session.scalar(select(OrganizationMember).where(OrganizationMember.user_id == user.id))
    assert membership is not None and membership.role == "owner"

    session_row = admin_session.get(UserSession, body["session_id"])
    assert session_row is not None
    assert session_row.token_hash == sha256_hex(client.cookies["cybershield_session"])
    assert session_row.csrf_token == body["csrf_token"]
    assert session_row.ip_address == "testclient"
    assert session_row.user_id == user.id
    assert str(session_row.organization_id) == body["organization"]["id"]

    token_row = admin_session.scalar(select(EmailToken).where(EmailToken.user_id == user.id))
    assert token_row is not None
    assert token_row.purpose == "verify_email"
    assert token_row.token_hash == sha256_hex(mailer.last_token())
    assert mailer.last.to == email

    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "auth.register"))
    assert audit is not None
    assert str(audit.organization_id) == body["organization"]["id"]
    assert audit.organization_slug == "analytical-engines"
    assert audit.actor_user_id == user.id
    assert audit.actor_role == "owner"
    assert audit.resource_type == "user"
    assert audit.resource_id == user.id
    assert audit.ip_address == "testclient"
    assert audit.source == "api"
    assert audit.meta == {"session_id": str(body["session_id"])}


def test_email_is_stored_in_lower_case_and_duplicates_are_refused_in_any_case(
    client: TestClient, admin_session: Session
) -> None:
    email = f"Mixed.Case-{unique_email()}"
    assert register(client, email=email).status_code == 201
    stored = admin_session.scalar(select(User.email).where(func.lower(User.email) == email.lower()))
    assert stored == email.lower()

    duplicate = client.post(REGISTER_URL, json=register_payload(email=email.lower()))
    assert duplicate.status_code == 409
    error = duplicate.json()["error"]
    assert error["code"] == "conflict"
    assert error["details"] == {"field": "email"}
    assert admin_session.scalar(select(func.count()).select_from(User)) == 1


@pytest.mark.parametrize(
    ("password", "fragment"),
    [
        ("short", "at least 12 characters"),
        ("password1234", "too common"),
        ("  padded-passphrase  ", "start or end with whitespace"),
        ("x" * 129, "at most 128 characters"),
    ],
)
def test_registration_enforces_the_password_policy(
    client: TestClient, admin_session: Session, password: str, fragment: str
) -> None:
    response = client.post(REGISTER_URL, json=register_payload(password=password))
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert fragment in error["message"]
    assert admin_session.scalar(select(func.count()).select_from(User)) == 0
    assert admin_session.scalar(select(func.count()).select_from(Organization)) == 0


def test_registration_rejects_a_password_containing_the_email_address(client: TestClient) -> None:
    response = client.post(REGISTER_URL, json=register_payload(email="ada@example.com", password="ada-lovelace-1815"))
    assert response.status_code == 422
    assert "must not contain your email address" in response.json()["error"]["message"]


@pytest.mark.parametrize(
    "payload",
    [
        {**register_payload(), "role": "admin"},  # no mass assignment
        {**register_payload(), "email": "not-an-email"},
        {k: v for k, v in register_payload().items() if k != "organization_name"},
        {**register_payload(), "full_name": ""},
        {**register_payload(), "organization_name": "x" * 201},
        {**register_payload(), "password": ""},
    ],
)
def test_registration_rejects_malformed_requests(
    client: TestClient, admin_session: Session, payload: dict[str, str]
) -> None:
    response = client.post(REGISTER_URL, json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert admin_session.scalar(select(func.count()).select_from(User)) == 0


def test_organization_slug_is_derived_and_unique(client: TestClient, admin_session: Session) -> None:
    for name in ("Acme Inc", "Acme, Inc.", "ACME INC", "  Acme   Inc  "):
        assert register(client, organization_name=name).status_code == 201
    slugs = admin_session.scalars(select(Organization.slug).order_by(Organization.created_at)).all()
    assert slugs[0] == "acme-inc"
    assert all(SLUG.match(slug) for slug in slugs)
    assert len(set(slugs)) == 4
    assert all(slug.startswith("acme-inc") for slug in slugs)


def test_organization_name_without_usable_characters_gets_a_default_slug(client: TestClient) -> None:
    response = register(client, organization_name="***")
    assert response.status_code == 201
    assert response.json()["organization"]["slug"] == "organization"


def test_registration_is_rate_limited_per_address(client: TestClient, settings: Settings) -> None:
    for _ in range(settings.REGISTRATION_RATE_LIMIT_PER_HOUR):
        assert register(client).status_code == 201
    limited = register(client)
    assert limited.status_code == 429
    error = limited.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["details"]["bucket"] == "register"
    assert int(limited.headers["retry-after"]) > 0


def test_registration_is_rolled_back_when_the_verification_email_cannot_be_sent(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    mailer.fail = True
    response = register(client)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "service_unavailable"
    assert mailer.messages == []
    for model in (User, Organization, OrganizationMember, UserSession, EmailToken, AuditLog):
        assert admin_session.scalar(select(func.count()).select_from(model)) == 0
