"""Tenant isolation for the asset and verification endpoints (plan Sections 5.3 and 5.8).

Every asset route takes an asset id in the path, so the property under test is
that an id belonging to another organization is not found, whatever the
caller's role, and that row-level security hides the other organization's rows
from the application role. The verification lifecycle tests cover the same
isolation for challenges (`tests/verification/test_challenge_lifecycle.py`).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.errors import NotFoundError
from app.core.permissions import Action, Role, allows
from app.db.session import session_scope
from app.main import create_app
from app.modules.assets.models import Asset, AssetVerification
from app.modules.assets.service import get_asset
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.auth.service import RequestContext
from app.modules.organizations import membership
from app.modules.organizations.membership import MemberOperation
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.assets import (
    ASSETS_URL,
    asset_url,
    attempt,
    challenge_url,
    create_asset,
    csrf,
    issue_challenge,
    verifications_url,
    verify_url,
)
from tests.support.http import STRONG_PASSWORD, login, sign_in
from tests.support.probes import FakeTxtResolver

# (method, path builder, body builder, action). The asset id in the path is the other organization's.
CALLS: list[tuple[str, str, str | None, Action]] = [
    ("GET", asset_url, None, Action.ASSET_READ),
    ("PATCH", asset_url, "patch", Action.ASSET_UPDATE),
    ("DELETE", asset_url, None, Action.ASSET_DELETE),
    ("POST", challenge_url, "challenge", Action.ASSET_VERIFY),
    ("POST", verify_url, "verify", Action.ASSET_VERIFY),
    ("GET", verifications_url, None, Action.VERIFICATION_READ),
]


def _audit_count(admin_session: Session, organization_id: str) -> int:
    admin_session.expire_all()
    return int(
        admin_session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.organization_id == organization_id)
        )
        or 0
    )


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin", "owner"])
def test_every_asset_endpoint_hides_another_organizations_asset(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    resolver: FakeTxtResolver,
) -> None:
    body_a = sign_in(api, organization_name="Organization A")
    asset_a = create_asset(api, hostname="a.example.com", name="A asset")
    challenge_a = issue_challenge(api, asset_a["id"])
    resolver.records = (challenge_a["value"],)
    assert attempt(api, asset_a["id"], challenge_a["id"]).status_code == 200

    client_b = make_client()
    body_b = sign_in(client_b, organization_name="Organization B")
    own_b = create_asset(client_b, hostname="b.example.com")
    member = add_member(body_b["organization"]["id"], role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    headers = csrf(member_client)

    before = _audit_count(admin_session, body_a["organization"]["id"])
    for method, path, payload, action in CALLS:
        target = path(asset_a["id"])
        unknown = path(uuid.uuid4())
        # A role that may not perform the action is refused before the lookup; a
        # role that may gets "not found". Neither answer says anything about A's asset.
        expected = 404 if allows(Role(role), action) else 403
        if payload == "patch":
            json_body: dict[str, object] | None = {"name": "Taken over"}
        elif payload == "challenge":
            json_body = {"method": "http_file"}
        elif payload == "verify":
            json_body = {"verification_id": challenge_a["id"]}
        else:
            json_body = None

        response = member_client.request(method, target, json=json_body, headers=headers)
        assert response.status_code == expected, (role, method, target, response.text)
        error = response.json()["error"]
        assert error["code"] == ("not_found" if expected == 404 else "forbidden")
        # The answer for another organization's id is the answer for an id that does not exist.
        reference = member_client.request(method, unknown, json=json_body, headers=headers)
        assert reference.status_code == expected
        assert reference.json()["error"]["message"] == error["message"]
        assert "a.example.com" not in response.text and challenge_a["value"] not in response.text

    # Organization A is untouched: its asset, challenge, and audit trail are unchanged.
    assert _audit_count(admin_session, body_a["organization"]["id"]) == before
    admin_session.expire_all()
    row = admin_session.get(Asset, asset_a["id"])
    assert row is not None
    assert row.name == "A asset"
    assert row.hostname == "a.example.com"
    assert row.deleted_at is None
    assert row.verification_status == "verified"
    challenge = admin_session.get(AssetVerification, challenge_a["id"])
    assert challenge is not None
    assert challenge.status == "verified"
    assert challenge.attempt_count == 1
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 2
    assert admin_session.scalar(select(func.count()).select_from(AssetVerification)) == 1
    assert member_client.get(asset_url(own_b["id"])).status_code == 200


def test_listing_returns_only_the_callers_assets(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    sign_in(api, organization_name="Organization A")
    for index in range(3):
        create_asset(api, hostname=f"a{index}.example.com")

    client_b = make_client()
    sign_in(client_b, organization_name="Organization B")
    create_asset(client_b, hostname="b.example.com")

    page_a = api.get(ASSETS_URL).json()
    page_b = client_b.get(ASSETS_URL).json()
    assert page_a["total"] == 3
    assert {item["hostname"] for item in page_a["items"]} == {f"a{i}.example.com" for i in range(3)}
    assert page_b["total"] == 1
    assert [item["hostname"] for item in page_b["items"]] == ["b.example.com"]
    assert "a0.example.com" not in client_b.get(ASSETS_URL).text
    assert "b.example.com" not in api.get(ASSETS_URL).text


def test_a_challenge_id_from_another_organization_is_not_found(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session, resolver: FakeTxtResolver
) -> None:
    sign_in(api, organization_name="Organization A")
    asset_a = create_asset(api, hostname="a.example.com")
    challenge_a = issue_challenge(api, asset_a["id"])
    resolver.records = (challenge_a["value"],)

    client_b = make_client()
    sign_in(client_b, organization_name="Organization B")
    asset_b = create_asset(client_b, hostname="b.example.com")

    # B's own asset with A's challenge id: not found, nothing probed, A's challenge untouched.
    response = attempt(client_b, asset_b["id"], challenge_a["id"])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert resolver.calls == []

    admin_session.expire_all()
    row = admin_session.get(AssetVerification, challenge_a["id"])
    assert row is not None and row.status == "pending" and row.attempt_count == 0
    assert admin_session.get(Asset, asset_b["id"]) is not None
    assert admin_session.get(Asset, asset_b["id"]).verification_status == "pending_verification"  # type: ignore[union-attr]
    assert challenge_a["value"] not in response.text


def test_the_same_hostname_is_two_assets_in_two_organizations(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session, resolver: FakeTxtResolver
) -> None:
    body_a = sign_in(api, organization_name="Organization A")
    asset_a = create_asset(api, hostname="example.com")
    challenge_a = issue_challenge(api, asset_a["id"])
    resolver.records = (challenge_a["value"],)
    assert attempt(api, asset_a["id"], challenge_a["id"]).status_code == 200

    client_b = make_client()
    body_b = sign_in(client_b, organization_name="Organization B")
    asset_b = create_asset(client_b, hostname="example.com")
    challenge_b = issue_challenge(client_b, asset_b["id"])

    # The uniqueness rule is per organization, so the same target can exist twice.
    assert asset_a["id"] != asset_b["id"]
    admin_session.expire_all()
    rows = list(admin_session.scalars(select(Asset).where(Asset.hostname == "example.com")))
    assert {str(row.organization_id) for row in rows} == {
        body_a["organization"]["id"],
        body_b["organization"]["id"],
    }
    # B is not verified by A's record: its own challenge needs its own value.
    resolver.records = (challenge_a["value"],)
    assert attempt(client_b, asset_b["id"], challenge_b["id"]).status_code == 400
    assert client_b.get(asset_url(asset_b["id"])).json()["verification_status"] == "pending_verification"
    assert client_b.get(asset_url(asset_b["id"])).json()["verification_id"] is None
    assert api.get(asset_url(asset_a["id"])).json()["verification_id"] == challenge_a["id"]


def test_row_level_security_hides_the_other_organizations_rows(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session, resolver: FakeTxtResolver
) -> None:
    body_a = sign_in(api, organization_name="Organization A")
    asset_a = create_asset(api, hostname="a.example.com")
    challenge_a = issue_challenge(api, asset_a["id"])
    resolver.records = (challenge_a["value"],)
    assert attempt(api, asset_a["id"], challenge_a["id"]).status_code == 200

    client_b = make_client()
    body_b = sign_in(client_b, organization_name="Organization B")
    asset_b = create_asset(client_b, hostname="b.example.com")
    challenge_b = issue_challenge(client_b, asset_b["id"])

    for body, own_asset, own_challenge, other_asset, other_challenge in (
        (body_a, asset_a, challenge_a, asset_b, challenge_b),
        (body_b, asset_b, challenge_b, asset_a, challenge_a),
    ):
        organization_id = body["organization"]["id"]
        with session_scope(organization_id) as session:  # the application role
            assert [str(row.id) for row in session.scalars(select(Asset))] == [own_asset["id"]]
            assert [str(row.id) for row in session.scalars(select(AssetVerification))] == [own_challenge["id"]]
            assert {str(row.organization_id) for row in session.scalars(select(AuditLog))} == {organization_id}
            # The service's own lookup, run with the wrong organization in the path.
            assert get_asset(session, organization_id=uuid.UUID(organization_id), asset_id=uuid.UUID(own_asset["id"]))
            with pytest.raises(NotFoundError):
                get_asset(session, organization_id=uuid.UUID(organization_id), asset_id=uuid.UUID(other_asset["id"]))
            assert session.get(AssetVerification, other_challenge["id"]) is None
            assert session.get(Asset, other_asset["id"]) is None


def test_no_asset_route_takes_an_organization_id(settings: Settings) -> None:
    document = create_app(settings).openapi()
    paths = sorted(path for path in document["paths"] if path.startswith("/api/v1/assets"))
    assert paths == [
        "/api/v1/assets",
        "/api/v1/assets/{asset_id}",
        "/api/v1/assets/{asset_id}/components",  # WP6
        "/api/v1/assets/{asset_id}/monitor",
        "/api/v1/assets/{asset_id}/scans",
        "/api/v1/assets/{asset_id}/verifications",
        "/api/v1/assets/{asset_id}/verify",
        "/api/v1/assets/{asset_id}/verify/challenge",
    ]
    for path, operations in document["paths"].items():
        if not path.startswith("/api/v1/assets"):
            continue
        for operation in operations.values():
            assert "organization" not in str(operation.get("parameters", [])).lower()
            assert "organization_id" not in str(operation.get("requestBody", {})).lower()


def test_a_user_removed_from_the_organization_loses_the_assets(
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    body = sign_in(api, organization_name="Organization A")
    asset = create_asset(api, hostname="a.example.com")
    member = add_member(body["organization"]["id"], "analyst")
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    assert member_client.get(asset_url(asset["id"])).status_code == 200

    # The owner removes the member with the operator command; the membership is gone.
    with session_scope() as session:
        operator = membership.authenticate_operator(
            session,
            get_settings(),
            email=body["user"]["email"],
            password=STRONG_PASSWORD,
            context=RequestContext(ip_address=None, user_agent="cli"),
        )
        change = membership.change_member(
            session,
            operator=operator,
            operation=MemberOperation.REMOVE,
            organization_slug=body["organization"]["slug"],
            email=member.email,
            role=None,
            context=RequestContext(ip_address=None, user_agent="cli"),
            confirm=lambda plan: True,
        )
    assert change is not None

    assert member_client.get(asset_url(asset["id"])).status_code == 401
    assert member_client.get(ASSETS_URL).status_code == 401
    assert (
        member_client.post(
            challenge_url(asset["id"]), json={"method": "dns_txt"}, headers=csrf(member_client)
        ).status_code
        == 401
    )
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(OrganizationMember)) == 1
    assert admin_session.scalar(select(func.count()).select_from(Organization)) == 1
    assert admin_session.get(Asset, asset["id"]) is not None
