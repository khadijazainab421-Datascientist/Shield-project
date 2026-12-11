"""The assets API: create, list, read, update, and soft delete (plan Section 5.5)."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.constants import ATTESTATION_VERSION
from app.modules.assets.models import Asset, AssetVerification
from app.modules.audit.models import AuditLog
from tests.support.assets import ASSETS_URL, asset_url, challenge_url, create_asset, csrf, issue_challenge
from tests.support.http import sign_in
from tests.support.probes import FakeTxtResolver

ASSET_FIELDS = {
    "id",
    "type",
    "name",
    "hostname",
    "scheme",
    "notes",
    "verification_status",
    "verification_method",
    "verified_at",
    "verification_id",
    "scannable",
    "attested_by_user_id",
    "attested_at",
    "attestation_version",
    "created_at",
    "updated_at",
}


def _audit(admin_session: Session, organization_id: str, action: str) -> list[AuditLog]:
    return list(
        admin_session.scalars(
            select(AuditLog)
            .where(AuditLog.organization_id == organization_id, AuditLog.action == action)
            .order_by(AuditLog.created_at)
        )
    )


def _asset(admin_session: Session, asset_id: str) -> Asset:
    admin_session.expire_all()
    asset = admin_session.get(Asset, asset_id)
    assert asset is not None
    return asset


def _challenges(admin_session: Session, asset_id: str) -> list[AssetVerification]:
    admin_session.expire_all()
    return list(
        admin_session.scalars(
            select(AssetVerification)
            .where(AssetVerification.asset_id == asset_id)
            .order_by(AssetVerification.issued_at, AssetVerification.id)
        )
    )


# --- Create ------------------------------------------------------------------------------


def test_create_records_the_asset_and_the_attestation(api: TestClient, admin_session: Session) -> None:
    body = sign_in(api, organization_name="Analytical Engines")

    response = api.post(
        ASSETS_URL,
        json={
            "type": "website",
            "hostname": "  Example.COM.  ",
            "scheme": "https",
            "name": "Example",
            "notes": "  the main site  ",
            "authorization_attestation": True,
        },
        headers=csrf(api),
    )

    assert response.status_code == 201
    created = response.json()
    assert set(created) == ASSET_FIELDS
    assert created["hostname"] == "example.com"
    assert created["scheme"] == "https"
    assert created["type"] == "website"
    assert created["name"] == "Example"
    assert created["notes"] == "the main site"
    assert created["verification_status"] == "pending_verification"
    assert created["verification_method"] is None
    assert created["verified_at"] is None
    assert created["verification_id"] is None
    assert created["scannable"] is False
    assert created["attested_by_user_id"] == body["user"]["id"]
    assert created["attested_at"] is not None
    assert created["attestation_version"] == ATTESTATION_VERSION

    asset = _asset(admin_session, created["id"])
    assert str(asset.organization_id) == body["organization"]["id"]
    assert asset.hostname == "example.com"
    assert asset.notes == "the main site"
    assert asset.deleted_at is None
    assert asset.attestation_ip  # the address the attestation was made from

    rows = _audit(admin_session, body["organization"]["id"], "asset.created")
    assert len(rows) == 1
    row = rows[0]
    assert row.actor_user_id is not None and str(row.actor_user_id) == body["user"]["id"]
    assert row.actor_role == "owner"
    assert row.resource_type == "asset"
    assert str(row.resource_id) == created["id"]
    assert row.source == "api"
    assert row.meta == {
        "hostname": "example.com",
        "scheme": "https",
        "type": "website",
        "attestation_version": ATTESTATION_VERSION,
    }


def test_create_defaults(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com")
    assert created["name"] == "example.com"
    assert created["scheme"] == "https"
    assert created["notes"] is None


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("WWW.Example.com", "www.example.com"),
        ("example.com.", "example.com"),
        ("München.de", "xn--mnchen-3ya.de"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_create_normalizes_the_hostname(api: TestClient, hostname: str, expected: str) -> None:
    sign_in(api, organization_name="Analytical Engines")
    assert create_asset(api, hostname=hostname)["hostname"] == expected


@pytest.mark.parametrize("asset_type", ["website", "web_application"])
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_create_accepts_both_types_and_schemes(api: TestClient, asset_type: str, scheme: str) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com", asset_type=asset_type, scheme=scheme)
    assert created["type"] == asset_type
    assert created["scheme"] == scheme


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "website", "hostname": "example.com"},
        {"type": "website", "hostname": "example.com", "authorization_attestation": False},
        {"type": "website", "hostname": "example.com", "authorization_attestation": None},
        {"type": "website", "hostname": "example.com", "authorization_attestation": "yes"},
        {"type": "website", "hostname": "example.com", "authorization_attestation": "true"},
        {"type": "website", "hostname": "example.com", "authorization_attestation": 1},
        {"type": "website", "hostname": "example.com", "authorization_attestation": 0},
    ],
)
def test_create_requires_the_authorization_attestation(
    api: TestClient, admin_session: Session, payload: dict[str, object]
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    response = api.post(ASSETS_URL, json=payload, headers=csrf(api))
    assert response.status_code == 422, payload
    assert response.json()["error"]["code"] == "validation_error"
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 0
    assert _audit(admin_session, body["organization"]["id"], "asset.created") == []


def test_declining_the_attestation_says_so(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    response = api.post(
        ASSETS_URL,
        json={"type": "website", "hostname": "example.com", "authorization_attestation": False},
        headers=csrf(api),
    )
    assert response.status_code == 422
    assert "Confirm that you are authorized to assess this target." in response.text


@pytest.mark.parametrize(
    "hostname",
    [
        "192.0.2.10",  # an IP address
        "::1",
        "2001:db8::1",
        "[2001:db8::1]",
        "*.example.com",  # a wildcard
        "https://example.com",  # a URL
        "example.com:8443",  # a port
        "example.com/app",  # a path
        "user@example.com",  # user information
        "localhost",  # not fully qualified
        "example",
        "",
        "   ",
        "exa mple.com",
        "exa_mple.com",
        "-example.com",
        "example-.com",
        "example..com",
        f"{'a' * 64}.com",  # a label longer than 63 characters
        ".".join(["a" * 63] * 4),  # longer than 253 characters
        "example.com?x=1",
    ],
)
def test_create_refuses_a_target_that_is_not_a_hostname(api: TestClient, admin_session: Session, hostname: str) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    response = api.post(
        ASSETS_URL,
        json={"type": "website", "hostname": hostname, "authorization_attestation": True},
        headers=csrf(api),
    )
    assert response.status_code == 422, hostname
    assert response.json()["error"]["code"] == "validation_error"
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 0
    assert _audit(admin_session, body["organization"]["id"], "asset.created") == []


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "server", "hostname": "example.com", "authorization_attestation": True},
        {"type": "website", "hostname": "example.com", "scheme": "ftp", "authorization_attestation": True},
        {"type": "website", "hostname": "example.com", "name": "   ", "authorization_attestation": True},
        {"type": "website", "hostname": "example.com", "name": "x" * 201, "authorization_attestation": True},
        {"type": "website", "hostname": "example.com", "notes": "x" * 2001, "authorization_attestation": True},
        {"type": "website", "hostname": "example.com", "authorization_attestation": True, "verified": True},
        {"type": "website", "hostname": "example.com", "authorization_attestation": True, "id": str(uuid.uuid4())},
        {"hostname": "example.com", "authorization_attestation": True},
        {"type": "website", "authorization_attestation": True},
    ],
)
def test_create_refuses_an_invalid_body(api: TestClient, admin_session: Session, payload: dict[str, object]) -> None:
    sign_in(api, organization_name="Analytical Engines")
    response = api.post(ASSETS_URL, json=payload, headers=csrf(api))
    assert response.status_code == 422, payload
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 0


def test_a_duplicate_origin_is_refused(api: TestClient, admin_session: Session) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    first = create_asset(api, hostname="example.com", scheme="https")

    response = api.post(
        ASSETS_URL,
        json={"type": "website", "hostname": "EXAMPLE.com.", "scheme": "https", "authorization_attestation": True},
        headers=csrf(api),
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "conflict"
    assert response.json()["error"]["details"] == {"field": "hostname"}
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 1
    assert len(_audit(admin_session, body["organization"]["id"], "asset.created")) == 1

    # The same hostname on the other scheme is a different origin.
    assert create_asset(api, hostname="example.com", scheme="http")["id"] != first["id"]
    assert create_asset(api, hostname="www.example.com")["hostname"] == "www.example.com"
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 3


def test_create_requires_the_csrf_header(api: TestClient, admin_session: Session) -> None:
    sign_in(api, organization_name="Analytical Engines")
    response = api.post(
        ASSETS_URL, json={"type": "website", "hostname": "example.com", "authorization_attestation": True}
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 0


def test_create_requires_a_session(api: TestClient) -> None:
    response = api.post(
        ASSETS_URL, json={"type": "website", "hostname": "example.com", "authorization_attestation": True}
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


# --- List and read -------------------------------------------------------------------------


def test_list_returns_the_organizations_assets_newest_first(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    first = create_asset(api, hostname="one.example.com")
    second = create_asset(api, hostname="two.example.com")
    third = create_asset(api, hostname="three.example.com")

    response = api.get(ASSETS_URL)
    assert response.status_code == 200
    page = response.json()
    assert page["total"] == 3
    assert page["limit"] == 20
    assert page["offset"] == 0
    assert [item["id"] for item in page["items"]] == [third["id"], second["id"], first["id"]]
    assert set(page["items"][0]) == ASSET_FIELDS


def test_list_is_paginated(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = [create_asset(api, hostname=f"site-{index}.example.com")["id"] for index in range(5)]
    expected = list(reversed(created))

    first = api.get(ASSETS_URL, params={"limit": 2, "offset": 0}).json()
    second = api.get(ASSETS_URL, params={"limit": 2, "offset": 2}).json()
    third = api.get(ASSETS_URL, params={"limit": 2, "offset": 4}).json()
    assert [page["total"] for page in (first, second, third)] == [5, 5, 5]
    assert [item["id"] for item in first["items"] + second["items"] + third["items"]] == expected
    assert len(third["items"]) == 1
    beyond = api.get(ASSETS_URL, params={"limit": 2, "offset": 10}).json()
    assert beyond["items"] == [] and beyond["total"] == 5


def test_list_filters_by_type_status_and_search(api: TestClient, admin_session: Session) -> None:
    sign_in(api, organization_name="Analytical Engines")
    website = create_asset(api, hostname="shop.example.com", asset_type="web_application", name="Shop")
    create_asset(api, hostname="blog.example.com", asset_type="website", name="Company blog")
    create_asset(api, hostname="docs.example.org", asset_type="website", name="Shop manual")

    by_type = api.get(ASSETS_URL, params={"type": "web_application"}).json()
    assert [item["id"] for item in by_type["items"]] == [website["id"]]
    assert by_type["total"] == 1

    by_status = api.get(ASSETS_URL, params={"status": "pending_verification"}).json()
    assert by_status["total"] == 3
    assert api.get(ASSETS_URL, params={"status": "verified"}).json() == {
        "items": [],
        "total": 0,
        "limit": 20,
        "offset": 0,
    }

    by_host = api.get(ASSETS_URL, params={"search": "example.com"}).json()
    assert {item["hostname"] for item in by_host["items"]} == {"shop.example.com", "blog.example.com"}
    by_name = api.get(ASSETS_URL, params={"search": "SHOP"}).json()
    assert {item["name"] for item in by_name["items"]} == {"Shop", "Shop manual"}
    # A wildcard character is matched literally, not as a pattern.
    assert api.get(ASSETS_URL, params={"search": "%"}).json()["total"] == 0
    assert api.get(ASSETS_URL, params={"search": "example.com", "type": "website"}).json()["total"] == 1
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 3


def test_list_excludes_deleted_assets(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    kept = create_asset(api, hostname="kept.example.com")
    removed = create_asset(api, hostname="removed.example.com")
    assert api.delete(asset_url(removed["id"]), headers=csrf(api)).status_code == 200

    page = api.get(ASSETS_URL).json()
    assert page["total"] == 1
    assert [item["id"] for item in page["items"]] == [kept["id"]]
    assert api.get(ASSETS_URL, params={"search": "removed"}).json()["total"] == 0


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
        {"limit": "many"},
        {"type": "server"},
        {"status": "verified-ish"},
        {"search": "x" * 201},
    ],
)
def test_list_refuses_invalid_parameters(api: TestClient, params: dict[str, object]) -> None:
    sign_in(api, organization_name="Analytical Engines")
    response = api.get(ASSETS_URL, params=params)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_list_and_read_require_a_session(api: TestClient) -> None:
    assert api.get(ASSETS_URL).status_code == 401
    assert api.get(asset_url(uuid.uuid4())).status_code == 401


def test_read_one_asset(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com", name="Example")
    response = api.get(asset_url(created["id"]))
    assert response.status_code == 200
    assert response.json() == created


def test_an_unknown_or_deleted_asset_is_not_found(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com")
    assert api.delete(asset_url(created["id"]), headers=csrf(api)).status_code == 200

    for asset_id in (uuid.uuid4(), created["id"]):
        response = api.get(asset_url(asset_id))
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "not_found"
    assert api.get(f"{ASSETS_URL}/not-a-uuid").status_code == 422


# --- Update --------------------------------------------------------------------------------


def test_update_name_type_and_notes(api: TestClient, admin_session: Session) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com", name="Example", notes="before")

    response = api.patch(
        asset_url(created["id"]),
        json={"name": "Example Ltd", "type": "web_application", "notes": "  after  "},
        headers=csrf(api),
    )
    assert response.status_code == 200
    updated = response.json()
    assert updated["name"] == "Example Ltd"
    assert updated["type"] == "web_application"
    assert updated["notes"] == "after"
    assert updated["hostname"] == "example.com"
    assert updated["updated_at"] >= created["updated_at"]

    asset = _asset(admin_session, created["id"])
    assert asset.name == "Example Ltd"
    assert asset.type == "web_application"
    assert asset.notes == "after"

    rows = _audit(admin_session, body["organization"]["id"], "asset.updated")
    assert len(rows) == 1
    assert rows[0].resource_type == "asset"
    assert str(rows[0].resource_id) == created["id"]
    assert rows[0].meta == {
        "fields": ["name", "notes", "type"],
        "previous": {"name": "Example", "notes": "before", "type": "website"},
        "new": {"name": "Example Ltd", "notes": "after", "type": "web_application"},
        "verification_reset": False,
        "challenges_cancelled": 0,
    }


def test_update_clears_the_notes_with_null(api: TestClient, admin_session: Session) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com", notes="before")
    response = api.patch(asset_url(created["id"]), json={"notes": None}, headers=csrf(api))
    assert response.status_code == 200
    assert response.json()["notes"] is None
    assert _asset(admin_session, created["id"]).notes is None


def test_unchanged_values_write_no_audit_row(api: TestClient, admin_session: Session) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com", name="Example")
    response = api.patch(
        asset_url(created["id"]),
        json={"name": "Example", "hostname": "EXAMPLE.com.", "type": "website"},
        headers=csrf(api),
    )
    assert response.status_code == 200
    assert response.json() == created
    assert _audit(admin_session, body["organization"]["id"], "asset.updated") == []


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"unknown": "field"},
        {"name": None},
        {"name": "   "},
        {"name": "x" * 201},
        {"type": "server"},
        {"type": None},
        {"scheme": "ftp"},
        {"hostname": "not a hostname"},
        {"hostname": "192.0.2.10"},
        {"hostname": None},
        {"notes": "x" * 2001},
        {"id": str(uuid.uuid4())},
    ],
)
def test_update_refuses_an_invalid_body(api: TestClient, admin_session: Session, payload: dict[str, object]) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com", name="Example")
    response = api.patch(asset_url(created["id"]), json=payload, headers=csrf(api))
    assert response.status_code == 422, payload
    assert _asset(admin_session, created["id"]).name == "Example"


def test_update_requires_the_csrf_header(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com")
    response = api.patch(asset_url(created["id"]), json={"name": "Renamed"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    assert api.get(asset_url(created["id"])).json()["name"] == "example.com"


def test_changing_the_target_resets_verification_and_cancels_the_pending_challenge(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com")
    verified = issue_challenge(api, created["id"], "dns_txt")
    resolver.records = (verified["value"],)
    assert (
        api.post(
            f"{ASSETS_URL}/{created['id']}/verify",
            json={"verification_id": verified["id"]},
            headers=csrf(api),
        ).status_code
        == 200
    )
    pending = issue_challenge(api, created["id"], "http_file")
    assert api.get(asset_url(created["id"])).json()["scannable"] is True

    response = api.patch(asset_url(created["id"]), json={"hostname": "www.example.com"}, headers=csrf(api))

    assert response.status_code == 200
    updated = response.json()
    assert updated["hostname"] == "www.example.com"
    assert updated["verification_status"] == "pending_verification"
    assert updated["verification_method"] is None
    assert updated["verified_at"] is None
    assert updated["verification_id"] is None
    assert updated["scannable"] is False

    asset = _asset(admin_session, created["id"])
    assert asset.verification_status == "pending_verification"
    assert asset.verification_method is None
    assert asset.verified_at is None
    assert asset.verification_id is None
    statuses = {row.id: row.status for row in _challenges(admin_session, created["id"])}
    assert statuses[uuid.UUID(verified["id"])] == "verified"  # the history keeps the successful challenge
    assert statuses[uuid.UUID(pending["id"])] == "cancelled"

    rows = _audit(admin_session, body["organization"]["id"], "asset.updated")
    assert len(rows) == 1
    assert rows[0].meta == {
        "fields": ["hostname"],
        "previous": {"hostname": "example.com"},
        "new": {"hostname": "www.example.com"},
        "verification_reset": True,
        "challenges_cancelled": 1,
    }


def test_changing_the_scheme_resets_verification(api: TestClient, resolver: FakeTxtResolver) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com", scheme="https")
    challenge = issue_challenge(api, created["id"])
    resolver.records = (challenge["value"],)
    assert (
        api.post(
            f"{ASSETS_URL}/{created['id']}/verify",
            json={"verification_id": challenge["id"]},
            headers=csrf(api),
        ).status_code
        == 200
    )

    response = api.patch(asset_url(created["id"]), json={"scheme": "http"}, headers=csrf(api))
    assert response.status_code == 200
    assert response.json()["scheme"] == "http"
    assert response.json()["verification_status"] == "pending_verification"
    assert response.json()["scannable"] is False


def test_changing_the_target_to_a_taken_origin_is_refused(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    create_asset(api, hostname="taken.example.com")
    created = create_asset(api, hostname="example.com")
    challenge = issue_challenge(api, created["id"])
    resolver.records = (challenge["value"],)
    assert (
        api.post(
            f"{ASSETS_URL}/{created['id']}/verify",
            json={"verification_id": challenge["id"]},
            headers=csrf(api),
        ).status_code
        == 200
    )
    pending = issue_challenge(api, created["id"])

    response = api.patch(asset_url(created["id"]), json={"hostname": "TAKEN.example.com"}, headers=csrf(api))

    assert response.status_code == 409
    assert response.json()["error"]["details"] == {"field": "hostname"}
    asset = _asset(admin_session, created["id"])
    assert asset.hostname == "example.com"
    assert asset.verification_status == "verified"  # nothing of the refused change was kept
    assert asset.deleted_at is None
    assert {row.id: row.status for row in _challenges(admin_session, created["id"])}[uuid.UUID(pending["id"])] == (
        "pending"
    )


# --- Delete --------------------------------------------------------------------------------


def test_delete_hides_the_asset_and_keeps_its_audit_rows(api: TestClient, admin_session: Session) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com")
    pending = issue_challenge(api, created["id"])

    response = api.delete(asset_url(created["id"]), headers=csrf(api))

    assert response.status_code == 200
    assert response.json() == {"message": "The asset was deleted."}
    assert api.get(asset_url(created["id"])).status_code == 404
    assert api.get(ASSETS_URL).json()["total"] == 0
    assert api.get(f"{ASSETS_URL}/{created['id']}/verifications").status_code == 404

    asset = _asset(admin_session, created["id"])
    assert asset.deleted_at is not None  # a soft delete: the row stays
    assert _challenges(admin_session, created["id"])[0].id == uuid.UUID(pending["id"])
    assert _challenges(admin_session, created["id"])[0].status == "cancelled"

    rows = _audit(admin_session, body["organization"]["id"], "asset.deleted")
    assert len(rows) == 1
    assert str(rows[0].resource_id) == created["id"]
    assert rows[0].meta == {
        "hostname": "example.com",
        "scheme": "https",
        "challenges_cancelled": 1,
        "reports_deleted": 0,
        "report_files_deleted": 0,
    }
    assert len(_audit(admin_session, body["organization"]["id"], "asset.created")) == 1

    # The origin is free again.
    assert create_asset(api, hostname="example.com")["id"] != created["id"]


def test_delete_requires_the_csrf_header(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com")
    response = api.delete(asset_url(created["id"]))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    assert api.get(asset_url(created["id"])).status_code == 200


def test_delete_requires_a_session_and_a_known_asset(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    created = create_asset(api, hostname="example.com")
    assert api.delete(asset_url(uuid.uuid4()), headers=csrf(api)).status_code == 404
    assert api.delete(asset_url(created["id"]), headers=csrf(api)).status_code == 200
    assert api.delete(asset_url(created["id"]), headers=csrf(api)).status_code == 404

    anonymous = TestClient(api.app)
    assert anonymous.delete(asset_url(created["id"])).status_code == 401
    assert anonymous.patch(asset_url(created["id"]), json={"name": "x"}).status_code == 401
    assert anonymous.post(challenge_url(created["id"]), json={"method": "dns_txt"}).status_code == 401
