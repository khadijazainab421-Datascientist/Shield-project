"""Tenant isolation for the scans API and for the worker (WP5-B, plan Sections 5.3 and 5.8).

A scan id or an asset id of another organization is not found, whatever the
caller's role; the listing shows only the caller's scans; row-level security
hides the other organization's rows from the application role and from the
worker role. The single cross-tenant read the worker has is
`stale_scan_candidates`, which returns identifiers and nothing else.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.permissions import Action, Role, allows
from app.db.session import session_scope
from app.main import create_app
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.scans.models import Scan, ScanJob, ScanScope
from app.worker.db import get_worker_session_factory
from tests.support.factories import now
from tests.support.http import login
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    SCANS_URL,
    arrange_scan,
    asset_scans_url,
    cancel_url,
    csrf,
    scan_url,
    verify_user,
)

pytestmark = pytest.mark.integration

# (method, path builder, action). The id in the path is the other organization's.
CALLS: list[tuple[str, Callable[[object], str], Action]] = [
    ("GET", scan_url, Action.SCAN_READ),
    ("POST", cancel_url, Action.SCAN_CANCEL),
    ("GET", asset_scans_url, Action.SCAN_READ),
]


def _audit_count(admin_session: Session, organization_id: object) -> int:
    admin_session.expire_all()
    return int(
        admin_session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.organization_id == organization_id)
        )
        or 0
    )


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin", "owner"])
def test_every_scan_endpoint_hides_another_organizations_scan(
    role: str,
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    first = arrange_scan(scans_api, mailer, resolver, hosts=("a.example.com",), organization_name="Organization A")

    client_b = make_client()
    second = arrange_scan(client_b, mailer, resolver, hosts=("b.example.com",), organization_name="Organization B")
    member = verify_user(admin_session, add_member(second.organization_id, role))
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    headers = csrf(member_client)

    before = _audit_count(admin_session, first.organization_id)
    for method, path, action in CALLS:
        target = path(first.scan_id if path is not asset_scans_url else first.assets[0]["id"])
        unknown = path(uuid.uuid4())
        # A role that may not perform the action is refused before the lookup; a
        # role that may gets "not found". Neither answer says anything about A's scan.
        expected = 404 if allows(Role(role), action) else 403
        response = member_client.request(method, target, headers=headers)
        assert response.status_code == expected, (role, method, target, response.text)
        error = response.json()["error"]
        assert error["code"] == ("not_found" if expected == 404 else "forbidden")
        # The answer for another organization's id is the answer for an id that does not exist.
        reference = member_client.request(method, unknown, headers=headers)
        assert reference.status_code == expected
        assert reference.json()["error"]["message"] == error["message"]
        assert "a.example.com" not in response.text

    # Organization A is untouched: its scan is still queued and its audit trail is unchanged.
    assert _audit_count(admin_session, first.organization_id) == before
    admin_session.expire_all()
    scan = admin_session.get(Scan, first.scan_id)
    assert scan is not None and scan.status == "queued" and scan.cancel_requested_at is None
    assert member_client.get(scan_url(second.scan_id)).status_code == 200


def test_listing_returns_only_the_callers_scans(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    first = arrange_scan(scans_api, mailer, resolver, hosts=("a.example.com",), organization_name="Organization A")
    client_b = make_client()
    second = arrange_scan(client_b, mailer, resolver, hosts=("b.example.com",), organization_name="Organization B")

    page_a = scans_api.get(SCANS_URL).json()
    page_b = client_b.get(SCANS_URL).json()
    assert [item["id"] for item in page_a["items"]] == [str(first.scan_id)]
    assert [item["id"] for item in page_b["items"]] == [str(second.scan_id)]
    assert "b.example.com" not in scans_api.get(SCANS_URL).text
    assert "a.example.com" not in client_b.get(SCANS_URL).text
    # An asset id of the other organization filters nothing and is not an error.
    assert scans_api.get(SCANS_URL, params={"asset_id": second.assets[0]["id"]}).json()["total"] == 0


def test_row_level_security_hides_the_other_organizations_rows_from_the_application_role(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    first = arrange_scan(scans_api, mailer, resolver, hosts=("a.example.com",), organization_name="Organization A")
    client_b = make_client()
    second = arrange_scan(client_b, mailer, resolver, hosts=("b.example.com",), organization_name="Organization B")

    for arranged, other in ((first, second), (second, first)):
        with session_scope(arranged.organization_id) as session:  # the application role
            assert [str(row.id) for row in session.scalars(select(Scan))] == [str(arranged.scan_id)]
            assert session.get(Scan, other.scan_id) is None
            assert {row.hostname for row in session.scalars(select(ScanScope))} == {arranged.assets[0]["hostname"]}
            assert {str(row.scan_id) for row in session.scalars(select(ScanJob))} == {str(arranged.scan_id)}


def test_the_stale_scan_lookup_returns_identifiers_across_organizations_and_nothing_else(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    settings: Settings,
) -> None:
    first = arrange_scan(scans_api, mailer, resolver, hosts=("a.example.com",), organization_name="Organization A")
    client_b = make_client()
    second = arrange_scan(client_b, mailer, resolver, hosts=("b.example.com",), organization_name="Organization B")
    stale = settings.SCAN_STALE_AFTER_SECONDS

    # A lost worker in A, a message the broker lost in B, and a healthy scan in A.
    admin_session.execute(
        update(Scan)
        .where(Scan.id == first.scan_id)
        .values(status="running", started_at=now(), heartbeat_at=func.now() - text(f"interval '{stale + 60} seconds'"))
    )
    admin_session.execute(
        update(Scan)
        .where(Scan.id == second.scan_id)
        .values(created_at=func.now() - text(f"interval '{stale + 60} seconds'"))
    )
    fresh_asset = arrange_scan(scans_api, mailer, resolver, hosts=("c.example.com",), organization_name="Org C")
    admin_session.execute(
        update(Scan)
        .where(Scan.id == fresh_asset.scan_id)
        .values(status="running", started_at=now(), heartbeat_at=now())
    )
    admin_session.commit()

    session = get_worker_session_factory()()
    try:
        rows = session.execute(
            text(
                "SELECT organization_id, scan_id, status FROM stale_scan_candidates(:seconds) "
                "ORDER BY organization_id, scan_id"
            ),
            {"seconds": stale},
        ).all()
    finally:
        session.rollback()
        session.close()
    assert {(str(row[0]), str(row[1]), row[2]) for row in rows} == {
        (str(first.organization_id), str(first.scan_id), "running"),
        (str(second.organization_id), str(second.scan_id), "queued"),
    }


def test_no_scan_route_takes_an_organization_id(settings: Settings) -> None:
    document = create_app(settings).openapi()
    paths = sorted(path for path in document["paths"] if path.startswith("/api/v1/scans"))
    assert paths == [
        "/api/v1/scans",
        "/api/v1/scans/{scan_id}",
        "/api/v1/scans/{scan_id}/cancel",
        "/api/v1/scans/{scan_id}/findings",  # WP6
    ]
    for path, operations in document["paths"].items():
        if not path.startswith("/api/v1/scans"):
            continue
        for operation in operations.values():
            assert "organization" not in str(operation.get("parameters", [])).lower()
            assert "organization_id" not in str(operation.get("requestBody", {})).lower()
