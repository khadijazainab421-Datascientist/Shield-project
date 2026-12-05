"""The scans API against every role, generated from the matrix (plan Section 5.3).

The expectations come from `app.core.permissions`, the same map the API
enforces, so the test cannot drift from the enforcement. A viewer reads scans;
an analyst also starts and cancels them.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.permissions import MINIMUM_ROLE, Action, Role, allows
from app.modules.auth.models import User
from app.modules.scans.models import Scan
from tests.support.http import login
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    SCANS_URL,
    arrange_scan,
    asset_scans_url,
    cancel_url,
    create_verified_asset,
    csrf,
    scan_url,
    start_scan,
    verify_user,
)

pytestmark = pytest.mark.integration

# (method, path, action, what a permitted caller sends, status when allowed).
CHECKS: list[tuple[str, str, Action, str | None, int]] = [
    ("GET", SCANS_URL, Action.SCAN_READ, None, 200),
    ("POST", SCANS_URL, Action.SCAN_CREATE, "create", 201),
    ("GET", "{scan}", Action.SCAN_READ, None, 200),
    ("POST", "{scan}/cancel", Action.SCAN_CANCEL, "cancel", 200),
    ("GET", "{asset_scans}", Action.SCAN_READ, None, 200),
]


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_every_scan_endpoint_follows_the_matrix(
    role: str,
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    member = verify_user(admin_session, add_member(arranged.organization_id, role))
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    headers = csrf(member_client)
    own_scans = 1  # the owner's

    for method, path, action, payload, allowed_status in CHECKS:
        allowed = allows(Role(role), action)
        json_body: dict[str, object] | None = None
        if payload == "create":
            if allowed:
                # A hostname of the member's own: the owner's is held by the owner's scan.
                own = create_verified_asset(member_client, resolver, hostname=f"created-by-{role}.example.com")
                json_body = {"asset_id": own["id"]}
                own_scans += 1
            else:
                json_body = {"asset_id": arranged.assets[0]["id"]}
        if payload == "cancel" and allowed:
            own = create_verified_asset(member_client, resolver, hostname=f"cancelled-by-{role}.example.com")
            target = start_scan(member_client, own["id"]).json()["id"]
            own_scans += 1
        else:
            target = str(arranged.scan_id)

        url = path.format(scan=scan_url(target), asset_scans=asset_scans_url(arranged.assets[0]["id"]))
        response = member_client.request(method, url, json=json_body, headers=headers)

        if allowed:
            assert response.status_code == allowed_status, (role, method, url, response.text)
        else:
            assert response.status_code == 403, (role, method, url, response.text)
            error = response.json()["error"]
            assert error["code"] == "forbidden"
            assert error["details"] == {"action": action.value, "required_role": MINIMUM_ROLE[action].value}

    # A refused request created nothing.
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == own_scans


def test_a_viewer_reads_scans_but_cannot_start_or_cancel_one(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    viewer = verify_user(admin_session, add_member(arranged.organization_id, "viewer"))
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200

    listing = viewer_client.get(SCANS_URL)
    assert listing.status_code == 200
    assert [item["id"] for item in listing.json()["items"]] == [str(arranged.scan_id)]
    detail = viewer_client.get(scan_url(arranged.scan_id))
    assert detail.status_code == 200
    assert detail.json()["scope"][0]["hostname"] == "example.com"
    assert viewer_client.get(asset_scans_url(arranged.assets[0]["id"])).status_code == 200

    refused = viewer_client.post(SCANS_URL, json={"asset_id": arranged.assets[0]["id"]}, headers=csrf(viewer_client))
    assert refused.status_code == 403
    assert refused.json()["error"]["details"] == {"action": "scan.create", "required_role": "analyst"}
    refused = viewer_client.post(cancel_url(arranged.scan_id), headers=csrf(viewer_client))
    assert refused.status_code == 403
    assert refused.json()["error"]["details"] == {"action": "scan.cancel", "required_role": "analyst"}
    assert scans_api.get(scan_url(arranged.scan_id)).json()["status"] == "queued"


def test_an_unauthenticated_caller_is_refused_everywhere(
    scans_api: TestClient, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    scans_api.cookies.clear()

    assert scans_api.get(SCANS_URL).status_code == 401
    assert scans_api.get(scan_url(arranged.scan_id)).status_code == 401
    assert scans_api.get(asset_scans_url(arranged.assets[0]["id"])).status_code == 401
    assert scans_api.post(SCANS_URL, json={"asset_id": arranged.assets[0]["id"]}).status_code == 401
    assert scans_api.post(cancel_url(arranged.scan_id)).status_code == 401
    assert scans_api.post(cancel_url(uuid.uuid4())).status_code == 401
