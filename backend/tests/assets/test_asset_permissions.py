"""The assets API against every role, generated from the matrix (plan Section 5.3).

The expectations come from `app.core.permissions`, the same map the API
enforces, so the test cannot drift from the enforcement. The asset routes are
the first ones with an id in the path: a caller who may not perform an action
gets 403, and a caller from another organization gets 404 (see
`test_cross_tenant.py`).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.permissions import MINIMUM_ROLE, Action, Role, allows
from app.modules.assets.models import Asset, AssetVerification
from app.modules.auth.models import User
from tests.support.assets import (
    ASSETS_URL,
    asset_url,
    challenge_url,
    create_asset,
    csrf,
    issue_challenge,
    verifications_url,
    verify_url,
)
from tests.support.http import login, sign_in
from tests.support.probes import FakeTxtResolver

# (method, path builder, action, body builder, status when allowed), in the
# order they are checked. The asset id is the owner's asset.
CHECKS: list[tuple[str, str, Action, str | None, int]] = [
    ("GET", ASSETS_URL, Action.ASSET_READ, None, 200),
    ("POST", ASSETS_URL, Action.ASSET_CREATE, "create", 201),
    ("GET", "{asset}", Action.ASSET_READ, None, 200),
    ("PATCH", "{asset}", Action.ASSET_UPDATE, "rename", 200),
    ("POST", "{asset}/verify/challenge", Action.ASSET_VERIFY, "challenge", 201),
    ("POST", "{asset}/verify", Action.ASSET_VERIFY, "attempt", 200),
    ("GET", "{asset}/verifications", Action.VERIFICATION_READ, None, 200),
    ("DELETE", "{asset}", Action.ASSET_DELETE, None, 200),
]


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_every_asset_endpoint_follows_the_matrix(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    resolver: FakeTxtResolver,
) -> None:
    body = sign_in(api, organization_name="Matrix Org")
    asset = create_asset(api, hostname="matrix.example.com")
    member = add_member(body["organization"]["id"], role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    headers = csrf(member_client)

    for method, path, action, payload, allowed_status in CHECKS:
        allowed = allows(Role(role), action)
        url = path.format(asset=asset_url(asset["id"]), role=role)
        json_body: dict[str, object] | None
        if payload == "create":
            json_body = {
                "type": "website",
                "hostname": f"created-by-{role}.example.com",
                "authorization_attestation": True,
            }
        elif payload == "rename":
            json_body = {"name": f"Renamed by {role}"}
        elif payload == "challenge":
            json_body = {"method": "dns_txt"}
        elif payload == "attempt":
            if not allowed:
                json_body = {"verification_id": str(uuid.uuid4())}
            else:
                # The owner issues a challenge and publishes its value; the member verifies.
                challenge = issue_challenge(api, asset["id"])
                resolver.records = (challenge["value"],)
                json_body = {"verification_id": challenge["id"]}
        else:
            json_body = None
        response = member_client.request(method, url, json=json_body, headers=headers)

        if allowed:
            assert response.status_code == allowed_status, (role, method, url, response.text)
        else:
            assert response.status_code == 403, (role, method, url, response.text)
            error = response.json()["error"]
            assert error["code"] == "forbidden"
            assert error["details"] == {"action": action.value, "required_role": MINIMUM_ROLE[action].value}


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_a_denied_update_or_delete_leaves_the_asset_unchanged(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    body = sign_in(api, organization_name="Matrix Org")
    asset = create_asset(api, hostname="matrix.example.com", name="Matrix")
    member = add_member(body["organization"]["id"], role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200

    assert (
        member_client.patch(asset_url(asset["id"]), json={"hostname": "taken.example.com"}, headers=csrf(member_client))
    ).status_code == 403
    assert member_client.delete(asset_url(asset["id"]), headers=csrf(member_client)).status_code == 403

    admin_session.expire_all()
    row = admin_session.get(Asset, asset["id"])
    assert row is not None
    assert row.name == "Matrix"
    assert row.hostname == "matrix.example.com"
    assert row.deleted_at is None
    assert row.verification_status == "pending_verification"


def test_a_viewer_cannot_issue_a_challenge_or_verify(
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    body = sign_in(api, organization_name="Matrix Org")
    asset = create_asset(api, hostname="matrix.example.com")
    challenge = issue_challenge(api, asset["id"])
    viewer = add_member(body["organization"]["id"], "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200

    refused = viewer_client.post(challenge_url(asset["id"]), json={"method": "http_file"}, headers=csrf(viewer_client))
    assert refused.status_code == 403
    assert refused.json()["error"]["details"]["action"] == "asset.verify"
    attempt = viewer_client.post(
        verify_url(asset["id"]), json={"verification_id": challenge["id"]}, headers=csrf(viewer_client)
    )
    assert attempt.status_code == 403

    # The viewer may read the asset and the challenge history.
    assert viewer_client.get(asset_url(asset["id"])).status_code == 200
    history = viewer_client.get(verifications_url(asset["id"]))
    assert history.status_code == 200
    assert [item["id"] for item in history.json()["items"]] == [challenge["id"]]
    assert challenge["value"] not in history.text

    assert admin_session.scalar(select(func.count()).select_from(AssetVerification)) == 1
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 1
