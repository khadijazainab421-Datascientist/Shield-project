"""Every organization endpoint against every role, generated from the matrix (plan Section 5.3).

The expectations come from `app.core.permissions`, the same map the API
enforces, so the test cannot drift from the enforcement.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.permissions import MINIMUM_ROLE, Action, Role, allows
from app.modules.auth.models import User
from app.modules.organizations.models import Organization
from tests.support.http import MEMBERS_URL, ORGANIZATION_URL, STRONG_PASSWORD, csrf, login, sign_in

# (method, path, action, body, status when allowed)
CHECKS = [
    ("GET", ORGANIZATION_URL, Action.ORGANIZATION_READ, None, 200),
    ("GET", MEMBERS_URL, Action.MEMBERS_READ, None, 200),
    ("PATCH", ORGANIZATION_URL, Action.ORGANIZATION_UPDATE, {"name": "Renamed"}, 200),
    (
        "DELETE",
        ORGANIZATION_URL,
        Action.ORGANIZATION_DELETE,
        {"password": STRONG_PASSWORD, "slug": "matrix-org"},
        202,
    ),
]


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_every_organization_endpoint_follows_the_matrix(
    role: str,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    owner_client = make_client()
    body = sign_in(owner_client, organization_name="Matrix Org")
    member = add_member(body["organization"]["id"], role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200

    for method, path, action, payload, allowed_status in CHECKS:
        allowed = allows(Role(role), action)
        response = member_client.request(method, path, json=payload, headers=csrf(member_client))
        if allowed:
            assert response.status_code == allowed_status, (role, method, path, response.text)
        else:
            assert response.status_code == 403, (role, method, path, response.text)
            error = response.json()["error"]
            assert error["code"] == "forbidden"
            assert error["details"] == {"action": action.value, "required_role": MINIMUM_ROLE[action].value}


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin"])
def test_a_denied_update_leaves_the_organization_unchanged(
    role: str,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    owner_client = make_client()
    body = sign_in(owner_client, organization_name="Matrix Org")
    member = add_member(body["organization"]["id"], role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200

    response = member_client.patch(ORGANIZATION_URL, json={"name": "Renamed"}, headers=csrf(member_client))
    assert response.status_code == 403
    admin_session.expire_all()
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None
    assert organization.name == "Matrix Org"
    assert organization.deletion_requested_at is None
