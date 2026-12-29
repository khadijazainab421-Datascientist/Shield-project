"""The audit-log API: who may read it, what it returns, and that it only reads (PKG-5)."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.permissions import Action, Role, allows
from app.main import create_app
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.organizations.models import Organization
from tests.support.factories import create_audit_log, now
from tests.support.http import csrf, login, sign_in
from tests.support.routes import api_routes

pytestmark = pytest.mark.integration

URL = "/api/v1/audit-logs"


def _organization(client: TestClient, admin_session: Session, name: str) -> Organization:
    body = sign_in(client, organization_name=name)
    organization = admin_session.get(Organization, uuid.UUID(body["organization"]["id"]))
    assert organization is not None
    return organization


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_only_a_role_with_audit_read_reads_the_log(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    organization = _organization(api, admin_session, "Audited")
    client = make_client()
    assert login(client, add_member(organization.id, role).email).status_code == 200
    response = client.get(URL)
    if allows(Role(role), Action.AUDIT_READ):
        assert response.status_code == 200
        assert response.json()["total"] >= 2  # the registration and the sign-in
    else:
        assert response.status_code == 403
        assert response.json()["error"]["details"] == {"action": "audit.read", "required_role": "admin"}


def test_the_log_of_another_organization_and_of_the_system_is_never_returned(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    first = _organization(api, admin_session, "Organization A")
    client_b = make_client()
    second = _organization(client_b, admin_session, "Organization B")
    foreign = create_audit_log(admin_session, organization=first, action="secret.of_a", meta={"note": "only A"})
    create_audit_log(admin_session, action="system.entry", meta={"note": "no tenant"})
    own = create_audit_log(admin_session, organization=second, action="own.of_b")
    admin_session.commit()

    listing = client_b.get(URL, params={"limit": 100})
    actions = {item["action"] for item in listing.json()["items"]}
    assert "own.of_b" in actions
    assert not actions & {"secret.of_a", "system.entry"}
    assert "only A" not in listing.text and "no tenant" not in listing.text
    # A filter that names another organization's entry matches nothing.
    for params in (
        {"action": "secret.of_a"},
        {"action": "system.entry"},
        {"actor_user_id": str(foreign.id)},
        {"resource_id": str(first.id)},
    ):
        assert client_b.get(URL, params=params).json()["total"] == 0, params
    assert client_b.get(URL, params={"action": "own.of_b"}).json()["items"][0]["id"] == str(own.id)


def test_entries_are_newest_first_paged_and_filtered(api: TestClient, admin_session: Session) -> None:
    organization = _organization(api, admin_session, "Filters")
    actor, resource = uuid.uuid4(), uuid.uuid4()
    rows = [
        create_audit_log(
            admin_session,
            organization=organization,
            action=f"test.{index % 2}",
            created_at=now() - timedelta(days=10 - index),
        )
        for index in range(4)
    ]
    ids = [str(row.id) for row in rows]
    # Audit rows are append-only, so the identifiers are set when the row is written.
    marked = AuditLog(
        organization_id=organization.id,
        action="test.marked",
        actor_user_id=actor,
        actor_role="admin",
        resource_type="widget",
        resource_id=resource,
        ip_address="192.0.2.1",
        user_agent="tests",
        meta={"fields": ["name"]},
        created_at=now() - timedelta(days=20),
    )
    admin_session.add(marked)
    admin_session.commit()

    def found(**params: object) -> list[str]:
        response = api.get(URL, params=params)
        assert response.status_code == 200, response.text
        return [item["id"] for item in response.json()["items"]]

    assert found(action="test.0") == [ids[2], ids[0]]
    for params in ({"actor_user_id": actor}, {"resource_type": "widget"}, {"resource_id": resource}):
        assert found(**params) == [str(marked.id)]
    # `created_from` is inclusive and `created_to` is exclusive.
    window = {"created_from": rows[1].created_at.isoformat(), "created_to": rows[3].created_at.isoformat()}
    assert found(**window) == [ids[2], ids[1]]

    page = api.get(URL, params={"limit": 2, "offset": 0, "created_to": (now() - timedelta(days=1)).isoformat()}).json()
    assert ([item["id"] for item in page["items"]], page["total"]) == ([ids[3], ids[2]], 5)

    entry = api.get(URL, params={"action": "test.marked"}).json()["items"][0]
    assert entry.pop("created_at")
    assert entry == {
        "id": str(marked.id),
        "action": "test.marked",
        "actor_user_id": str(actor),
        "actor_role": "admin",
        "resource_type": "widget",
        "resource_id": str(resource),
        "ip_address": "192.0.2.1",
        "user_agent": "tests",
        "metadata": {"fields": ["name"]},
        "source": "api",
    }


@pytest.mark.parametrize(
    "params", [{"created_from": "2026-01-01T00:00:00"}, {"actor_user_id": "x"}, {"limit": 101}, {"action": "a" * 81}]
)
def test_a_malformed_filter_is_refused(params: dict[str, object], api: TestClient, admin_session: Session) -> None:
    """A time without an offset is refused instead of being read in the server's zone."""
    _organization(api, admin_session, "Malformed")
    assert api.get(URL, params=params).status_code == 422


def test_the_log_can_only_be_read(api: TestClient, admin_session: Session, settings: Settings) -> None:
    organization = _organization(api, admin_session, "Read only")
    entry = create_audit_log(admin_session, organization=organization)
    admin_session.commit()
    routes = [route for route in api_routes(create_app(settings), prefix="") if "/audit-logs" in route.path]
    assert [(route.path, set(route.methods) - {"HEAD"}) for route in routes] == [(URL, {"GET"})]

    count = select(func.count()).select_from(AuditLog)
    before = admin_session.scalar(count)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert api.request(method, URL, headers=csrf(api), json={}).status_code == 405
        assert api.request(method, f"{URL}/{entry.id}", headers=csrf(api), json={}).status_code == 404
    assert api.get(URL).status_code == 200  # and reading leaves no entry
    assert admin_session.scalar(count) == before


def test_a_session_is_required_and_the_limit_is_per_member(
    limited_api: TestClient, settings: Settings, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    assert make_client().get(URL).status_code == 401
    _organization(limited_api, admin_session, "Limited")
    limited = create_app(settings.model_copy(update={"AUDIT_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 2}))
    with TestClient(limited) as client:
        client.cookies.update(limited_api.cookies)
        assert [client.get(URL).status_code for _ in range(3)] == [200, 200, 429]
