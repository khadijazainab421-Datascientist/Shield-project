"""The `require(action)` dependency: one matrix for the API and the tests (WP2).

No endpoint contains its own role check; these tests drive the dependency
directly with a principal of each role, so the decision is exercised for every
action of the matrix.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.permissions import (
    MINIMUM_ROLE,
    Action,
    Role,
    allows,
    declared_action,
    protected,
    require,
)
from app.main import create_app
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.auth.models import User, UserSession
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.factories import now
from tests.support.routes import api_routes

ROLES = list(Role)


def principal(role: Role, *, csrf_token: str = "csrf-token") -> Principal:
    """A principal that is not persisted; only the dependency logic is under test."""
    user = User(id=uuid.uuid4(), email="member@example.com", password_hash="x")
    organization = Organization(id=uuid.uuid4(), name="Org", slug="org")
    membership = OrganizationMember(organization_id=organization.id, user_id=user.id, role=role.value)
    session = UserSession(
        id=uuid.uuid4(),
        token_hash="0" * 64,
        csrf_token=csrf_token,
        user_id=user.id,
        organization_id=organization.id,
        expires_at=now() + timedelta(days=1),
    )
    return Principal(user=user, session=session, organization=organization, membership=membership)


def app_for(action: Action, role: Role, *, csrf: bool = False, method: str = "GET") -> FastAPI:
    # The real application, so that errors leave through the real error envelope.
    app = create_app(Settings(_env_file=None, DATABASE_URL="postgresql+psycopg://x@/x"))  # type: ignore[call-arg]
    caller = principal(role)
    app.dependency_overrides[get_current_principal] = lambda: caller

    def handler(principal: Principal = Depends(get_current_principal)) -> dict[str, str]:  # noqa: B008
        return {"role": principal.role.value}

    app.add_api_route("/protected", handler, methods=[method], **protected(action, summary="Test route", csrf=csrf))
    return app


@pytest.mark.parametrize("action", list(Action), ids=[action.value for action in Action])
@pytest.mark.parametrize("role", ROLES, ids=[role.value for role in ROLES])
def test_every_action_is_allowed_exactly_for_the_roles_the_matrix_names(action: Action, role: Role) -> None:
    with TestClient(app_for(action, role)) as client:
        response = client.get("/protected")
    if allows(role, action):
        assert response.status_code == 200
        assert response.json() == {"role": role.value}
    else:
        assert response.status_code == 403
        error = response.json()["error"]
        assert error["code"] == "forbidden"
        assert error["details"] == {"action": action.value, "required_role": MINIMUM_ROLE[action].value}


def test_an_action_removed_from_the_matrix_is_denied_for_every_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default deny: with no entry in the matrix, no role passes (plan Section 5.3)."""
    monkeypatch.delitem(MINIMUM_ROLE, Action.ASSET_READ)
    for role in ROLES:
        app = create_app(Settings(_env_file=None, DATABASE_URL="postgresql+psycopg://x@/x"))  # type: ignore[call-arg]
        caller = principal(role)
        app.dependency_overrides[get_current_principal] = lambda caller=caller: caller

        @app.get("/protected", dependencies=[Depends(require(Action.ASSET_READ))])
        def handler() -> dict[str, str]:
            return {"ok": "yes"}

        with TestClient(app) as client:
            response = client.get("/protected")
        assert response.status_code == 403
        assert response.json()["error"]["details"] == {"action": "asset.read", "required_role": None}


def test_protected_refuses_to_define_a_route_for_an_action_outside_the_matrix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delitem(MINIMUM_ROLE, Action.ASSET_READ)
    with pytest.raises(KeyError):
        protected(Action.ASSET_READ, summary="Test route")


def test_protected_declares_the_action_and_documents_the_minimum_role() -> None:
    app = app_for(Action.ASSET_CREATE, Role.ANALYST)
    route = next(route for route in api_routes(app, prefix="/protected"))
    assert declared_action(route) == Action.ASSET_CREATE
    assert route.description == "Requires the `analyst` role or higher."
    document = app.openapi()
    assert document["paths"]["/protected"]["get"]["description"] == "Requires the `analyst` role or higher."


def test_a_route_without_the_dependency_declares_no_action() -> None:
    app = FastAPI()

    @app.get("/open")
    def open_route() -> dict[str, str]:
        return {"ok": "yes"}

    route = next(route for route in api_routes(app, prefix="/open"))
    assert declared_action(route) is None


def test_require_returns_a_dependency_carrying_the_action() -> None:
    dependency = require(Action.AUDIT_READ)
    assert dependency.required_action == Action.AUDIT_READ  # type: ignore[attr-defined]
    assert dependency.__name__ == "dependency"


def test_csrf_flag_adds_the_csrf_dependency() -> None:
    app = app_for(Action.PROFILE_UPDATE, Role.VIEWER, csrf=True, method="POST")
    with TestClient(app) as client:
        assert client.post("/protected").status_code == 403
        assert client.post("/protected").json()["error"]["code"] == "csrf_failed"
        assert client.post("/protected", headers={"X-CSRF-Token": "wrong"}).status_code == 403
        assert client.post("/protected", headers={"X-CSRF-Token": "csrf-token"}).status_code == 200
        assert client.get("/protected").status_code == 405  # the route only accepts POST


def test_a_safe_method_is_not_checked_for_csrf() -> None:
    app = app_for(Action.PROFILE_UPDATE, Role.VIEWER, csrf=True, method="GET")
    with TestClient(app) as client:
        assert client.get("/protected").status_code == 200
