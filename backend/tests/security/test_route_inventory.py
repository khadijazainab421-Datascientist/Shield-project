"""The route inventory: every API route is public or declares one action (plan Section 5.3).

The same list of public routes is used by the application
(`app.core.permissions.PUBLIC_ROUTES`) and by this test, so a new route cannot
be added without either being listed as public or declaring an action through
`require(action)`.
"""

from __future__ import annotations

import pytest

from app.core.config import Settings
from app.core.permissions import MINIMUM_ROLE, PUBLIC_ROUTES, declared_action
from app.main import create_app
from tests.support.routes import api_routes

pytestmark = pytest.mark.integration

MUTATING_METHODS = {"POST", "PATCH", "PUT", "DELETE"}


def test_every_api_route_is_public_or_declares_exactly_one_action(settings: Settings) -> None:
    routes = api_routes(create_app(settings), prefix="")
    assert routes, "the application exposes no API routes"
    seen: set[str] = set()
    for route in routes:
        methods = set(route.methods) - {"HEAD", "OPTIONS"}
        assert methods, route.path
        actions = {
            declared_action(route)
            for dependant in route.dependant.dependencies
            if getattr(dependant.call, "required_action", None) is not None
        }
        for method in methods:
            key = f"{method} {route.path.removeprefix('/api/v1')}"
            seen.add(key)
            if key in PUBLIC_ROUTES:
                assert actions == set(), f"{key} is public and must not declare an action"
            else:
                assert len(actions) == 1, f"{key} must declare exactly one action"
                action = actions.pop()
                assert action is not None
                assert f"Requires the `{MINIMUM_ROLE[action].value}` role or higher." in route.description
                if method in MUTATING_METHODS:
                    assert any(
                        getattr(dependant.call, "__name__", "") == "require_csrf"
                        for dependant in route.dependant.dependencies
                    ), f"{key} changes state and must require the CSRF header"
    assert seen >= PUBLIC_ROUTES, f"public routes that are not mounted: {sorted(PUBLIC_ROUTES - seen)}"


def test_the_openapi_document_states_the_minimum_role_of_every_protected_route(settings: Settings) -> None:
    document = create_app(settings).openapi()
    checked = 0
    for path, operations in document["paths"].items():
        if not path.startswith("/api/v1"):
            continue
        for method, operation in operations.items():
            key = f"{method.upper()} {path.removeprefix('/api/v1')}"
            description = operation.get("description", "")
            if key in PUBLIC_ROUTES:
                assert "Requires the" not in description
            else:
                assert "Requires the `" in description and "` role or higher." in description, key
                checked += 1
    assert checked >= 6


def test_no_api_route_adds_changes_or_removes_a_member(settings: Settings) -> None:
    """Phase 1: membership changes are made only by the operator command (plan Section 5.3)."""
    for route in api_routes(create_app(settings), prefix=""):
        if "member" in route.path:
            assert not (set(route.methods) & MUTATING_METHODS), route.path
