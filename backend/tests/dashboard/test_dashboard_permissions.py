"""Every dashboard route against every role, generated from the matrix (WP8).

The expectations come from `app.core.permissions`, the same map the API
enforces, so the test cannot drift from the enforcement. `dashboard.read` has
the minimum role `viewer`, so every role reads the three endpoints; a read
writes no audit row.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.permissions import MINIMUM_ROLE, Action, Role, allows, declared_action
from app.main import create_app
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from tests.dashboard.conftest import (
    SEVERITY_URL,
    SUMMARY_URL,
    TRENDS_URL,
    Arranged,
    add_asset,
    add_finding,
    add_finding_event,
    add_scan,
    arrange_organization,
)
from tests.support.http import login
from tests.support.routes import api_routes

pytestmark = pytest.mark.integration

# (method, path, action, status when allowed).
CHECKS: list[tuple[str, str, Action, int]] = [
    ("GET", SUMMARY_URL, Action.DASHBOARD_READ, 200),
    ("GET", TRENDS_URL, Action.DASHBOARD_READ, 200),
    ("GET", SEVERITY_URL, Action.DASHBOARD_READ, 200),
]

# Every route of the package and the action it must declare.
ROUTE_ACTIONS: dict[str, Action] = {
    "GET /api/v1/dashboard/summary": Action.DASHBOARD_READ,
    "GET /api/v1/dashboard/trends": Action.DASHBOARD_READ,
    "GET /api/v1/dashboard/severity-distribution": Action.DASHBOARD_READ,
}


def _audit_count(admin_session: Session, organization_id: object) -> int:
    admin_session.expire_all()
    return int(
        admin_session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.organization_id == organization_id)
        )
        or 0
    )


def _arrange(api: TestClient, admin_session: Session) -> Arranged:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, score=70)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="high")
    add_finding_event(admin_session, finding)
    return arranged


def test_the_minimum_role_of_the_dashboard_is_the_viewer() -> None:
    assert MINIMUM_ROLE[Action.DASHBOARD_READ] is Role.VIEWER
    assert all(allows(role, Action.DASHBOARD_READ) for role in Role)


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_every_dashboard_endpoint_follows_the_matrix(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    arranged = _arrange(api, admin_session)
    member = add_member(arranged.organization.id, role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    before = _audit_count(admin_session, arranged.organization.id)

    for method, url, action, allowed_status in CHECKS:
        allowed = allows(Role(role), action)
        response = member_client.request(method, url)

        if allowed:
            assert response.status_code == allowed_status, (role, method, url, response.text)
        else:
            assert response.status_code == 403, (role, method, url, response.text)
            error = response.json()["error"]
            assert error["code"] == "forbidden"
            assert error["details"] == {"action": action.value, "required_role": MINIMUM_ROLE[action].value}

    # A read writes no audit row, whatever the role.
    assert _audit_count(admin_session, arranged.organization.id) == before


def test_a_viewer_reads_every_dashboard_endpoint(
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    arranged = _arrange(api, admin_session)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200

    summary = viewer_client.get(SUMMARY_URL).json()
    assert summary["assets"]["total"] == 1
    assert summary["assessments"]["total"] == 1
    assert summary["findings"]["confirmed"] == 1
    assert len(summary["recent_activity"]) == 2

    trends = viewer_client.get(TRENDS_URL).json()
    assert [point["score"] for point in trends["posture"]["points"]] == [70]
    assert sum(bucket["completed"] for bucket in trends["assessments"]["buckets"]) == 1

    distribution = viewer_client.get(SEVERITY_URL).json()
    assert distribution["total"] == 1
    assert distribution["rows"][1] == {"severity": "high", "count": 1, "share": 100.0}


def test_an_unauthenticated_caller_is_refused_everywhere(api: TestClient, admin_session: Session) -> None:
    _arrange(api, admin_session)
    api.cookies.clear()

    for _method, url, _action, _status in CHECKS:
        assert api.get(url).status_code == 401, url
        assert api.get(url, params={"range": "7d"}).status_code == 401, url


def test_every_route_declares_its_action_and_no_dashboard_route_requires_csrf(settings: Settings) -> None:
    seen: dict[str, Action | None] = {}
    for route in api_routes(create_app(settings), prefix=""):
        for method in sorted(set(route.methods) - {"HEAD", "OPTIONS"}):
            key = f"{method} {route.path}"
            if key not in ROUTE_ACTIONS:
                continue
            seen[key] = declared_action(route)
            assert f"Requires the `{MINIMUM_ROLE[ROUTE_ACTIONS[key]].value}` role or higher." in route.description
            needs_csrf = method in {"POST", "PATCH", "PUT", "DELETE"}
            has_csrf = any(
                getattr(dependant.call, "__name__", "") == "require_csrf" for dependant in route.dependant.dependencies
            )
            assert has_csrf is needs_csrf, key
    assert seen == ROUTE_ACTIONS
