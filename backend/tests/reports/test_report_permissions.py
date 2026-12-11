"""Every report route against every role, generated from the matrix (WP9).

The expectations come from `app.core.permissions`, the same map the API
enforces, so the test cannot drift from the enforcement. `report.read` and
`report.download` have the minimum role `viewer`, so every role lists, reads,
and downloads; `report.create` has the minimum role `analyst`. Listing and
reading write no audit row; a download writes `report.downloaded`, and an
accepted request writes `report.requested`.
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
from app.modules.reports.models import Report
from app.modules.reports.storage import LocalReportStorage
from app.modules.scans.models import Scan
from tests.reports.conftest import (
    REPORTS_URL,
    STORED_BYTES,
    Arranged,
    add_asset,
    add_ready_report,
    add_scan,
    arrange_organization,
    download_url,
    report_url,
    stored_summary,
)
from tests.support.http import csrf, login
from tests.support.routes import api_routes

pytestmark = pytest.mark.integration

# Every route of the package and the action it must declare.
ROUTE_ACTIONS: dict[str, Action] = {
    f"GET {REPORTS_URL}": Action.REPORT_READ,
    f"POST {REPORTS_URL}": Action.REPORT_CREATE,
    f"GET {REPORTS_URL}/{{report_id}}": Action.REPORT_READ,
    f"GET {REPORTS_URL}/{{report_id}}/download": Action.REPORT_DOWNLOAD,
}


def _audit_count(admin_session: Session, organization_id: object) -> int:
    admin_session.expire_all()
    count = admin_session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.organization_id == organization_id)
    )
    return int(count or 0)


def _arrange(api: TestClient, admin_session: Session, storage: LocalReportStorage) -> tuple[Arranged, Scan, Report]:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    report = add_ready_report(admin_session, storage, arranged.organization, scan)
    return arranged, scan, report


def test_the_minimum_roles_are_the_viewer_and_the_analyst() -> None:
    assert MINIMUM_ROLE[Action.REPORT_READ] is Role.VIEWER
    assert MINIMUM_ROLE[Action.REPORT_DOWNLOAD] is Role.VIEWER
    assert MINIMUM_ROLE[Action.REPORT_CREATE] is Role.ANALYST
    assert all(allows(role, Action.REPORT_READ) for role in Role)
    assert all(allows(role, Action.REPORT_DOWNLOAD) for role in Role)
    assert [role.value for role in Role if allows(role, Action.REPORT_CREATE)] == ["analyst", "admin", "owner"]


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_every_report_route_follows_the_matrix(
    role: str,
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    storage: LocalReportStorage,
) -> None:
    arranged, scan, report = _arrange(reports_api, admin_session, storage)
    member = add_member(arranged.organization.id, role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    before = _audit_count(admin_session, arranged.organization.id)

    checks = (
        ("GET", REPORTS_URL, Action.REPORT_READ, 200, None),
        ("GET", report_url(report.id), Action.REPORT_READ, 200, None),
        ("GET", download_url(report.id), Action.REPORT_DOWNLOAD, 200, None),
        ("POST", REPORTS_URL, Action.REPORT_CREATE, 202, {"scan_id": str(scan.id)}),
    )
    for method, url, action, allowed_status, body in checks:
        allowed = allows(Role(role), action)
        response = member_client.request(method, url, json=body, headers=csrf(member_client))

        if allowed:
            assert response.status_code == allowed_status, (role, method, url, response.text)
        else:
            assert response.status_code == 403, (role, method, url, response.text)
            error = response.json()["error"]
            assert error["code"] == "forbidden"
            assert error["details"] == {"action": action.value, "required_role": MINIMUM_ROLE[action].value}

    # Listing and reading wrote nothing; the download and an accepted request each wrote one row.
    accepted = 1 if allows(Role(role), Action.REPORT_CREATE) else 0
    assert _audit_count(admin_session, arranged.organization.id) == before + 1 + accepted


def test_a_viewer_lists_reads_and_downloads_but_cannot_request(
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    storage: LocalReportStorage,
) -> None:
    arranged, scan, report = _arrange(reports_api, admin_session, storage)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200

    listing = viewer_client.get(REPORTS_URL)
    assert listing.status_code == 200
    assert [item["id"] for item in listing.json()["items"]] == [str(report.id)]
    assert viewer_client.get(report_url(report.id)).json()["status"] == "ready"
    assert viewer_client.get(download_url(report.id)).content == STORED_BYTES

    refused = viewer_client.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers=csrf(viewer_client))
    assert refused.status_code == 403
    assert refused.json()["error"]["details"] == {"action": "report.create", "required_role": "analyst"}
    # The refusal created nothing.
    assert viewer_client.get(REPORTS_URL).json()["total"] == 1

    # The owner can still request one.
    owner = reports_api.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers=csrf(reports_api))
    assert owner.status_code == 202
    assert viewer_client.get(REPORTS_URL).json()["total"] == 2


def test_an_analyst_requests_a_report_and_everyone_can_download_it(
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    storage: LocalReportStorage,
) -> None:
    arranged, scan, _ready = _arrange(reports_api, admin_session, storage)
    analyst = add_member(arranged.organization.id, "analyst")
    analyst_client = make_client()
    assert login(analyst_client, analyst.email).status_code == 200

    requested = analyst_client.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers=csrf(analyst_client))
    assert requested.status_code == 202, requested.text
    queued = requested.json()
    assert queued["requested_by_user_id"] == str(analyst.id)
    assert queued["status"] == "queued"

    # A viewer of the same organization sees the request and can download it once it is ready.
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    assert queued["id"] in viewer_client.get(REPORTS_URL).text
    assert viewer_client.get(download_url(queued["id"])).status_code == 409  # not ready yet


def test_an_unauthenticated_caller_is_refused_everywhere(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    _arranged, scan, report = _arrange(reports_api, admin_session, storage)
    reports_api.cookies.clear()

    for url in (REPORTS_URL, report_url(report.id), download_url(report.id)):
        assert reports_api.get(url).status_code == 401, url
    posted = reports_api.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers={"X-CSRF-Token": "forged"})
    assert posted.status_code == 401


def test_every_route_declares_its_action_and_only_the_request_requires_csrf(settings: Settings) -> None:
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
