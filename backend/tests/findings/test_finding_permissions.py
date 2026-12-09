"""Every findings route against every role, generated from the matrix (WP6).

The expectations come from `app.core.permissions`, the same map the API
enforces, so the test cannot drift from the enforcement. A viewer reads
findings, their history, the findings of an assessment, and the components of
an asset; an analyst also triages.
"""

from __future__ import annotations

import uuid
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
from app.modules.findings.models import Finding, FindingEvent
from tests.findings.conftest import (
    FINDINGS_URL,
    SUMMARY_URL,
    add_asset,
    add_finding,
    add_scan,
    arrange_organization,
    components_url,
    events_url,
    finding_url,
    scan_findings_url,
)
from tests.support.factories import create_asset_component
from tests.support.http import csrf, login
from tests.support.routes import api_routes

pytestmark = pytest.mark.integration

# (method, path, action, body a permitted caller sends, status when allowed).
CHECKS: list[tuple[str, str, Action, dict[str, object] | None, int]] = [
    ("GET", FINDINGS_URL, Action.FINDING_READ, None, 200),
    ("GET", SUMMARY_URL, Action.FINDING_READ, None, 200),
    ("GET", "{finding}", Action.FINDING_READ, None, 200),
    ("GET", "{events}", Action.FINDING_READ, None, 200),
    ("PATCH", "{finding}", Action.FINDING_TRIAGE, {"triage_status": "in_progress", "triage_note": None}, 200),
    ("GET", "{scan_findings}", Action.SCAN_READ, None, 200),
    ("GET", "{components}", Action.COMPONENT_READ, None, 200),
]

# Every route of the package and the action it must declare.
ROUTE_ACTIONS: dict[str, Action] = {
    "GET /api/v1/findings": Action.FINDING_READ,
    "GET /api/v1/findings/summary": Action.FINDING_READ,
    "GET /api/v1/findings/{finding_id}": Action.FINDING_READ,
    "GET /api/v1/findings/{finding_id}/events": Action.FINDING_READ,
    "PATCH /api/v1/findings/{finding_id}": Action.FINDING_TRIAGE,
    "GET /api/v1/scans/{scan_id}/findings": Action.SCAN_READ,
    "GET /api/v1/assets/{asset_id}/components": Action.COMPONENT_READ,
}


def _urls(finding_id: object, scan_id: object, asset_id: object) -> dict[str, str]:
    return {
        "finding": finding_url(finding_id),
        "events": events_url(finding_id),
        "scan_findings": scan_findings_url(scan_id),
        "components": components_url(asset_id),
    }


def _triage_audit_count(admin_session: Session) -> int:
    admin_session.expire_all()
    return int(
        admin_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == "finding.triaged"))
        or 0
    )


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_every_findings_endpoint_follows_the_matrix(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan)
    create_asset_component(admin_session, arranged.organization, asset, scan, name="nginx")
    admin_session.commit()
    member = add_member(arranged.organization.id, role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    headers = csrf(member_client)
    urls = _urls(finding.id, scan.id, asset.id)

    for method, path, action, body, allowed_status in CHECKS:
        allowed = allows(Role(role), action)
        url = path.format(**urls)
        response = member_client.request(method, url, json=body, headers=headers)

        if allowed:
            assert response.status_code == allowed_status, (role, method, url, response.text)
        else:
            assert response.status_code == 403, (role, method, url, response.text)
            error = response.json()["error"]
            assert error["code"] == "forbidden"
            assert error["details"] == {"action": action.value, "required_role": MINIMUM_ROLE[action].value}

    # Only a triage that was allowed wrote anything.
    admin_session.expire_all()
    row = admin_session.get(Finding, finding.id)
    assert row is not None
    if allows(Role(role), Action.FINDING_TRIAGE):
        assert row.triage_status == "in_progress"
        assert row.triaged_by_user_id == member.id
        assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 1
        assert _triage_audit_count(admin_session) == 1
    else:
        assert row.triage_status == "open"
        assert row.triaged_at is None
        assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 0
        assert _triage_audit_count(admin_session) == 0


def test_a_viewer_reads_everything_but_cannot_triage(
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan)
    create_asset_component(admin_session, arranged.organization, asset, scan, name="nginx")
    admin_session.commit()
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    urls = _urls(finding.id, scan.id, asset.id)

    assert [item["id"] for item in viewer_client.get(FINDINGS_URL).json()["items"]] == [str(finding.id)]
    assert viewer_client.get(SUMMARY_URL).json()["open_risk"]["medium"] == 1
    assert viewer_client.get(urls["finding"]).json()["id"] == str(finding.id)
    assert viewer_client.get(urls["events"]).json()["total"] == 0
    assert [item["id"] for item in viewer_client.get(urls["scan_findings"]).json()["items"]] == [str(finding.id)]
    assert [item["name"] for item in viewer_client.get(urls["components"]).json()["items"]] == ["nginx"]

    refused = viewer_client.patch(
        urls["finding"], json={"triage_status": "accepted", "triage_note": "No."}, headers=csrf(viewer_client)
    )
    assert refused.status_code == 403
    assert refused.json()["error"]["details"] == {"action": "finding.triage", "required_role": "analyst"}
    admin_session.expire_all()
    assert admin_session.get(Finding, finding.id).triage_status == "open"  # type: ignore[union-attr]
    assert _triage_audit_count(admin_session) == 0


def test_an_unauthenticated_caller_is_refused_everywhere(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan)
    api.cookies.clear()
    urls = _urls(finding.id, scan.id, asset.id)
    body = {"triage_status": "in_progress", "triage_note": None}

    for method, path, _action, _body, _status in CHECKS:
        url = path.format(**urls)
        assert api.request(method, url, json=body).status_code == 401, (method, url)
    assert api.get(finding_url(uuid.uuid4())).status_code == 401
    assert api.get(events_url(uuid.uuid4())).status_code == 401
    assert api.get(scan_findings_url(uuid.uuid4())).status_code == 401
    assert api.get(components_url(uuid.uuid4())).status_code == 401
    assert _triage_audit_count(admin_session) == 0


def test_every_route_declares_its_action_and_the_triage_route_requires_csrf(settings: Settings) -> None:
    seen: dict[str, Action | None] = {}
    for route in api_routes(create_app(settings), prefix=""):
        for method in sorted(set(route.methods) - {"HEAD", "OPTIONS"}):
            key = f"{method} {route.path}"
            if key in ROUTE_ACTIONS:
                seen[key] = declared_action(route)
                assert f"Requires the `{MINIMUM_ROLE[ROUTE_ACTIONS[key]].value}` role or higher." in route.description
                needs_csrf = method in {"POST", "PATCH", "PUT", "DELETE"}
                has_csrf = any(
                    getattr(dependant.call, "__name__", "") == "require_csrf"
                    for dependant in route.dependant.dependencies
                )
                assert has_csrf is needs_csrf, key
    assert seen == ROUTE_ACTIONS
