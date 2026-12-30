"""Cross-tenant coverage of the organization-scoped API (plan Section 5.8, gate "Tenant authorization").

Two things live here.

`POST /scans` names assets in its body, so it is the one organization-scoped
route whose cross-tenant case the per-module suites did not have: a scan that
names another organization's asset, as the primary or as an additional asset, is
not found for every role that may create one, and refused for the role that may
not.

The ledger lists every route that is neither public nor personal with the module
and the test that covers its cross-tenant behaviour, and compares it with the
application's own route table. A new route cannot be added without a
cross-tenant case, and a removed route cannot stay in the ledger.

The ledger proves that the named test exists and, where a suite is parametrized
from a list of calls, that the route is in that list. It does not prove what the
named test asserts; the suites themselves do that. The personal routes (profile,
password, sessions) are per user, not per organization, and are not listed.
"""

from __future__ import annotations

import importlib
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.permissions import Action, Role, allows, declared_action
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.scans.models import Scan, ScanScope
from tests.support.http import login
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.routes import api_routes
from tests.support.worker import (
    RecordingDispatcher,
    create_verified_asset,
    sign_in_verified,
    start_scan,
    verify_user,
)

pytestmark = pytest.mark.integration


def _audit_count(admin_session: Session, organization_id: str) -> int:
    admin_session.expire_all()
    return int(
        admin_session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.organization_id == organization_id)
        )
        or 0
    )


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_a_scan_cannot_be_created_for_another_organizations_asset(
    role: str,
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    body_a = sign_in_verified(scans_api, mailer, organization_name="Organization A")
    asset_a = create_verified_asset(scans_api, resolver, hostname="a.example.com")

    client_b = make_client()
    body_b = sign_in_verified(client_b, mailer, organization_name="Organization B")
    own_b = create_verified_asset(client_b, resolver, hostname="b.example.com")
    member = verify_user(admin_session, add_member(body_b["organization"]["id"], role))
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200

    before_a = _audit_count(admin_session, body_a["organization"]["id"])
    before_b = _audit_count(admin_session, body_b["organization"]["id"])
    # A role that may not create a scan is refused before the lookup; a role that may gets "not found".
    # Neither answer says anything about organization A's asset.
    expected = 404 if allows(Role(role), Action.SCAN_CREATE) else 403
    unknown = uuid.uuid4()
    attempts = (
        # (asset_id, additional_asset_ids) and the same request with an id that does not exist.
        ((asset_a["id"], ()), (unknown, ())),
        ((own_b["id"], (asset_a["id"],)), (own_b["id"], (unknown,))),
        ((asset_a["id"], (own_b["id"],)), (unknown, (own_b["id"],))),
    )
    for (asset_id, additional), (reference_id, reference_additional) in attempts:
        response = start_scan(member_client, asset_id, additional)
        assert response.status_code == expected, (role, response.text)
        error = response.json()["error"]
        assert error["code"] == ("not_found" if expected == 404 else "forbidden")
        reference = start_scan(member_client, reference_id, reference_additional)
        assert reference.status_code == expected
        assert reference.json()["error"]["message"] == error["message"]
        assert "a.example.com" not in response.text

    # Nothing was created, published, or recorded, for either organization.
    assert dispatcher.calls == []
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0
    assert admin_session.scalar(select(func.count()).select_from(ScanScope)) == 0
    assert _audit_count(admin_session, body_a["organization"]["id"]) == before_a
    assert _audit_count(admin_session, body_b["organization"]["id"]) == before_b
    row = admin_session.get(Asset, asset_a["id"])
    assert row is not None and row.verification_status == "verified" and row.deleted_at is None

    # A role that may create a scan still creates one for its own organization.
    if expected == 404:
        own = start_scan(member_client, own_b["id"])
        assert own.status_code == 201, own.text
        assert own.json()["organization_id"] == body_b["organization"]["id"]
        assert own.json()["configuration"]["hostnames"] == ["b.example.com"]

    # And the asset organization A owns is scannable there: the refusals above were about tenancy.
    own_a = start_scan(scans_api, asset_a["id"])
    assert own_a.status_code == 201, own_a.text
    assert own_a.json()["organization_id"] == body_a["organization"]["id"]
    assert own_a.json()["configuration"]["hostnames"] == ["a.example.com"]


# ---------------------------------------------------------------------- the ledger


@dataclass(frozen=True)
class Case:
    """One ledger entry: the test that covers a route's cross-tenant behaviour.

    `calls` names the module-level list a suite is parametrized from, when it
    has one; the ledger test then checks that the route is in that list.
    """

    module: str
    test: str
    calls: str | None = None
    what: str = ""


_ASSETS = "tests.assets.test_cross_tenant"
_FINDINGS = "tests.findings.test_cross_tenant"
_SCANS = "tests.scans.test_cross_tenant"
_ORGANIZATIONS = "tests.organizations.test_cross_tenant"
_DASHBOARD = "tests.dashboard.test_cross_tenant"
_REPORTS = "tests.reports.test_report_cross_tenant"
_NOTIFICATIONS = "tests.notifications.test_notifications_api"
_AUDIT = "tests.audit.test_audit_api"
_MONITORING = "tests.monitoring.test_monitor_api"
_AI = "tests.ai.test_analyses"

LEDGER: dict[str, Case] = {
    # Assets and ownership verification.
    "GET /assets": Case(_ASSETS, "test_listing_returns_only_the_callers_assets", what="the listing is the caller's"),
    "POST /assets": Case(
        _ASSETS,
        "test_listing_returns_only_the_callers_assets",
        what="an asset another organization created is absent from the caller's listing",
    ),
    "GET /assets/{asset_id}": Case(
        _ASSETS,
        "test_every_asset_endpoint_hides_another_organizations_asset",
        "CALLS",
        "404 for another organization's id",
    ),
    "PATCH /assets/{asset_id}": Case(
        _ASSETS,
        "test_every_asset_endpoint_hides_another_organizations_asset",
        "CALLS",
        "404 for another organization's id",
    ),
    "DELETE /assets/{asset_id}": Case(
        _ASSETS,
        "test_every_asset_endpoint_hides_another_organizations_asset",
        "CALLS",
        "404 for another organization's id",
    ),
    "POST /assets/{asset_id}/verify/challenge": Case(
        _ASSETS,
        "test_every_asset_endpoint_hides_another_organizations_asset",
        "CALLS",
        "404 for another organization's id",
    ),
    "POST /assets/{asset_id}/verify": Case(
        _ASSETS,
        "test_every_asset_endpoint_hides_another_organizations_asset",
        "CALLS",
        "404 for another organization's id",
    ),
    "GET /assets/{asset_id}/verifications": Case(
        _ASSETS,
        "test_every_asset_endpoint_hides_another_organizations_asset",
        "CALLS",
        "404 for another organization's id",
    ),
    "GET /assets/{asset_id}/components": Case(
        _FINDINGS,
        "test_every_findings_endpoint_hides_another_organizations_data",
        "CALLS",
        "404 for another organization's id",
    ),
    "GET /assets/{asset_id}/scans": Case(
        _SCANS,
        "test_every_scan_endpoint_hides_another_organizations_scan",
        "CALLS",
        "404 for another organization's id",
    ),
    # Assessments.
    "GET /scans": Case(_SCANS, "test_listing_returns_only_the_callers_scans", what="the listing is the caller's"),
    "POST /scans": Case(
        "tests.security.test_cross_tenant_completeness",
        "test_a_scan_cannot_be_created_for_another_organizations_asset",
        what="404 for another organization's asset, as the primary or as an additional asset",
    ),
    "GET /scans/{scan_id}": Case(
        _SCANS,
        "test_every_scan_endpoint_hides_another_organizations_scan",
        "CALLS",
        "404 for another organization's id",
    ),
    "POST /scans/{scan_id}/cancel": Case(
        _SCANS,
        "test_every_scan_endpoint_hides_another_organizations_scan",
        "CALLS",
        "404 for another organization's id",
    ),
    "GET /scans/{scan_id}/findings": Case(
        _FINDINGS,
        "test_every_findings_endpoint_hides_another_organizations_data",
        "CALLS",
        "404 for another organization's id",
    ),
    # Findings.
    "GET /findings": Case(
        _FINDINGS,
        "test_the_listing_and_the_summary_show_only_the_callers_organization",
        what="the listing is the caller's",
    ),
    "GET /findings/summary": Case(
        _FINDINGS,
        "test_the_listing_and_the_summary_show_only_the_callers_organization",
        what="the counts are the caller's",
    ),
    "GET /findings/{finding_id}": Case(
        _FINDINGS,
        "test_every_findings_endpoint_hides_another_organizations_data",
        "CALLS",
        "404 for another organization's id",
    ),
    "PATCH /findings/{finding_id}": Case(
        _FINDINGS,
        "test_every_findings_endpoint_hides_another_organizations_data",
        "CALLS",
        "404 for another organization's id",
    ),
    "GET /findings/{finding_id}/events": Case(
        _FINDINGS,
        "test_every_findings_endpoint_hides_another_organizations_data",
        "CALLS",
        "404 for another organization's id",
    ),
    # Dashboard.
    "GET /dashboard/summary": Case(
        _DASHBOARD,
        "test_every_dashboard_endpoint_hides_another_organizations_data",
        what="no data of another organization",
    ),
    "GET /dashboard/trends": Case(
        _DASHBOARD,
        "test_every_dashboard_endpoint_hides_another_organizations_data",
        what="no data of another organization",
    ),
    "GET /dashboard/severity-distribution": Case(
        _DASHBOARD,
        "test_every_dashboard_endpoint_hides_another_organizations_data",
        what="no data of another organization",
    ),
    # Organization.
    "GET /organizations/current": Case(
        _ORGANIZATIONS,
        "test_every_organization_endpoint_returns_only_the_callers_organization",
        what="the caller's own organization",
    ),
    "PATCH /organizations/current": Case(
        _ORGANIZATIONS,
        "test_every_organization_endpoint_returns_only_the_callers_organization",
        what="changes the caller's own organization only",
    ),
    "DELETE /organizations/current": Case(
        _ORGANIZATIONS,
        "test_every_organization_endpoint_returns_only_the_callers_organization",
        what="deletes the caller's own organization only",
    ),
    "GET /organizations/current/members": Case(
        _ORGANIZATIONS,
        "test_every_organization_endpoint_returns_only_the_callers_organization",
        what="the caller's own members",
    ),
    # Infrastructure.
    "GET /infrastructure": Case(
        "tests.infrastructure.test_infrastructure",
        "test_another_organizations_servers_are_not_listed",
        what="the listing is the caller's",
    ),
    # AI analyses.
    "GET /ai/status": Case(
        _AI, "test_another_organizations_analyses_do_not_exist", what="platform-wide; names no organization's data"
    ),
    "GET /ai/analyses": Case(
        _AI, "test_another_organizations_analyses_do_not_exist", what="the listing is the caller's"
    ),
    "POST /ai/analyses": Case(
        _AI, "test_another_organizations_analyses_do_not_exist", what="404 for another organization's assessment"
    ),
    "GET /ai/analyses/{analysis_id}": Case(
        _AI, "test_another_organizations_analyses_do_not_exist", what="404 for another organization's id"
    ),
    # Reports.
    "GET /reports": Case(
        _REPORTS, "test_no_report_of_another_organization_is_ever_returned", what="the listing is the caller's"
    ),
    "POST /reports": Case(
        _REPORTS,
        "test_no_report_of_another_organization_is_ever_returned",
        what="404 for another organization's assessment",
    ),
    "GET /reports/{report_id}": Case(
        _REPORTS, "test_no_report_of_another_organization_is_ever_returned", what="404 for another organization's id"
    ),
    "GET /reports/{report_id}/download": Case(
        _REPORTS, "test_no_report_of_another_organization_is_ever_returned", what="404 for another organization's id"
    ),
    # Notifications. Personal, but the rows are tenant data, so the routes are in the ledger.
    "GET /notifications": Case(
        _NOTIFICATIONS,
        "test_another_organizations_notifications_are_never_shown_or_changed",
        what="the caller's own feed",
    ),
    "POST /notifications/read-all": Case(
        _NOTIFICATIONS,
        "test_another_organizations_notifications_are_never_shown_or_changed",
        what="changes the caller's own only",
    ),
    "POST /notifications/{notification_id}/read": Case(
        _NOTIFICATIONS,
        "test_another_organizations_notifications_are_never_shown_or_changed",
        what="404 for another organization's id",
    ),
    # Monitoring.
    "GET /monitors": Case(_MONITORING, "test_another_organization_sees_and_changes_nothing", what="an empty list"),
    "PUT /assets/{asset_id}/monitor": Case(_MONITORING, "test_another_organization_sees_and_changes_nothing"),
    "DELETE /assets/{asset_id}/monitor": Case(_MONITORING, "test_another_organization_sees_and_changes_nothing"),
    # Audit log.
    "GET /audit-logs": Case(
        _AUDIT,
        "test_the_log_of_another_organization_and_of_the_system_is_never_returned",
        what="the caller's organization only, and no system-level entry",
    ),
}

PERSONAL_ACTIONS = frozenset({Action.PROFILE_UPDATE, Action.PASSWORD_CHANGE, Action.SESSION_REVOKE})
_SAMPLE_ID = "00000000-0000-4000-8000-000000000001"


def _organization_scoped_routes(settings: Settings) -> dict[str, Action]:
    """Every route that is neither public nor personal, by `METHOD /path`."""
    routes: dict[str, Action] = {}
    for route in api_routes(create_app(settings), prefix=""):
        action = declared_action(route)
        if action is None or action in PERSONAL_ACTIONS:
            continue
        for method in sorted(set(route.methods) - {"HEAD", "OPTIONS"}):
            routes[f"{method} {route.path.removeprefix('/api/v1')}"] = action
    return routes


def test_every_organization_scoped_route_has_a_cross_tenant_case(settings: Settings) -> None:
    routes = _organization_scoped_routes(settings)
    assert set(routes) == set(LEDGER), {
        "routes without a cross-tenant case": sorted(set(routes) - set(LEDGER)),
        "ledger entries without a route": sorted(set(LEDGER) - set(routes)),
    }
    for key, case in LEDGER.items():
        module = importlib.import_module(case.module)
        assert callable(getattr(module, case.test, None)), (key, case)
        if case.calls is None:
            continue
        method, path = key.split(" ", 1)
        expected = "/api/v1" + re.sub(r"\{[a-z_]+\}", _SAMPLE_ID, path)
        calls = getattr(module, case.calls, None)
        assert calls is not None, (key, case)
        assert any(call[0] == method and call[1](_SAMPLE_ID) == expected for call in calls), (key, case)
