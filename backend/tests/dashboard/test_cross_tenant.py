"""Tenant isolation for the dashboard API (WP8).

The three endpoints show only the caller's organization, whatever the caller's
role: no asset hostname, assessment id, finding id, finding title, note, or
actor of another organization appears in a response, and every number is
computed from the caller's own rows. Row-level security hides the other
organization's rows from the application role even when a query names the
other organization. No route takes an organization id.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.session import session_scope
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.auth.models import User
from app.modules.dashboard import service
from app.modules.findings.models import Finding, FindingEvent
from app.modules.scans.models import Scan
from tests.dashboard.conftest import (
    SEVERITY_URL,
    SUMMARY_URL,
    TRENDS_URL,
    add_asset,
    add_finding,
    add_finding_event,
    add_scan,
    arrange_organization,
)
from tests.support.factories import now
from tests.support.http import login

pytestmark = pytest.mark.integration


def _arrange(
    client: TestClient, admin_session: Session, *, name: str, hostname: str, score: int, rule_id: str
) -> dict[str, Any]:
    arranged = arrange_organization(client, admin_session, organization_name=name)
    asset = add_asset(admin_session, arranged.organization, hostname=hostname)
    scan = add_scan(admin_session, arranged.organization, asset, score=score)
    finding = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=scan,
        severity="critical",
        rule_id=rule_id,
        evidence={"marker": f"evidence-{hostname}"},
        triage_note=f"A private note of {hostname}.",
    )
    add_finding_event(admin_session, finding, note=f"An event note of {hostname}.", actor_user_id=arranged.user_id)
    return {"arranged": arranged, "asset": asset, "scan": scan, "finding": finding}


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin", "owner"])
def test_every_dashboard_endpoint_hides_another_organizations_data(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    first = _arrange(api, admin_session, name="Organization A", hostname="a.example.com", score=10, rule_id="TLS-001")
    client_b = make_client()
    second = _arrange(
        client_b, admin_session, name="Organization B", hostname="b.example.com", score=90, rule_id="TLS-002"
    )
    member = add_member(second["arranged"].organization.id, role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    secrets = (
        "a.example.com",
        str(first["scan"].id),
        str(first["finding"].id),
        first["finding"].title,
        "A private note of a.example.com.",
        "An event note of a.example.com.",
        "evidence-a.example.com",
        str(first["arranged"].user_id),
        first["arranged"].body["user"]["email"],
        first["arranged"].body["user"]["full_name"],
    )

    for url in (SUMMARY_URL, TRENDS_URL, SEVERITY_URL):
        response = member_client.get(url)
        assert response.status_code == 200, url
        for secret in secrets:
            assert secret not in response.text, (url, secret)

    # Every number is organization B's own.
    summary = member_client.get(SUMMARY_URL).json()
    assert summary["assets"]["total"] == 1
    assert summary["assessments"]["total"] == 1
    assert summary["findings"]["confirmed"] == 1
    assert summary["findings"]["critical_risks"] == 1
    # Two items: the assessment and the finding event.
    assert [item["asset_hostname"] for item in summary["recent_activity"]] == ["b.example.com"] * 2
    assert {item["finding_title"] for item in summary["recent_activity"] if item["finding_title"]} == {
        second["finding"].title
    }
    trends = member_client.get(TRENDS_URL).json()
    assert [point["scan_id"] for point in trends["posture"]["points"]] == [str(second["scan"].id)]
    assert [point["score"] for point in trends["posture"]["points"]] == [90]
    assert sum(bucket["completed"] for bucket in trends["assessments"]["buckets"]) == 1
    distribution = member_client.get(SEVERITY_URL).json()
    assert distribution["total"] == 1
    assert [row["count"] for row in distribution["rows"]] == [1, 0, 0, 0, 0]

    # Organization A is untouched and still reads its own data.
    own = api.get(SUMMARY_URL).json()
    assert own["assets"]["total"] == 1
    assert own["findings"]["critical_risks"] == 1
    assert [item["asset_hostname"] for item in own["recent_activity"]] == ["a.example.com"] * 2
    assert "b.example.com" not in api.get(TRENDS_URL).text


def test_row_level_security_hides_the_other_organizations_rows_from_the_application_role(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    first = _arrange(api, admin_session, name="Organization A", hostname="a.example.com", score=10, rule_id="TLS-001")
    client_b = make_client()
    second = _arrange(
        client_b, admin_session, name="Organization B", hostname="b.example.com", score=90, rule_id="TLS-002"
    )
    moment = now()

    for own, other in ((first, second), (second, first)):
        organization_id = own["arranged"].organization.id
        other_id = other["arranged"].organization.id
        with session_scope(organization_id) as session:  # the application role
            # The raw tables show one organization's rows only.
            assert [row.id for row in session.scalars(select(Asset))] == [own["asset"].id]
            assert [row.id for row in session.scalars(select(Scan))] == [own["scan"].id]
            assert [row.id for row in session.scalars(select(Finding))] == [own["finding"].id]
            assert [row.finding_id for row in session.scalars(select(FindingEvent))] == [own["finding"].id]

            # The service's own queries, run with the other organization in the filter.
            summary = service.summary(session, organization_id=other_id, range_value="30d", now=moment)
            assert summary.assets.total == 0
            assert summary.assessments.total == 0
            assert summary.has_assessments is False
            assert summary.findings.confirmed == 0
            assert summary.findings.open_risk_total == 0
            assert summary.recent_activity == []
            trends = service.trends(session, organization_id=other_id, range_value="30d", now=moment)
            assert trends.posture.points == []
            assert sum(bucket.completed for bucket in trends.assessments.buckets) == 0
            distribution = service.severity_distribution(session, organization_id=other_id)
            assert distribution.total == 0
            assert service.confirmed_finding_count(session, organization_id=other_id) == 0

            # The caller's own rows are visible to the same queries.
            own_summary = service.summary(session, organization_id=organization_id, range_value="30d", now=moment)
            assert own_summary.assets.total == 1
            assert own_summary.assessments.total == 1
            assert own_summary.findings.confirmed == 1
            assert [item.asset_hostname for item in own_summary.recent_activity] == [own["asset"].hostname] * 2
            own_trends = service.trends(session, organization_id=organization_id, range_value="30d", now=moment)
            assert [point.scan_id for point in own_trends.posture.points] == [own["scan"].id]
            assert service.severity_distribution(session, organization_id=organization_id).total == 1
            assert service.confirmed_finding_count(session, organization_id=organization_id) == 1


def test_no_dashboard_route_takes_an_organization_id_or_a_resource_id(settings: Settings) -> None:
    document = create_app(settings).openapi()
    paths = sorted(path for path in document["paths"] if path.startswith("/api/v1/dashboard"))
    assert paths == [
        "/api/v1/dashboard/severity-distribution",
        "/api/v1/dashboard/summary",
        "/api/v1/dashboard/trends",
    ]
    expected = {
        "/api/v1/dashboard/summary": "DashboardSummaryOut",
        "/api/v1/dashboard/trends": "DashboardTrendsOut",
        "/api/v1/dashboard/severity-distribution": "SeverityDistributionOut",
    }
    for path in paths:
        operation = document["paths"][path]["get"]
        parameters = operation.get("parameters", [])
        assert "organization" not in str(parameters).lower()
        assert all(parameter["name"] == "range" for parameter in parameters)
        assert "requestBody" not in operation
        reference = operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
        assert reference.endswith(f"/{expected[path]}")
