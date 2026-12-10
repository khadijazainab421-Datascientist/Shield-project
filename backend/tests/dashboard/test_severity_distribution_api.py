"""`GET /dashboard/severity-distribution`: the open risk by severity (WP8, decision D5).

The rows are the open risk of `finding_counts()`: the findings detected in the
latest assessment of their asset whose triage status is `open` or
`in_progress`. Five rows are always present, in the order of `SEVERITIES`, each
with its share of the total as a percentage rounded to one decimal. The
endpoint takes no parameter: it is a current-state number.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import SEVERITIES
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan
from tests.dashboard.conftest import SEVERITY_URL, add_asset, add_finding, add_scan, arrange_organization

pytestmark = pytest.mark.integration

FINDINGS_SUMMARY_URL = "/api/v1/findings/summary"


def _add_findings(admin_session: Session, organization: Organization, asset: Asset, scan: Scan, **counts: int) -> None:
    """`counts` findings per severity, all open and detected in the latest assessment."""
    for severity, count in counts.items():
        for _ in range(count):
            add_finding(admin_session, organization, asset=asset, scan=scan, severity=severity)


def test_the_rows_equal_the_open_risk_of_finding_counts(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    _add_findings(admin_session, arranged.organization, asset, scan, critical=2, high=1, medium=1, low=1, info=1)
    # Not open risk: triaged out, or not detected in the latest assessment.
    add_finding(
        admin_session, arranged.organization, asset=asset, scan=scan, severity="critical", triage_status="accepted"
    )
    add_finding(
        admin_session, arranged.organization, asset=asset, scan=scan, severity="high", triage_status="false_positive"
    )
    add_finding(
        admin_session, arranged.organization, asset=asset, scan=scan, severity="medium", triage_status="resolved"
    )
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="low", detected_in_latest=False)

    response = api.get(SEVERITY_URL)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"total", "rows", "provisional"}
    assert body["provisional"] is True
    assert [row["severity"] for row in body["rows"]] == list(SEVERITIES)
    assert all(set(row) == {"severity", "count", "share"} for row in body["rows"])
    assert body["total"] == 6
    counts = {row["severity"]: row["count"] for row in body["rows"]}
    assert counts == {"critical": 2, "high": 1, "medium": 1, "low": 1, "info": 1}
    # The same numbers as the findings page's counts endpoint, which stays the full counts endpoint (D5).
    open_risk = api.get(FINDINGS_SUMMARY_URL).json()["open_risk"]
    assert counts == open_risk
    assert body["total"] == sum(open_risk.values())


def test_the_shares_are_percentages_rounded_to_one_decimal(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    _add_findings(admin_session, arranged.organization, asset, scan, critical=3, high=12, medium=18, low=8)

    body = api.get(SEVERITY_URL).json()

    assert body["total"] == 41
    assert body["rows"] == [
        {"severity": "critical", "count": 3, "share": 7.3},
        {"severity": "high", "count": 12, "share": 29.3},
        {"severity": "medium", "count": 18, "share": 43.9},
        {"severity": "low", "count": 8, "share": 19.5},
        {"severity": "info", "count": 0, "share": 0.0},
    ]


def test_the_total_of_zero_gives_five_zero_rows(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=scan,
        severity="critical",
        triage_status="false_positive",
    )

    body = api.get(SEVERITY_URL).json()

    assert body == {
        "total": 0,
        "rows": [{"severity": severity, "count": 0, "share": 0.0} for severity in SEVERITIES],
        "provisional": True,
    }


def test_an_organization_without_findings_gets_five_zero_rows(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)

    body = api.get(SEVERITY_URL).json()

    assert body["total"] == 0
    assert [row["count"] for row in body["rows"]] == [0, 0, 0, 0, 0]
    assert [row["share"] for row in body["rows"]] == [0.0, 0.0, 0.0, 0.0, 0.0]


def test_the_findings_of_a_soft_deleted_asset_stay_in_the_distribution(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization, hostname="deleted.example.com", deleted=True)
    scan = add_scan(admin_session, arranged.organization, asset)
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="high")

    body = api.get(SEVERITY_URL).json()

    assert body["total"] == 1
    assert body["rows"][1] == {"severity": "high", "count": 1, "share": 100.0}


def test_the_distribution_ignores_a_range_and_takes_no_parameter(
    api: TestClient, admin_session: Session, settings: Settings
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="medium")

    without = api.get(SEVERITY_URL).json()
    with_range = api.get(SEVERITY_URL, params={"range": "7d"}).json()

    assert with_range == without
    assert "range" not in with_range
    operation = create_app(settings).openapi()["paths"]["/api/v1/dashboard/severity-distribution"]["get"]
    assert "parameters" not in operation
    assert "requestBody" not in operation


def test_the_distribution_needs_a_session(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)
    api.cookies.clear()

    response = api.get(SEVERITY_URL)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
