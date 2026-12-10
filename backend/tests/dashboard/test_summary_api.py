"""`GET /dashboard/summary`: the cards and the recent activity (WP8).

The numbers are the counts of the organization's own rows. `findings.confirmed`
is the single count of decision D4. `assessments.by_status` is always present
and zero-filled, so the page can decide whether to poll (D14). The activity is
assessments and finding events, newest first, without a note and without an
actor (D6). An organization without data gets zeros and an empty list (D12).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import SCAN_STATUSES, SEVERITIES
from app.db.session import session_scope
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.dashboard import service
from app.modules.dashboard.schemas import (
    ASSET_VERIFICATION_VALUES,
    RANGE_VALUES,
    SCAN_STATUS_VALUES,
    SEVERITY_VALUES,
)
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan
from app.scanner.posture import FORMULA, posture_score
from tests.dashboard.conftest import (
    SUMMARY_URL,
    add_asset,
    add_finding,
    add_finding_event,
    add_scan,
    arrange_organization,
    parse,
)
from tests.support.factories import now

pytestmark = pytest.mark.integration

ZERO_STATUSES = dict.fromkeys(SCAN_STATUSES, 0)
ACTIVITY_FIELDS = {
    "kind",
    "at",
    "scan_id",
    "asset_id",
    "asset_hostname",
    "asset_deleted",
    "finding_id",
    "finding_title",
    "severity",
    "previous_status",
    "new_status",
}


def _finding(
    admin_session: Session,
    organization: Organization,
    asset: Asset,
    scan: Scan,
    *,
    severity: str,
    triage_status: str = "open",
    evidence_status: str = "evidence_confirmed",
    detected: bool = True,
) -> Finding:
    return add_finding(
        admin_session,
        organization,
        asset=asset,
        scan=scan,
        severity=severity,
        triage_status=triage_status,
        evidence_status=evidence_status,
        detected_in_latest=detected,
    )


def test_the_cards_equal_the_counts_of_the_organizations_rows(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    organization = arranged.organization
    base = now()
    first = add_asset(admin_session, organization, hostname="first.example.com")
    add_asset(admin_session, organization, hostname="second.example.com")
    add_asset(admin_session, organization, hostname="pending.example.com", verification_status="pending_verification")
    add_asset(admin_session, organization, hostname="revoked.example.com", verification_status="revoked")
    add_asset(admin_session, organization, hostname="deleted.example.com", deleted=True)

    latest = add_scan(admin_session, organization, first, created_at=base - timedelta(days=1), score=71)
    add_scan(admin_session, organization, first, created_at=base - timedelta(days=2), score=64)
    add_scan(admin_session, organization, first, status="failed", created_at=base - timedelta(days=3))
    add_scan(admin_session, organization, first, status="running", created_at=base - timedelta(minutes=5))
    add_scan(admin_session, organization, first, status="queued", created_at=base - timedelta(minutes=1))
    add_scan(admin_session, organization, first, status="cancelled", created_at=base - timedelta(days=4))
    add_scan(admin_session, organization, first, created_at=base - timedelta(days=100), score=90)

    _finding(admin_session, organization, first, latest, severity="critical")
    _finding(admin_session, organization, first, latest, severity="critical", triage_status="in_progress")
    _finding(admin_session, organization, first, latest, severity="high", evidence_status="version_indicator")
    _finding(admin_session, organization, first, latest, severity="medium", triage_status="accepted")
    _finding(admin_session, organization, first, latest, severity="low", detected=False)
    _finding(admin_session, organization, first, latest, severity="info", evidence_status="informational")

    response = api.get(SUMMARY_URL)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {
        "range",
        "from",
        "to",
        "generated_at",
        "has_assessments",
        "assets",
        "assessments",
        "findings",
        "recent_activity",
    }
    assert body["range"] == "30d"  # the default
    assert parse(body["to"]) - parse(body["from"]) == timedelta(days=30)
    assert parse(body["generated_at"]) == parse(body["to"])
    assert parse(body["to"]) >= base
    assert body["has_assessments"] is True
    # The soft-deleted asset is not counted.
    assert body["assets"] == {"total": 4, "verified": 2, "pending_verification": 1, "revoked": 1}
    assert body["assessments"]["total"] == 7
    assert body["assessments"]["in_range"] == 6  # the assessment of 100 days ago is outside 30 days
    assert body["assessments"]["by_status"] == {
        **ZERO_STATUSES,
        "completed": 3,
        "failed": 1,
        "running": 1,
        "queued": 1,
        "cancelled": 1,
    }
    assert list(body["assessments"]["by_status"]) == list(SCAN_STATUSES)
    assert body["findings"] == {
        "confirmed": 2,
        "critical_risks": 2,
        "open_risk_total": 4,
        "posture_score": posture_score({"critical": 2, "high": 1, "info": 1}),
        "provisional": True,
        "formula": FORMULA,
    }
    assert body["findings"]["posture_score"] == 40
    assert len(body["recent_activity"]) == 7


def test_confirmed_counts_only_open_and_in_progress_confirmed_findings_of_the_latest_assessment(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    counted = 0
    for evidence_status in ("evidence_confirmed", "version_indicator", "informational"):
        for triage_status in ("open", "in_progress", "accepted", "false_positive", "resolved"):
            for detected in (True, False):
                _finding(
                    admin_session,
                    arranged.organization,
                    asset,
                    scan,
                    severity="medium",
                    triage_status=triage_status,
                    evidence_status=evidence_status,
                    detected=detected,
                )
                if evidence_status == "evidence_confirmed" and triage_status in {"open", "in_progress"} and detected:
                    counted += 1
    assert counted == 2

    body = api.get(SUMMARY_URL).json()

    # One number: no variant without the triage filter is returned.
    assert body["findings"]["confirmed"] == 2
    assert "confirmed_total" not in body["findings"]
    # Open risk is wider: every `open` and `in_progress` finding detected in the latest assessment.
    assert body["findings"]["open_risk_total"] == 6


def test_by_status_is_always_present_and_zero_filled_so_the_page_can_decide_whether_to_poll(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    add_scan(admin_session, arranged.organization, asset, status="running")
    add_scan(admin_session, arranged.organization, asset, status="queued")

    body = api.get(SUMMARY_URL).json()

    assert list(body["assessments"]["by_status"]) == list(SCAN_STATUSES)
    assert body["assessments"]["by_status"] == {**ZERO_STATUSES, "running": 1, "queued": 1}
    # A queued assessment that has not started does not make the page poll (D14).
    assert body["assessments"]["by_status"]["running"] == 1
    assert body["has_assessments"] is True


def test_an_organization_without_data_gets_zeros_and_an_empty_activity_list(
    api: TestClient, admin_session: Session
) -> None:
    arrange_organization(api, admin_session)

    body = api.get(SUMMARY_URL).json()

    assert body["has_assessments"] is False
    assert body["assets"] == {"total": 0, "verified": 0, "pending_verification": 0, "revoked": 0}
    assert body["assessments"] == {"total": 0, "in_range": 0, "by_status": ZERO_STATUSES}
    assert body["findings"] == {
        "confirmed": 0,
        "critical_risks": 0,
        "open_risk_total": 0,
        "posture_score": 100,
        "provisional": True,
        "formula": FORMULA,
    }
    assert body["recent_activity"] == []


def test_assets_and_findings_without_an_assessment_are_still_current_state_numbers(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    add_asset(admin_session, arranged.organization, hostname="only.example.com")

    body = api.get(SUMMARY_URL).json()

    assert body["has_assessments"] is False
    assert body["assets"]["total"] == 1
    assert body["assessments"]["total"] == 0


@pytest.mark.parametrize(
    ("range_value", "days", "ages"),
    [
        ("7d", 7, (1, 6, 8, 29, 31, 89, 91)),
        ("30d", 30, (1, 6, 8, 29, 31, 89, 91)),
        ("90d", 90, (1, 6, 8, 29, 31, 89, 91)),
    ],
)
def test_the_range_counts_the_assessments_created_inside_it(
    api: TestClient,
    admin_session: Session,
    range_value: str,
    days: int,
    ages: tuple[int, ...],
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    for age in ages:
        add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=age), score=50)

    before = api.get(SUMMARY_URL).json()
    body = api.get(SUMMARY_URL, params={"range": range_value}).json()

    assert body["range"] == range_value
    assert parse(body["to"]) - parse(body["from"]) == timedelta(days=days)
    assert body["assessments"]["in_range"] == sum(1 for age in ages if age < days)
    # Every current-state number ignores the range.
    assert body["assets"] == before["assets"]
    assert body["findings"] == before["findings"]
    assert body["recent_activity"] == before["recent_activity"]
    assert body["assessments"]["total"] == before["assessments"]["total"] == len(ages)
    assert body["assessments"]["by_status"] == before["assessments"]["by_status"]


def test_all_starts_at_the_oldest_assessment_or_thirty_days_back(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    oldest = add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=400), score=90)
    add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=10), score=70)

    body = api.get(SUMMARY_URL, params={"range": "all"}).json()

    assert body["range"] == "all"
    assert parse(body["from"]) == oldest.created_at
    assert body["assessments"]["in_range"] == 2

    empty_client = make_client()
    arrange_organization(empty_client, admin_session, organization_name="Without Assessments")
    empty = empty_client.get(SUMMARY_URL, params={"range": "all"}).json()
    assert parse(empty["to"]) - parse(empty["from"]) == timedelta(days=30)
    assert empty["assessments"]["in_range"] == 0


@pytest.mark.parametrize("value", ["", "1d", "30D", "30", " all", "yesterday", "7d,30d"])
def test_another_range_value_is_refused(api: TestClient, admin_session: Session, value: str) -> None:
    arrange_organization(api, admin_session)

    response = api.get(SUMMARY_URL, params={"range": value})

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"]["errors"][0]["location"] == ["query", "range"]


def test_the_activity_is_newest_first_and_limited_to_ten(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    scans = [
        add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(hours=hour), score=50)
        for hour in range(1, 8)
    ]
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scans[0])
    for minute in range(1, 8):
        add_finding_event(admin_session, finding, created_at=base - timedelta(minutes=minute))

    items = api.get(SUMMARY_URL).json()["recent_activity"]

    assert len(items) == 10
    expected = [base - timedelta(minutes=minute) for minute in range(1, 8)]
    expected += [base - timedelta(hours=hour) for hour in (1, 2, 3)]
    assert [parse(item["at"]) for item in items] == expected
    assert [item["kind"] for item in items] == ["finding_triaged"] * 7 + ["assessment_completed"] * 3
    assert [item["scan_id"] for item in items[7:]] == [str(scans[0].id), str(scans[1].id), str(scans[2].id)]
    assert {item["finding_id"] for item in items[:7]} == {str(finding.id)}


def test_an_assessment_appears_once_at_its_latest_state(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    completed = add_scan(
        admin_session,
        arranged.organization,
        asset,
        status="completed",
        created_at=base - timedelta(hours=6),
        started_at=base - timedelta(hours=5),
        finished_at=base - timedelta(hours=1),
        score=80,
    )
    running = add_scan(
        admin_session,
        arranged.organization,
        asset,
        status="running",
        created_at=base - timedelta(hours=6),
        started_at=base - timedelta(hours=2),
    )
    queued = add_scan(
        admin_session, arranged.organization, asset, status="queued", created_at=base - timedelta(hours=3)
    )
    failed = add_scan(
        admin_session,
        arranged.organization,
        asset,
        status="failed",
        created_at=base - timedelta(hours=7),
        started_at=base - timedelta(hours=6),
        finished_at=base - timedelta(hours=4),
    )
    cancelled = add_scan(
        admin_session,
        arranged.organization,
        asset,
        status="cancelled",
        created_at=base - timedelta(hours=8),
        started_at=base - timedelta(hours=7),
        finished_at=base - timedelta(hours=5),
    )

    items = api.get(SUMMARY_URL).json()["recent_activity"]

    assert [(item["kind"], parse(item["at"]), item["scan_id"]) for item in items] == [
        ("assessment_completed", base - timedelta(hours=1), str(completed.id)),
        ("assessment_started", base - timedelta(hours=2), str(running.id)),
        ("assessment_requested", base - timedelta(hours=3), str(queued.id)),
        ("assessment_failed", base - timedelta(hours=4), str(failed.id)),
        ("assessment_cancelled", base - timedelta(hours=5), str(cancelled.id)),
    ]
    assert all(item["finding_id"] is None and item["finding_title"] is None for item in items)
    assert all(item["severity"] is None and item["previous_status"] is None for item in items)
    assert all(item["new_status"] is None for item in items)


def test_a_finding_event_carries_its_finding_and_no_scan(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization, hostname="events.example.com")
    base = now()
    scan = add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(hours=2), score=70)
    finding = add_finding(
        admin_session, arranged.organization, asset=asset, scan=scan, severity="high", rule_id="TLS-001"
    )
    add_finding_event(
        admin_session,
        finding,
        event_type="triage_changed",
        previous_status="open",
        new_status="in_progress",
        created_at=base - timedelta(minutes=30),
    )
    add_finding_event(
        admin_session,
        finding,
        event_type="evidence_changed",
        previous_status="false_positive",
        new_status="open",
        created_at=base - timedelta(minutes=10),
    )
    # An event of a type the dashboard does not know is not activity.
    add_finding_event(admin_session, finding, event_type="something_else", created_at=base - timedelta(minutes=1))

    items = api.get(SUMMARY_URL).json()["recent_activity"]

    assert len(items) == 3
    assert parse(items[0]["at"]) == base - timedelta(minutes=10)
    assert items[0] == {
        "kind": "finding_evidence_changed",
        "at": items[0]["at"],
        "scan_id": None,
        "asset_id": str(asset.id),
        "asset_hostname": "events.example.com",
        "asset_deleted": False,
        "finding_id": str(finding.id),
        "finding_title": "TLS-001 test finding",
        "severity": "high",
        "previous_status": "false_positive",
        "new_status": "open",
    }
    assert items[1]["kind"] == "finding_triaged"
    assert items[1]["previous_status"] == "open"
    assert items[1]["new_status"] == "in_progress"
    assert items[1]["scan_id"] is None
    assert items[2]["kind"] == "assessment_completed"
    assert items[2]["scan_id"] == str(scan.id)
    assert items[2]["finding_id"] is None


def test_no_note_and_no_actor_reach_the_response(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    user = arranged.body["user"]
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    finding = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=scan,
        triage_status="in_progress",
        triage_note="A private triage note.",
        triaged_by_user_id=arranged.user_id,
        evidence={"marker": "evidence-marker"},
    )
    add_finding_event(admin_session, finding, note="A private event note.", actor_user_id=arranged.user_id)

    response = api.get(SUMMARY_URL)

    assert response.status_code == 200
    for secret in ("A private triage note.", "A private event note.", user["id"], user["email"], user["full_name"]):
        assert secret not in response.text
    assert "evidence-marker" not in response.text
    assert '"evidence":' not in response.text
    assert '"note"' not in response.text
    assert '"actor' not in response.text
    items = response.json()["recent_activity"]
    assert len(items) == 2
    for item in items:
        assert set(item) == ACTIVITY_FIELDS


def test_soft_deleted_assets_are_excluded_from_the_asset_counts_and_their_rows_stay(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    base = now()
    kept = add_asset(admin_session, arranged.organization, hostname="kept.example.com")
    deleted = add_asset(admin_session, arranged.organization, hostname="deleted.example.com", deleted=True)
    kept_scan = add_scan(admin_session, arranged.organization, kept, created_at=base - timedelta(days=1), score=70)
    deleted_scan = add_scan(
        admin_session, arranged.organization, deleted, created_at=base - timedelta(hours=1), score=60
    )
    add_finding(admin_session, arranged.organization, asset=kept, scan=kept_scan, severity="high")
    deleted_finding = add_finding(
        admin_session, arranged.organization, asset=deleted, scan=deleted_scan, severity="critical"
    )
    add_finding_event(admin_session, deleted_finding, created_at=base - timedelta(minutes=1))

    body = api.get(SUMMARY_URL).json()

    assert body["assets"] == {"total": 1, "verified": 1, "pending_verification": 0, "revoked": 0}
    # Their assessments and their findings stay.
    assert body["assessments"]["total"] == 2
    assert body["findings"]["confirmed"] == 2
    assert body["findings"]["critical_risks"] == 1
    assert body["findings"]["open_risk_total"] == 2
    items = {item["asset_hostname"]: item for item in body["recent_activity"]}
    assert items["deleted.example.com"]["asset_deleted"] is True
    assert items["kept.example.com"]["asset_deleted"] is False
    # The finding event of the deleted asset's finding is the newest item and says the asset is gone.
    assert body["recent_activity"][0]["kind"] == "finding_triaged"
    assert body["recent_activity"][0]["asset_hostname"] == "deleted.example.com"
    assert body["recent_activity"][0]["asset_deleted"] is True


def test_the_summary_needs_a_session(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)
    api.cookies.clear()

    response = api.get(SUMMARY_URL)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_the_literals_match_the_constants_and_the_openapi_document(settings: Settings) -> None:
    assert RANGE_VALUES == ("7d", "30d", "90d", "all")
    assert set(service.RANGE_DAYS) == {"7d", "30d", "90d"}
    assert SCAN_STATUS_VALUES == SCAN_STATUSES
    assert SEVERITY_VALUES == SEVERITIES
    assert ASSET_VERIFICATION_VALUES == ("verified", "pending_verification", "revoked")

    document = create_app(settings).openapi()
    operation = document["paths"]["/api/v1/dashboard/summary"]["get"]
    parameters = {parameter["name"]: parameter for parameter in operation["parameters"]}
    assert set(parameters) == {"range"}
    assert parameters["range"]["in"] == "query"
    assert parameters["range"]["required"] is False
    assert parameters["range"]["schema"]["enum"] == list(RANGE_VALUES)
    assert parameters["range"]["schema"]["default"] == "30d"
    schema = document["components"]["schemas"]["DashboardSummaryOut"]
    assert "from" in schema["properties"] and "from_" not in schema["properties"]
    assert set(schema["required"]) == set(schema["properties"])
    activity = document["components"]["schemas"]["ActivityItem"]
    assert set(activity["properties"]) == ACTIVITY_FIELDS


def test_the_window_is_resolved_from_the_given_moment(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    organization_id = arranged.organization.id
    asset = add_asset(admin_session, arranged.organization)
    moment = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)

    with session_scope(organization_id) as session:  # the application role
        for range_value, days in (("7d", 7), ("30d", 30), ("90d", 90)):
            assert service.resolve_window(
                session, organization_id=organization_id, range_value=range_value, now=moment
            ) == (moment - timedelta(days=days), moment)
        # No assessment yet: `all` falls back to thirty days.
        assert service.resolve_window(session, organization_id=organization_id, range_value="all", now=moment) == (
            moment - timedelta(days=30),
            moment,
        )
        # A moment in another time zone is the same instant.
        elsewhere = moment.astimezone(timezone(timedelta(hours=5)))
        assert service.resolve_window(session, organization_id=organization_id, range_value="7d", now=elsewhere) == (
            moment - timedelta(days=7),
            moment,
        )

    oldest = add_scan(admin_session, arranged.organization, asset, created_at=moment - timedelta(days=100), score=90)
    add_scan(admin_session, arranged.organization, asset, created_at=moment - timedelta(days=7), score=80)
    add_scan(
        admin_session, arranged.organization, asset, created_at=moment - timedelta(days=7, microseconds=1), score=70
    )
    add_scan(admin_session, arranged.organization, asset, created_at=moment + timedelta(microseconds=1), score=60)

    with session_scope(organization_id) as session:
        window = service.resolve_window(session, organization_id=organization_id, range_value="all", now=moment)
        assert window == (oldest.created_at, moment)
        # The boundaries are inclusive: created exactly at `from` counts, one microsecond earlier does not.
        summary = service.summary(session, organization_id=organization_id, range_value="7d", now=moment)
        assert summary.assessments.in_range == 1
        assert summary.assessments.total == 4
        assert summary.generated_at == moment
        assert summary.to == moment
        assert summary.from_ == moment - timedelta(days=7)


def test_the_summary_does_not_expose_another_organizations_rows(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    """A first look at tenant isolation; `test_cross_tenant.py` covers it in full."""
    first = arrange_organization(api, admin_session, organization_name="Organization A")
    first_asset = add_asset(admin_session, first.organization, hostname="a.example.com")
    first_scan = add_scan(admin_session, first.organization, first_asset, score=10)
    add_finding(admin_session, first.organization, asset=first_asset, scan=first_scan, severity="critical")

    other = make_client()
    second = arrange_organization(other, admin_session, organization_name="Organization B")
    second_asset = add_asset(admin_session, second.organization, hostname="b.example.com")
    second_scan = add_scan(admin_session, second.organization, second_asset, score=90)
    add_finding(admin_session, second.organization, asset=second_asset, scan=second_scan, severity="low")

    body_a = api.get(SUMMARY_URL).json()
    body_b = other.get(SUMMARY_URL).json()

    assert body_a["assets"]["total"] == body_b["assets"]["total"] == 1
    assert body_a["findings"]["critical_risks"] == 1
    assert body_b["findings"]["critical_risks"] == 0
    assert "b.example.com" not in api.get(SUMMARY_URL).text
    assert "a.example.com" not in other.get(SUMMARY_URL).text
    assert [item["asset_hostname"] for item in body_a["recent_activity"]] == ["a.example.com"]
    assert [item["asset_hostname"] for item in body_b["recent_activity"]] == ["b.example.com"]
