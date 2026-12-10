"""`GET /dashboard/trends`: the posture trend and the assessment history (WP8).

A point is one completed assessment in the range, with the score stored with
that assessment; the score is never recalculated. The current score beside the
points is the provisional score of `finding_counts()`. The history is one
bucket per day (`7d`) or per Monday-to-Sunday week, by creation time and
current status, zero-filled. The caps are 500 points and 260 buckets, the most
recent ones, and `truncated` says whether more exist.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import SCAN_STATUSES
from app.db.session import session_scope
from app.main import create_app
from app.modules.dashboard import service
from app.modules.dashboard.schemas import RANGE_VALUES
from app.scanner.posture import FORMULA, posture_score
from tests.dashboard.conftest import (
    SUMMARY_URL,
    TRENDS_URL,
    add_asset,
    add_finding,
    add_scan,
    add_scans,
    arrange_organization,
    parse,
)
from tests.support.factories import now

pytestmark = pytest.mark.integration

FINDINGS_SUMMARY_URL = "/api/v1/findings/summary"
BUCKET_FIELDS = ["start", "end", "queued", "running", "completed", "failed", "cancelled"]


def _buckets(body: dict[str, Any]) -> dict[date, dict[str, Any]]:
    return {date.fromisoformat(bucket["start"]): bucket for bucket in body["assessments"]["buckets"]}


def _total(bucket: dict[str, Any]) -> int:
    return sum(int(bucket[status]) for status in SCAN_STATUSES)


def _monday(value: datetime) -> datetime:
    """The Monday 00:00 UTC of the week that contains `value`."""
    midnight = value.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight - timedelta(days=midnight.weekday())


def test_one_point_per_completed_assessment_with_its_stored_score(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    base = now()
    first = add_asset(admin_session, arranged.organization, hostname="first.example.com")
    second = add_asset(admin_session, arranged.organization, hostname="second.example.com")
    older = add_scan(
        admin_session,
        arranged.organization,
        first,
        created_at=base - timedelta(days=3),
        finished_at=base - timedelta(days=3) + timedelta(minutes=5),
        score=71,
    )
    newer = add_scan(
        admin_session,
        arranged.organization,
        second,
        created_at=base - timedelta(days=1),
        finished_at=base - timedelta(days=1) + timedelta(minutes=5),
        score=37,
    )
    # The current score is computed from the findings and differs from both stored scores.
    add_finding(admin_session, arranged.organization, asset=first, scan=newer, severity="critical")

    response = api.get(TRENDS_URL)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"range", "from", "to", "posture", "assessments"}
    assert body["range"] == "30d"
    assert parse(body["to"]) - parse(body["from"]) == timedelta(days=30)
    posture = body["posture"]
    assert set(posture) == {"current", "points", "truncated"}
    assert posture["truncated"] is False
    # Oldest first, each with the score the assessment stored.
    assert [{**point, "finished_at": parse(point["finished_at"])} for point in posture["points"]] == [
        {
            "scan_id": str(older.id),
            "finished_at": older.finished_at,
            "asset_id": str(first.id),
            "asset_hostname": "first.example.com",
            "asset_deleted": False,
            "score": 71,
        },
        {
            "scan_id": str(newer.id),
            "finished_at": newer.finished_at,
            "asset_id": str(second.id),
            "asset_hostname": "second.example.com",
            "asset_deleted": False,
            "score": 37,
        },
    ]
    assert posture["current"] == {"score": 75, "provisional": True, "formula": FORMULA}


def test_only_completed_assessments_with_a_numeric_score_in_the_range_are_points(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    kept = add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=1), score=55)
    add_scan(admin_session, arranged.organization, asset, status="running", created_at=base - timedelta(hours=2))
    add_scan(admin_session, arranged.organization, asset, status="queued", created_at=base - timedelta(hours=1))
    add_scan(admin_session, arranged.organization, asset, status="failed", created_at=base - timedelta(days=2))
    add_scan(
        admin_session,
        arranged.organization,
        asset,
        status="failed",
        created_at=base - timedelta(days=2),
        summary={"posture_score": 50},
    )
    add_scan(admin_session, arranged.organization, asset, status="cancelled", created_at=base - timedelta(days=2))
    add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=2))  # no summary
    add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=2), summary={})
    add_scan(
        admin_session,
        arranged.organization,
        asset,
        created_at=base - timedelta(days=2),
        summary={"posture_score": None},
    )
    add_scan(
        admin_session,
        arranged.organization,
        asset,
        created_at=base - timedelta(days=2),
        summary={"posture_score": "high"},
    )
    add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=40), score=90)

    body = api.get(TRENDS_URL).json()

    assert [point["scan_id"] for point in body["posture"]["points"]] == [str(kept.id)]
    assert body["posture"]["points"][0]["score"] == 55
    assert body["posture"]["truncated"] is False


def test_the_current_score_comes_from_finding_counts_and_a_stored_point_never_changes(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, score=37)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="critical")
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="low")

    before = api.get(TRENDS_URL).json()["posture"]
    assert before["current"] == {
        "score": posture_score({"critical": 1, "low": 1}),
        "provisional": True,
        "formula": FORMULA,
    }
    assert before["current"]["score"] == 74
    assert before["points"][0]["score"] == 37

    # A triage changes the current score and leaves the stored point alone.
    finding.triage_status = "false_positive"
    admin_session.commit()
    after = api.get(TRENDS_URL).json()["posture"]
    assert after["current"]["score"] == 99
    assert after["points"][0]["score"] == 37
    # The current score is the score of `GET /findings/summary`, not a second computation.
    assert after["current"]["score"] == api.get(FINDINGS_SUMMARY_URL).json()["posture_score"]


@pytest.mark.parametrize(
    ("range_value", "bucket"),
    [("7d", "day"), ("30d", "week"), ("90d", "week"), ("all", "week")],
)
def test_the_bucket_size_per_range(api: TestClient, admin_session: Session, range_value: str, bucket: str) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    add_scan(admin_session, arranged.organization, asset, score=50)

    body = api.get(TRENDS_URL, params={"range": range_value}).json()

    assert body["range"] == range_value
    assert body["assessments"]["bucket"] == bucket
    assert body["assessments"]["truncated"] is False


def test_every_day_of_seven_days_is_present_and_zero_filled(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    rows = [
        (base - timedelta(days=1), "completed"),
        (base - timedelta(days=1, hours=1), "failed"),
        (base - timedelta(days=3), "running"),
        (base - timedelta(days=40), "completed"),  # outside the range
    ]
    for moment, status in rows:
        add_scan(admin_session, arranged.organization, asset, status=status, created_at=moment)

    body = api.get(TRENDS_URL, params={"range": "7d"}).json()

    start = parse(body["from"]).date()
    buckets = body["assessments"]["buckets"]
    assert [bucket["start"] for bucket in buckets] == [
        (start + timedelta(days=index)).isoformat() for index in range(8)
    ]
    assert [bucket["end"] for bucket in buckets] == [
        (start + timedelta(days=index + 1)).isoformat() for index in range(8)
    ]
    expected: dict[tuple[date, str], int] = {}
    for moment, status in rows[:3]:
        expected[(moment.date(), status)] = expected.get((moment.date(), status), 0) + 1
    for bucket in buckets:
        assert list(bucket) == BUCKET_FIELDS
        day = date.fromisoformat(bucket["start"])
        for status in SCAN_STATUSES:
            assert bucket[status] == expected.get((day, status), 0), (day, status)
    # The buckets sum to the number of assessments in the range.
    assert sum(_total(bucket) for bucket in buckets) == 3
    assert (
        sum(_total(bucket) for bucket in buckets)
        == api.get(SUMMARY_URL, params={"range": "7d"}).json()["assessments"]["in_range"]
    )


def test_every_week_of_the_range_is_present_zero_filled_and_monday_to_sunday(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    add_scan(admin_session, arranged.organization, asset, created_at=base - timedelta(days=2), score=50)

    body = api.get(TRENDS_URL).json()

    buckets = body["assessments"]["buckets"]
    starts = [date.fromisoformat(bucket["start"]) for bucket in buckets]
    assert starts[0] == _monday(parse(body["from"])).date()
    assert starts[-1] == _monday(parse(body["to"])).date()
    assert starts == [starts[0] + timedelta(days=7 * index) for index in range(len(starts))]
    assert all(start.weekday() == 0 for start in starts)
    assert [bucket["end"] for bucket in buckets] == [(start + timedelta(days=7)).isoformat() for start in starts]
    assert all(list(bucket) == BUCKET_FIELDS for bucket in buckets)
    # Every status is present in every bucket, zero-filled.
    assert all(set(bucket) == set(BUCKET_FIELDS) for bucket in buckets)
    assert sum(_total(bucket) for bucket in buckets) == 1
    by_start = _buckets(body)
    assert (
        by_start[(base - timedelta(days=2)).date() - timedelta(days=(base - timedelta(days=2)).weekday())]["completed"]
        == 1
    )


def test_a_bucket_counts_assessments_by_creation_time_and_current_status(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    # The week whose Monday is at least an hour in the past, so every timestamp below is in the past.
    monday = _monday(base)
    if base < monday + timedelta(hours=1):
        monday -= timedelta(days=7)
    previous = monday - timedelta(days=7)
    # Sunday 23:30 UTC belongs to the week that starts on the previous Monday.
    add_scan(
        admin_session, arranged.organization, asset, created_at=previous - timedelta(minutes=30), status="completed"
    )
    add_scan(admin_session, arranged.organization, asset, created_at=previous, status="failed")
    # Sunday 23:59 UTC of the same week; it finished on the Monday after.
    add_scan(
        admin_session,
        arranged.organization,
        asset,
        status="completed",
        created_at=previous + timedelta(days=6, hours=23, minutes=59),
        started_at=previous + timedelta(days=6, hours=23, minutes=59),
        finished_at=monday + timedelta(minutes=30),
        score=50,
    )
    add_scan(admin_session, arranged.organization, asset, created_at=monday, status="cancelled")

    body = api.get(TRENDS_URL).json()

    by_start = _buckets(body)
    assert by_start[previous.date()] == {
        "start": previous.date().isoformat(),
        "end": monday.date().isoformat(),
        "queued": 0,
        "running": 0,
        "completed": 1,
        "failed": 1,
        "cancelled": 0,
    }
    assert by_start[(previous - timedelta(days=7)).date()]["completed"] == 1
    assert by_start[monday.date()]["cancelled"] == 1
    assert sum(_total(bucket) for bucket in body["assessments"]["buckets"]) == 4
    # The only point is placed at `finished_at`, in the week it finished in, not at its creation time.
    assert len(body["posture"]["points"]) == 1
    assert parse(body["posture"]["points"][0]["finished_at"]) == monday + timedelta(minutes=30)


def test_the_points_are_capped_at_five_hundred_and_truncated_says_so(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    base = now()
    scans = add_scans(
        admin_session, arranged.organization, asset, count=501, created_at=base - timedelta(days=1), score=42
    )

    body = api.get(TRENDS_URL).json()

    points = body["posture"]["points"]
    assert len(points) == 500
    assert body["posture"]["truncated"] is True
    # The most recent 500, oldest first; the oldest of the 501 is left out.
    assert [point["scan_id"] for point in points] == [str(scan.id) for scan in scans[1:]]
    assert [parse(point["finished_at"]) for point in points] == [scan.finished_at for scan in scans[1:]]
    assert {point["score"] for point in points} == {42}


def test_exactly_five_hundred_points_are_not_truncated(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scans = add_scans(
        admin_session, arranged.organization, asset, count=500, created_at=now() - timedelta(days=1), score=42
    )

    body = api.get(TRENDS_URL).json()

    assert len(body["posture"]["points"]) == 500
    assert body["posture"]["truncated"] is False
    assert body["posture"]["points"][0]["scan_id"] == str(scans[0].id)


def test_the_buckets_are_capped_at_two_hundred_sixty_and_truncated_says_so(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    monday = _monday(now())
    # 261 weeks: the oldest bucket is left out.
    add_scan(admin_session, arranged.organization, asset, created_at=monday - timedelta(weeks=260) + timedelta(days=1))

    body = api.get(TRENDS_URL, params={"range": "all"}).json()

    buckets = body["assessments"]["buckets"]
    assert body["assessments"]["truncated"] is True
    assert len(buckets) == 260
    assert buckets[0]["start"] == (monday - timedelta(weeks=259)).date().isoformat()
    assert buckets[-1]["start"] == monday.date().isoformat()
    # The assessment of the dropped bucket is not counted anywhere.
    assert sum(_total(bucket) for bucket in buckets) == 0


def test_exactly_two_hundred_sixty_buckets_are_not_truncated(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    monday = _monday(now())
    add_scan(admin_session, arranged.organization, asset, created_at=monday - timedelta(weeks=259) + timedelta(days=1))

    body = api.get(TRENDS_URL, params={"range": "all"}).json()

    buckets = body["assessments"]["buckets"]
    assert body["assessments"]["truncated"] is False
    assert len(buckets) == 260
    assert buckets[0]["start"] == (monday - timedelta(weeks=259)).date().isoformat()
    assert buckets[0]["completed"] == 1


def test_an_organization_without_an_assessment_gets_no_point_and_zero_buckets(
    api: TestClient, admin_session: Session
) -> None:
    arrange_organization(api, admin_session)

    body = api.get(TRENDS_URL).json()

    assert body["posture"]["points"] == []
    assert body["posture"]["truncated"] is False
    assert body["posture"]["current"] == {"score": 100, "provisional": True, "formula": FORMULA}
    assert body["assessments"]["truncated"] is False
    assert body["assessments"]["buckets"]
    assert all(_total(bucket) == 0 for bucket in body["assessments"]["buckets"])


def test_the_assessments_of_a_soft_deleted_asset_stay_in_the_trend(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    base = now()
    kept = add_asset(admin_session, arranged.organization, hostname="kept.example.com")
    deleted = add_asset(admin_session, arranged.organization, hostname="deleted.example.com", deleted=True)
    add_scan(admin_session, arranged.organization, kept, created_at=base - timedelta(days=2), score=70)
    add_scan(admin_session, arranged.organization, deleted, created_at=base - timedelta(days=1), score=60)

    body = api.get(TRENDS_URL).json()

    assert [(point["asset_hostname"], point["asset_deleted"]) for point in body["posture"]["points"]] == [
        ("kept.example.com", False),
        ("deleted.example.com", True),
    ]
    assert sum(_total(bucket) for bucket in body["assessments"]["buckets"]) == 2


def test_the_trends_need_a_session(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)
    api.cookies.clear()

    response = api.get(TRENDS_URL)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_another_range_value_is_refused(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)

    response = api.get(TRENDS_URL, params={"range": "1d"})

    assert response.status_code == 422
    assert response.json()["error"]["details"]["errors"][0]["location"] == ["query", "range"]


def test_the_openapi_document_states_the_range_and_the_window(settings: Settings) -> None:
    document = create_app(settings).openapi()
    operation = document["paths"]["/api/v1/dashboard/trends"]["get"]
    parameters = {parameter["name"]: parameter for parameter in operation["parameters"]}
    assert set(parameters) == {"range"}
    assert parameters["range"]["schema"]["enum"] == list(RANGE_VALUES)
    schema = document["components"]["schemas"]["DashboardTrendsOut"]
    assert "from" in schema["properties"] and "from_" not in schema["properties"]
    assert set(schema["required"]) == set(schema["properties"])


def test_the_boundaries_are_utc_and_inclusive(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    organization_id = arranged.organization.id
    asset = add_asset(admin_session, arranged.organization)
    moment = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    at_from = add_scan(admin_session, arranged.organization, asset, created_at=moment - timedelta(days=7), score=60)
    add_scan(
        admin_session, arranged.organization, asset, created_at=moment - timedelta(days=7, microseconds=1), score=50
    )
    add_scan(admin_session, arranged.organization, asset, created_at=moment + timedelta(microseconds=1), score=40)

    with session_scope(organization_id) as session:  # the application role
        trends = service.trends(session, organization_id=organization_id, range_value="7d", now=moment)

    assert trends.from_ == moment - timedelta(days=7)
    assert trends.to == moment
    assert [point.scan_id for point in trends.posture.points] == [at_from.id]
    assert trends.assessments.bucket == "day"
    assert trends.assessments.buckets[0].start == (moment - timedelta(days=7)).date()
    # Exactly at `from` counts; one microsecond earlier and one microsecond after `to` do not.
    assert trends.assessments.buckets[0].completed == 1
    assert sum(_total(bucket.model_dump()) for bucket in trends.assessments.buckets) == 1


def test_the_buckets_are_utc_whatever_the_session_time_zone_is(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    organization_id = arranged.organization.id
    asset = add_asset(admin_session, arranged.organization)
    monday = datetime(2026, 12, 7, tzinfo=UTC)
    assert monday.weekday() == 0
    # Sunday 23:30 UTC is already Monday 04:30 in Karachi.
    sunday_late = monday - timedelta(minutes=30)
    add_scan(admin_session, arranged.organization, asset, created_at=sunday_late, score=50)
    moment = monday + timedelta(days=2, hours=12)

    with session_scope(organization_id) as session:  # the application role
        # Transaction-local, so the pooled connection is left as it was found.
        session.execute(text("SET LOCAL TIME ZONE 'Asia/Karachi'"))
        trends = service.trends(session, organization_id=organization_id, range_value="30d", now=moment)

    by_start = {bucket.start: bucket for bucket in trends.assessments.buckets}
    assert by_start[(monday - timedelta(days=7)).date()].completed == 1
    assert by_start[monday.date()].completed == 0
    assert sum(_total(bucket.model_dump()) for bucket in trends.assessments.buckets) == 1


def test_an_organization_sees_only_its_own_points(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    first = arrange_organization(api, admin_session, organization_name="Organization A")
    first_asset = add_asset(admin_session, first.organization, hostname="a.example.com")
    first_scan = add_scan(admin_session, first.organization, first_asset, score=10)

    other = make_client()
    second = arrange_organization(other, admin_session, organization_name="Organization B")
    second_asset = add_asset(admin_session, second.organization, hostname="b.example.com")
    second_scan = add_scan(admin_session, second.organization, second_asset, score=90)

    points_a = api.get(TRENDS_URL).json()["posture"]["points"]
    points_b = other.get(TRENDS_URL).json()["posture"]["points"]

    assert [point["scan_id"] for point in points_a] == [str(first_scan.id)]
    assert [point["scan_id"] for point in points_b] == [str(second_scan.id)]
    assert "b.example.com" not in api.get(TRENDS_URL).text
    assert "a.example.com" not in other.get(TRENDS_URL).text


def test_the_history_of_an_organization_without_assessments_in_range_is_zero(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    add_scan(admin_session, arranged.organization, asset, created_at=now() - timedelta(days=200), score=50)

    body = api.get(TRENDS_URL, params={"range": "30d"}).json()

    assert body["posture"]["points"] == []
    assert sum(_total(bucket) for bucket in body["assessments"]["buckets"]) == 0
    assert all(bucket["completed"] == 0 for bucket in body["assessments"]["buckets"])
