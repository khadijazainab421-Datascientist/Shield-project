"""The reports API: request, list, read, download (WP9, plan Sections 5.3 and 5.5).

The API never builds a PDF: it creates a row and publishes a task. Every test
goes through the real application; only the broker (a recorder) and the storage
(a directory of the test's own) are replaced.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import (
    REPORT_ERROR_ENQUEUE_FAILED,
    REPORT_ERROR_FILE_MISSING,
    REPORT_ERROR_INTEGRITY,
    REPORT_ERROR_WORKER_LOST,
)
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.audit.models import AuditLog
from app.modules.reports import service
from app.modules.reports.models import Report
from app.modules.reports.router import get_report_storage
from app.modules.reports.storage import LocalReportStorage, report_key
from app.modules.scans.models import Scan
from tests.reports.conftest import (
    REPORTS_URL,
    STORED_BYTES,
    Arranged,
    RecordingReportDispatcher,
    add_asset,
    add_ready_report,
    add_report,
    add_scan,
    age_report,
    arrange_organization,
    download_url,
    parse,
    report_audit_actions,
    report_row,
    report_url,
    stored_summary,
    use_report_dispatcher,
)
from tests.support.http import csrf

pytestmark = pytest.mark.integration


def _request(client: TestClient, scan_id: object) -> Any:
    return client.post(REPORTS_URL, json={"scan_id": str(scan_id)}, headers=csrf(client))


def _audit(admin_session: Session, report_id: object, action: str) -> AuditLog:
    admin_session.expire_all()
    row = admin_session.scalar(select(AuditLog).where(AuditLog.resource_id == report_id, AuditLog.action == action))
    assert row is not None
    return row


def _report_count(admin_session: Session) -> int:
    admin_session.expire_all()
    return int(admin_session.scalar(select(func.count()).select_from(Report)) or 0)


def _arrange(
    client: TestClient,
    admin_session: Session,
    *,
    status: str = "completed",
    summary: dict[str, Any] | None = None,
) -> tuple[Arranged, Asset, Scan]:
    arranged = arrange_organization(client, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(
        admin_session,
        arranged.organization,
        asset,
        status=status,
        summary=stored_summary() if summary is None else summary,
    )
    return arranged, asset, scan


# ------------------------------------------------------------------ requesting


def test_requesting_a_report_queues_it_and_publishes_the_task(
    reports_api: TestClient,
    dispatcher: RecordingReportDispatcher,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)

    response = _request(reports_api, scan.id)
    assert response.status_code == 202, response.text
    body = response.json()
    report_id = uuid.UUID(body["id"])

    assert body["organization_id"] == str(arranged.organization.id)
    assert body["scan_id"] == str(scan.id)
    assert body["asset_id"] == str(scan.asset_id)
    assert body["requested_by_user_id"] == str(arranged.user_id)
    assert body["type"] == "assessment"
    assert body["status"] == "queued"
    assert body["size_bytes"] is None
    assert body["sha256"] is None
    assert body["generator"] == "reportlab"
    assert body["error"] is None
    assert body["generated_at"] is None
    assert parse(body["retention_until"]) == service._add_months(scan.finished_at, settings.SCAN_RETENTION_MONTHS)
    assert parse(body["created_at"]) <= parse(body["updated_at"])
    assert "storage_key" not in body

    # One task, for this report and this organization.
    assert dispatcher.calls == [(report_id, arranged.organization.id)]
    row = report_row(admin_session, report_id)
    assert row.status == "queued"
    assert row.storage_key is None
    assert row.size_bytes is None
    assert row.sha256 is None

    assert report_audit_actions(admin_session, report_id) == ["report.requested"]
    audit = _audit(admin_session, report_id, "report.requested")
    assert audit.organization_id == arranged.organization.id
    assert audit.actor_user_id == arranged.user_id
    assert audit.actor_role == "owner"
    assert audit.resource_type == "report"
    assert audit.source == "api"
    assert audit.meta == {"scan_id": str(scan.id), "asset_id": str(scan.asset_id)}


def test_the_row_is_committed_before_the_task_is_published(reports_api: TestClient, admin_session: Session) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)
    seen: list[str] = []

    class CommitChecking(RecordingReportDispatcher):
        def __call__(self, report_id: uuid.UUID, organization_id: uuid.UUID) -> object:
            # A second connection: the row is there only if the API has committed it.
            seen.append(report_row(admin_session, report_id).status)
            return super().__call__(report_id, organization_id)

    use_report_dispatcher(reports_api.app, CommitChecking())
    assert _request(reports_api, scan.id).status_code == 202
    assert seen == ["queued"]


@pytest.mark.parametrize("status", ["queued", "generating"])
def test_a_second_report_is_refused_while_one_is_in_progress(
    status: str,
    reports_api: TestClient,
    dispatcher: RecordingReportDispatcher,
    admin_session: Session,
) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)
    first = _request(reports_api, scan.id)
    assert first.status_code == 202
    report = report_row(admin_session, uuid.UUID(first.json()["id"]))
    report.status = status
    admin_session.commit()

    second = _request(reports_api, scan.id)
    assert second.status_code == 409
    error = second.json()["error"]
    assert error["code"] == "report_in_progress"
    assert error["details"] == {"report_id": str(report.id)}
    assert len(dispatcher.calls) == 1
    assert _report_count(admin_session) == 1
    assert report_audit_actions(admin_session, report.id) == ["report.requested"]


@pytest.mark.parametrize("status", ["queued", "generating"])
def test_a_report_whose_worker_was_lost_is_superseded(
    status: str,
    reports_api: TestClient,
    dispatcher: RecordingReportDispatcher,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    first = _request(reports_api, scan.id)
    assert first.status_code == 202
    lost = report_row(admin_session, uuid.UUID(first.json()["id"]))
    lost.status = status
    age_report(admin_session, lost, seconds=settings.REPORT_STALE_AFTER_SECONDS + 60)

    second = _request(reports_api, scan.id)
    assert second.status_code == 202, second.text
    replacement = uuid.UUID(second.json()["id"])
    assert replacement != lost.id
    assert dispatcher.calls[-1] == (replacement, arranged.organization.id)

    lost = report_row(admin_session, lost.id)
    assert lost.status == "failed"
    assert lost.error == REPORT_ERROR_WORKER_LOST
    assert report_row(admin_session, replacement).status == "queued"


@pytest.mark.parametrize("status", ["ready", "failed", "missing"])
def test_a_report_that_has_ended_does_not_block_a_new_one(
    status: str,
    reports_api: TestClient,
    dispatcher: RecordingReportDispatcher,
    admin_session: Session,
) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)
    first = _request(reports_api, scan.id)
    assert first.status_code == 202
    ended = report_row(admin_session, uuid.UUID(first.json()["id"]))
    ended.status = status
    admin_session.commit()

    second = _request(reports_api, scan.id)
    assert second.status_code == 202, second.text
    assert len(dispatcher.calls) == 2
    assert _report_count(admin_session) == 2


@pytest.mark.parametrize("status", ["queued", "running", "failed", "cancelled"])
def test_only_a_completed_assessment_can_be_reported(
    status: str,
    reports_api: TestClient,
    dispatcher: RecordingReportDispatcher,
    admin_session: Session,
) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session, status=status)

    response = _request(reports_api, scan.id)
    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "scan_not_completed"
    assert error["details"] == {"status": status}
    assert dispatcher.calls == []
    assert _report_count(admin_session) == 0


def test_an_assessment_of_another_organization_or_an_unknown_one_is_not_found(
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    dispatcher: RecordingReportDispatcher,
    admin_session: Session,
) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)
    other_client = make_client()
    arrange_organization(other_client, admin_session, organization_name="Other Org")

    for scan_id in (scan.id, uuid.uuid4()):
        response = _request(other_client, scan_id)
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "not_found"
    assert dispatcher.calls == []
    assert _report_count(admin_session) == 0


def test_a_broker_outage_fails_the_report_and_reports_the_queue_unavailable(
    reports_api: TestClient, dispatcher: RecordingReportDispatcher, admin_session: Session
) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)
    dispatcher.fail = True

    response = _request(reports_api, scan.id)
    assert response.status_code == 503
    error = response.json()["error"]
    assert error["code"] == "service_unavailable"
    report_id = uuid.UUID(error["details"]["report_id"])

    row = report_row(admin_session, report_id)
    assert row.status == "failed"
    assert row.error == REPORT_ERROR_ENQUEUE_FAILED
    assert row.storage_key is None
    assert report_audit_actions(admin_session, report_id) == ["report.failed", "report.requested"]
    assert _audit(admin_session, report_id, "report.failed").meta == {
        "reason": REPORT_ERROR_ENQUEUE_FAILED,
        "stage": "api",
    }

    # The failed report does not block a later request, once the broker is back.
    dispatcher.fail = False
    assert _request(reports_api, scan.id).status_code == 202


def test_requesting_a_report_requires_the_csrf_header_and_a_known_body(
    reports_api: TestClient, dispatcher: RecordingReportDispatcher, admin_session: Session
) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)

    without_header = reports_api.post(REPORTS_URL, json={"scan_id": str(scan.id)})
    assert without_header.status_code == 403
    assert without_header.json()["error"]["code"] == "csrf_failed"

    bodies = ({"scan_id": str(scan.id), "type": "assessment"}, {}, {"scan_id": "example.com"}, {"scan_id": None})
    for body in bodies:
        response = reports_api.post(REPORTS_URL, json=body, headers=csrf(reports_api))
        assert response.status_code == 422, body
        assert response.json()["error"]["code"] == "validation_error"
    assert dispatcher.calls == []
    assert _report_count(admin_session) == 0


def test_requesting_reports_is_rate_limited_per_organization(
    limited_reports_api: TestClient,
    make_client: Callable[[], TestClient],
    dispatcher: RecordingReportDispatcher,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_organization(limited_reports_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    limit = settings.REPORT_RATE_LIMIT_PER_HOUR
    assert limit == 20
    scans = [add_scan(admin_session, arranged.organization, asset, summary=stored_summary()) for _ in range(limit + 1)]

    for scan in scans[:limit]:
        assert _request(limited_reports_api, scan.id).status_code == 202
    assert len(dispatcher.calls) == limit

    refused = _request(limited_reports_api, scans[limit].id)
    assert refused.status_code == 429
    error = refused.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["details"] == {"bucket": "report", "limit": limit, "window_seconds": 3600}
    assert int(refused.headers["Retry-After"]) >= 1
    # The refused request created nothing.
    assert len(dispatcher.calls) == limit
    assert _report_count(admin_session) == limit

    # Reads are not part of the allowance.
    listing = limited_reports_api.get(REPORTS_URL)
    assert listing.status_code == 200
    assert listing.json()["total"] == limit

    # The allowance is the organization's: another organization is unaffected.
    other_client = make_client()
    other = arrange_organization(other_client, admin_session, organization_name="Other Org")
    other_scan = add_scan(
        admin_session,
        other.organization,
        add_asset(admin_session, other.organization, hostname="other.example"),
        summary=stored_summary(),
    )
    assert _request(other_client, other_scan.id).status_code == 202


@pytest.mark.parametrize(
    ("moment", "months", "expected"),
    [
        (datetime(2026, 1, 31, 12, 30, tzinfo=UTC), 1, datetime(2026, 2, 28, 12, 30, tzinfo=UTC)),
        (datetime(2024, 2, 29, 0, 0, tzinfo=UTC), 12, datetime(2025, 2, 28, 0, 0, tzinfo=UTC)),
        (datetime(2026, 12, 15, 23, 59, tzinfo=UTC), 2, datetime(2027, 2, 15, 23, 59, tzinfo=UTC)),
        (datetime(2026, 3, 31, 1, 2, tzinfo=UTC), 1, datetime(2026, 4, 30, 1, 2, tzinfo=UTC)),
        (datetime(2026, 5, 31, 1, 2, tzinfo=UTC), 1, datetime(2026, 6, 30, 1, 2, tzinfo=UTC)),
        (datetime(2026, 1, 15, 1, 2, tzinfo=UTC), 24, datetime(2028, 1, 15, 1, 2, tzinfo=UTC)),
        (datetime(2026, 7, 4, 1, 2, tzinfo=UTC), 0, datetime(2026, 7, 4, 1, 2, tzinfo=UTC)),
    ],
)
def test_retention_adds_whole_calendar_months(moment: datetime, months: int, expected: datetime) -> None:
    # A day the target month does not have becomes that month's last day.
    assert service._add_months(moment, months) == expected


def test_retention_follows_the_assessment(reports_api: TestClient, admin_session: Session) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)
    scan.finished_at = datetime(2024, 2, 29, 10, 0, tzinfo=UTC)
    admin_session.commit()

    body = _request(reports_api, scan.id).json()
    assert parse(body["retention_until"]) == datetime(2025, 2, 28, 10, 0, tzinfo=UTC)


# ------------------------------------------------------------------ listing


def test_the_list_is_newest_first_and_paged(reports_api: TestClient, admin_session: Session) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    reports = [add_report(admin_session, arranged.organization, scan) for _ in range(3)]
    for report, seconds in zip(reports, (300, 200, 100), strict=True):
        age_report(admin_session, report, seconds=seconds)
    newest, middle, oldest = (str(report.id) for report in reversed(reports))

    page = reports_api.get(REPORTS_URL).json()
    assert [item["id"] for item in page["items"]] == [newest, middle, oldest]
    assert page["total"] == 3
    assert page["limit"] == 20
    assert page["offset"] == 0

    first_page = reports_api.get(REPORTS_URL, params={"limit": 2}).json()
    assert [item["id"] for item in first_page["items"]] == [newest, middle]
    assert first_page["total"] == 3
    assert first_page["limit"] == 2

    second_page = reports_api.get(REPORTS_URL, params={"limit": 2, "offset": 2}).json()
    assert [item["id"] for item in second_page["items"]] == [oldest]
    assert second_page["offset"] == 2

    beyond = reports_api.get(REPORTS_URL, params={"offset": 3}).json()
    assert beyond["items"] == []
    assert beyond["total"] == 3

    for params in ({"limit": 0}, {"limit": 101}, {"offset": -1}, {"limit": "many"}):
        assert reports_api.get(REPORTS_URL, params=params).status_code == 422, params


def test_the_list_can_be_narrowed_by_assessment_and_status(reports_api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(reports_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    first = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    second = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    queued = add_report(admin_session, arranged.organization, first, status="queued")
    ready = add_report(admin_session, arranged.organization, first, status="ready")
    failed = add_report(admin_session, arranged.organization, second, status="failed", error=REPORT_ERROR_WORKER_LOST)

    def ids(**params: str) -> set[str]:
        response = reports_api.get(REPORTS_URL, params=params)
        assert response.status_code == 200, response.text
        return {item["id"] for item in response.json()["items"]}

    assert ids() == {str(queued.id), str(ready.id), str(failed.id)}
    assert ids(scan_id=str(first.id)) == {str(queued.id), str(ready.id)}
    assert ids(status="ready") == {str(ready.id)}
    assert ids(scan_id=str(second.id), status="ready") == set()
    assert ids(scan_id=str(second.id), status="failed") == {str(failed.id)}
    assert ids(status="generating") == set()
    # A filter that names an assessment that does not exist matches nothing and is not an error.
    assert ids(scan_id=str(uuid.uuid4())) == set()

    for params in ({"status": "unknown"}, {"status": ""}, {"scan_id": "example.com"}):
        assert reports_api.get(REPORTS_URL, params=params).status_code == 422, params


# ------------------------------------------------------------------ reading one


def test_one_report_is_read_with_its_state(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    ready = add_ready_report(admin_session, storage, arranged.organization, scan)
    failed = add_report(admin_session, arranged.organization, scan, status="failed", error=REPORT_ERROR_WORKER_LOST)
    missing = add_report(admin_session, arranged.organization, scan, status="missing", error=REPORT_ERROR_FILE_MISSING)

    body = reports_api.get(report_url(ready.id)).json()
    assert body["id"] == str(ready.id)
    assert body["status"] == "ready"
    assert body["size_bytes"] == len(STORED_BYTES)
    assert body["sha256"] == hashlib.sha256(STORED_BYTES).hexdigest()
    assert body["error"] is None
    assert parse(body["generated_at"]) is not None
    assert "storage_key" not in body

    assert reports_api.get(report_url(failed.id)).json()["error"] == REPORT_ERROR_WORKER_LOST
    assert reports_api.get(report_url(missing.id)).json()["error"] == REPORT_ERROR_FILE_MISSING

    unknown = reports_api.get(report_url(uuid.uuid4()))
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "not_found"
    assert reports_api.get(report_url("not-a-uuid")).status_code == 422


# ------------------------------------------------------------------ downloading


def test_a_ready_report_is_downloaded_as_an_attachment(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    report = add_ready_report(admin_session, storage, arranged.organization, scan)

    response = reports_api.get(download_url(report.id))
    assert response.status_code == 200
    assert response.content == STORED_BYTES
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"] == f'attachment; filename="cybershield-report-{report.id}.pdf"'
    assert response.headers["cache-control"] == "private, no-store"
    assert response.headers["x-content-type-options"] == "nosniff"

    assert report_audit_actions(admin_session, report.id) == ["report.downloaded"]
    audit = _audit(admin_session, report.id, "report.downloaded")
    assert audit.meta == {"scan_id": str(scan.id), "size_bytes": len(STORED_BYTES)}
    assert audit.actor_user_id == arranged.user_id
    assert report_row(admin_session, report.id).status == "ready"

    # Every download is recorded.
    assert reports_api.get(download_url(report.id)).status_code == 200
    assert report_audit_actions(admin_session, report.id) == ["report.downloaded", "report.downloaded"]


@pytest.mark.parametrize("status", ["queued", "generating", "failed", "missing"])
def test_a_report_that_is_not_ready_cannot_be_downloaded(
    status: str, reports_api: TestClient, admin_session: Session
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    report = add_report(admin_session, arranged.organization, scan, status=status)

    response = reports_api.get(download_url(report.id))
    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "report_not_ready"
    assert error["details"] == {"status": status}
    assert report_audit_actions(admin_session, report.id) == []
    assert report_row(admin_session, report.id).status == status


def test_a_missing_file_marks_the_report_missing(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    gone = add_ready_report(admin_session, storage, arranged.organization, scan)
    storage.delete(str(gone.storage_key))
    without_key = add_report(
        admin_session,
        arranged.organization,
        scan,
        status="ready",
        size_bytes=len(STORED_BYTES),
        sha256=hashlib.sha256(STORED_BYTES).hexdigest(),
    )
    outside = add_ready_report(admin_session, storage, arranged.organization, scan)
    outside.storage_key = "../escape.pdf"
    admin_session.commit()

    for report in (gone, without_key, outside):
        response = reports_api.get(download_url(report.id))
        assert response.status_code == 409, report.id
        error = response.json()["error"]
        assert error["code"] == "report_file_missing"
        assert error["details"] == {"report_id": str(report.id)}

        row = report_row(admin_session, report.id)
        assert row.status == "missing"
        assert row.error == REPORT_ERROR_FILE_MISSING
        assert _audit(admin_session, report.id, "report.missing").meta == {
            "reason": REPORT_ERROR_FILE_MISSING,
            "scan_id": str(scan.id),
        }

        # The report now says what happened, and a second download is refused as not ready.
        assert reports_api.get(report_url(report.id)).json()["status"] == "missing"
        again = reports_api.get(download_url(report.id))
        assert again.status_code == 409
        assert again.json()["error"]["code"] == "report_not_ready"

    # A key that is not a report key was never followed.
    assert not (storage.root.parent / "escape.pdf").exists()


@pytest.mark.parametrize("damage", ["size", "content", "no_checksum", "no_size"])
def test_a_file_that_no_longer_matches_the_row_marks_the_report_missing(
    damage: str, reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    report = add_ready_report(admin_session, storage, arranged.organization, scan)
    key = str(report.storage_key)
    if damage == "size":
        storage.put(key, STORED_BYTES + b"one byte more")
    elif damage == "content":
        storage.put(key, STORED_BYTES.replace(b"stored", b"STORED"))  # the same length, other bytes
    elif damage == "no_checksum":
        report.sha256 = None
    else:
        report.size_bytes = None
    admin_session.commit()

    response = reports_api.get(download_url(report.id))
    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "report_integrity_failed"
    assert error["details"] == {"report_id": str(report.id)}
    # The bytes that did not match were not returned: the answer is the error, not a file.
    assert response.headers["content-type"].startswith("application/json")
    assert b"%PDF" not in response.content
    assert b"STORED" not in response.content

    row = report_row(admin_session, report.id)
    assert row.status == "missing"
    assert row.error == REPORT_ERROR_INTEGRITY
    assert _audit(admin_session, report.id, "report.missing").meta == {
        "reason": REPORT_ERROR_INTEGRITY,
        "scan_id": str(scan.id),
    }


def test_an_unknown_report_cannot_be_downloaded(reports_api: TestClient, admin_session: Session) -> None:
    _arrange(reports_api, admin_session)
    unknown = reports_api.get(download_url(uuid.uuid4()))
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "not_found"
    assert reports_api.get(download_url("not-a-uuid")).status_code == 422


# ------------------------------------------------------------------ what a response may contain


def test_no_response_carries_the_storage_key(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage, settings: Settings
) -> None:
    arranged, _asset, scan = _arrange(reports_api, admin_session)
    report = add_ready_report(admin_session, storage, arranged.organization, scan)
    key = str(report.storage_key)
    assert key == report_key(arranged.organization.id, report.id)

    texts = [
        reports_api.get(REPORTS_URL).text,
        reports_api.get(report_url(report.id)).text,
        _request(reports_api, scan.id).text,
        reports_api.get(download_url(report.id)).text,
    ]
    for text in texts:
        assert "storage_key" not in text
        assert key not in text

    schema = create_app(settings).openapi()["components"]["schemas"]["ReportOut"]
    assert set(schema["properties"]) == {
        "id",
        "organization_id",
        "scan_id",
        "asset_id",
        "requested_by_user_id",
        "type",
        "status",
        "size_bytes",
        "sha256",
        "generator",
        "error",
        "retention_until",
        "generated_at",
        "created_at",
        "updated_at",
    }


def test_the_download_reads_the_directory_the_settings_name(
    reports_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    """Without the test's own storage the route reads `REPORT_STORAGE_DIR`."""
    configured = LocalReportStorage(settings.REPORT_STORAGE_DIR)
    arranged = arrange_organization(reports_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    report = add_ready_report(admin_session, configured, arranged.organization, scan)
    key = str(report.storage_key)
    reports_api.app.dependency_overrides.pop(get_report_storage, None)  # type: ignore[attr-defined]

    response = reports_api.get(download_url(report.id))
    assert response.status_code == 200, response.text
    assert response.content == STORED_BYTES
    assert (configured.root / key).read_bytes() == STORED_BYTES
    assert configured.delete(key) is True


def test_an_unauthenticated_caller_is_refused_everywhere(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    _arranged, _asset, scan = _arrange(reports_api, admin_session)
    report = add_ready_report(admin_session, storage, _arranged.organization, scan)
    reports_api.cookies.clear()

    assert reports_api.get(REPORTS_URL).status_code == 401
    assert reports_api.get(report_url(report.id)).status_code == 401
    assert reports_api.get(download_url(report.id)).status_code == 401
    posted = reports_api.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers={"X-CSRF-Token": "forged"})
    assert posted.status_code == 401
    assert report_row(admin_session, report.id).status == "ready"


def test_the_openapi_document_describes_the_four_routes(settings: Settings) -> None:
    document = create_app(settings).openapi()
    paths = {path: sorted(methods) for path, methods in document["paths"].items() if path.startswith(REPORTS_URL)}
    assert paths == {
        REPORTS_URL: ["get", "post"],
        f"{REPORTS_URL}/{{report_id}}": ["get"],
        f"{REPORTS_URL}/{{report_id}}/download": ["get"],
    }

    created = document["paths"][REPORTS_URL]["post"]
    assert created["responses"]["202"]["content"]["application/json"]["schema"]["$ref"].endswith("/ReportOut")
    assert "requestBody" in created
    listing = document["paths"][REPORTS_URL]["get"]
    assert {parameter["name"] for parameter in listing["parameters"]} == {"limit", "offset", "scan_id", "status"}
    download = document["paths"][f"{REPORTS_URL}/{{report_id}}/download"]["get"]
    assert download["responses"]["200"]["content"]["application/pdf"]["schema"] == {
        "type": "string",
        "format": "binary",
    }

    # No route of this package takes an organization: the caller's own is the only one.
    for path, methods in document["paths"].items():
        if path.startswith(REPORTS_URL):
            for operation in methods.values():
                assert "organization" not in str(operation.get("parameters", [])).lower()
