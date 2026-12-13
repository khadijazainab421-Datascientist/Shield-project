"""The report task: claim, build, store (WP9, plan Section 5.3, "Report storage").

`execute_report` runs against the real worker role and the real schema. Nothing
reaches a broker or the network: the storage is a directory of the test's own.
"""

from __future__ import annotations

import hashlib
import io
import threading
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from fastapi.testclient import TestClient
from kombu.exceptions import KombuError
from pypdf import PdfReader
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import (
    GENERATE_REPORT_TASK,
    REPORT_ERROR_INTERNAL,
    REPORT_ERROR_SCAN_NOT_COMPLETED,
    REPORT_ERROR_STORAGE,
    REPORT_ERROR_TIME_LIMIT,
    REPORT_ERROR_TOO_LARGE,
    REPORT_ERROR_WORKER_LOST,
    REPORT_ERROR_WORKER_UNAVAILABLE,
)
from app.modules.audit.models import AuditLog
from app.modules.findings.models import Finding
from app.modules.reports.models import Report
from app.modules.reports.router import get_report_dispatcher
from app.modules.reports.storage import LocalReportStorage, report_key
from app.modules.scans.models import Scan, ScanJob
from app.worker.celery_app import BrokerUnavailable, celery_app, enqueue_report
from tests.reports.conftest import (
    REPORTS_URL,
    Arranged,
    add_asset,
    add_finding,
    add_job,
    add_report,
    add_scan,
    age_report,
    arrange_organization,
    arrange_rows,
    download_url,
    report_audit_actions,
    report_notifications,
    report_row,
    report_url,
    stored_summary,
)
from tests.support.http import csrf

pytestmark = pytest.mark.integration


def _arrange(admin_session: Session, *, status: str = "completed") -> tuple[Arranged, Scan, Report]:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(
        admin_session,
        arranged.organization,
        asset,
        status=status,
        summary=stored_summary(),
        requested_by=arranged.user_id,
    )
    add_job(admin_session, scan, hostname=asset.hostname, group="https")
    add_finding(admin_session, arranged.organization, asset, scan)
    report = add_report(admin_session, arranged.organization, scan, requested_by=arranged.user_id)
    return arranged, scan, report


def _audit(admin_session: Session, report_id: object, action: str) -> AuditLog:
    admin_session.expire_all()
    row = admin_session.scalar(select(AuditLog).where(AuditLog.resource_id == report_id, AuditLog.action == action))
    assert row is not None
    return row


def _text(data: bytes) -> str:
    reader = PdfReader(io.BytesIO(data))
    return " ".join("\n".join(page.extract_text() for page in reader.pages).split())


# ------------------------------------------------------------------ the happy path


def test_a_queued_report_is_generated_stored_and_recorded(
    report_tasks: Any, admin_session: Session, settings: Settings, storage: LocalReportStorage
) -> None:
    arranged, scan, report = _arrange(admin_session)
    organization_id = arranged.organization.id

    outcome = report_tasks.execute_report(report.id, organization_id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_READY

    row = report_row(admin_session, report.id)
    key = report_key(organization_id, report.id)
    data = storage.get(key)
    assert data.startswith(b"%PDF-")
    assert row.status == "ready"
    assert row.error is None
    assert row.storage_key == key
    assert row.size_bytes == len(data)
    assert row.sha256 == hashlib.sha256(data).hexdigest()
    assert row.generated_at is not None
    assert row.generated_at.tzinfo is not None

    # The file is the report of this assessment.
    text = _text(data)
    assert arranged.organization.name in text
    assert "example.com" in text
    assert "HTTP-003 test finding" in text
    assert "This report is not a penetration test." in text

    assert report_audit_actions(admin_session, report.id) == ["report.generated"]
    audit = _audit(admin_session, report.id, "report.generated")
    assert audit.source == "worker"
    assert audit.actor_role == "worker"
    assert audit.actor_user_id is None
    assert audit.organization_id == organization_id
    assert audit.organization_slug == arranged.organization.slug
    assert audit.meta == {
        "scan_id": str(scan.id),
        "size_bytes": len(data),
        "sha256": row.sha256,
        "findings": 1,
    }

    notifications = report_notifications(admin_session, report.id)
    assert len(notifications) == 1
    notification = notifications[0]
    assert notification.type == "report_ready"
    assert notification.user_id == arranged.user_id
    assert notification.organization_id == organization_id
    assert notification.title == "Report ready"
    assert notification.payload == {"report_id": str(report.id), "scan_id": str(scan.id), "status": "ready"}


def test_the_task_generates_the_report_it_is_given(report_tasks: Any, admin_session: Session) -> None:
    """The Celery task itself, run in process: the queued report ends ready."""
    arranged, _scan, report = _arrange(admin_session)

    result = report_tasks.generate_report.apply(args=[str(report.id), str(arranged.organization.id)])

    assert result.state == "SUCCESS"
    assert result.result == report_tasks.OUTCOME_READY
    row = report_row(admin_session, report.id)
    assert row.status == "ready"
    assert row.storage_key == report_key(arranged.organization.id, report.id)


def test_the_worker_changes_nothing_but_the_report(
    report_tasks: Any, admin_session: Session, settings: Settings, storage: LocalReportStorage
) -> None:
    arranged, scan, report = _arrange(admin_session)
    admin_session.expire_all()
    before = admin_session.get(Scan, scan.id)
    assert before is not None
    state = (
        before.status,
        before.summary,
        before.observations,
        before.started_at,
        before.finished_at,
        before.updated_at,
    )
    jobs = [
        (job.hostname, job.check_group, job.status, job.updated_at)
        for job in admin_session.scalars(select(ScanJob).order_by(ScanJob.id))
    ]
    findings = [
        (finding.rule_id, finding.triage_status, finding.last_scan_id, finding.updated_at)
        for finding in admin_session.scalars(select(Finding).order_by(Finding.id))
    ]
    worker_audits = int(
        admin_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.source == "worker")) or 0
    )

    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_READY

    admin_session.expire_all()
    after = admin_session.get(Scan, scan.id)
    assert after is not None
    assert (
        after.status,
        after.summary,
        after.observations,
        after.started_at,
        after.finished_at,
        after.updated_at,
    ) == state
    assert [
        (job.hostname, job.check_group, job.status, job.updated_at)
        for job in admin_session.scalars(select(ScanJob).order_by(ScanJob.id))
    ] == jobs
    assert [
        (finding.rule_id, finding.triage_status, finding.last_scan_id, finding.updated_at)
        for finding in admin_session.scalars(select(Finding).order_by(Finding.id))
    ] == findings
    # One audit row: the report's.
    written = admin_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.source == "worker"))
    assert int(written or 0) == worker_audits + 1


def test_the_stored_file_is_the_one_the_download_returns(
    reports_api: TestClient,
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
) -> None:
    """The whole path: the API queues the report, the worker generates it, the API serves it."""
    arranged = arrange_organization(reports_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(
        admin_session, arranged.organization, asset, summary=stored_summary(), requested_by=arranged.user_id
    )
    add_finding(admin_session, arranged.organization, asset, scan)
    requested = reports_api.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers=csrf(reports_api))
    assert requested.status_code == 202, requested.text
    report_id = uuid.UUID(requested.json()["id"])
    assert reports_api.get(report_url(report_id)).json()["status"] == "queued"

    outcome = report_tasks.execute_report(report_id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_READY

    ready = reports_api.get(report_url(report_id)).json()
    assert ready["status"] == "ready"
    assert ready["error"] is None
    download = reports_api.get(download_url(report_id))
    assert download.status_code == 200
    assert download.content == storage.get(report_key(arranged.organization.id, report_id))
    assert download.content.startswith(b"%PDF-")
    assert report_audit_actions(admin_session, report_id) == [
        "report.downloaded",
        "report.generated",
        "report.requested",
    ]
    assert [item.type for item in report_notifications(admin_session, report_id)] == ["report_ready"]


# ------------------------------------------------------------------ redelivery


@pytest.mark.parametrize("status", ["ready", "failed", "missing", "generating"])
def test_a_message_for_a_report_that_is_not_queued_finds_nothing_to_claim(
    status: str,
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    if status == "ready":
        # A real generation, so that the row and the file are what a first delivery leaves.
        first = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
        assert first == report_tasks.OUTCOME_READY
        data: bytes | None = storage.get(report_key(arranged.organization.id, report.id))
    else:
        report.status = status
        admin_session.commit()
        data = None
    before = report_row(admin_session, report.id)
    state = (before.status, before.storage_key, before.size_bytes, before.sha256, before.generated_at, before.error)

    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_SKIPPED

    after = report_row(admin_session, report.id)
    assert (after.status, after.storage_key, after.size_bytes, after.sha256, after.generated_at, after.error) == state
    if data is not None:
        assert storage.get(report_key(arranged.organization.id, report.id)) == data
    # The redelivery wrote nothing.
    expected = ["report.generated"] if status == "ready" else []
    assert report_audit_actions(admin_session, report.id) == expected
    assert len(report_notifications(admin_session, report.id)) == len(expected)


def test_a_message_for_a_report_that_does_not_exist_finds_nothing_to_claim(
    report_tasks: Any, admin_session: Session, settings: Settings, storage: LocalReportStorage
) -> None:
    arranged, _scan, _report = _arrange(admin_session)

    outcome = report_tasks.execute_report(uuid.uuid4(), arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_SKIPPED
    assert list(storage.root.rglob("*")) == []


# ------------------------------------------------------------------ the claim


def test_the_row_names_its_file_before_the_file_exists(
    report_tasks: Any, admin_session: Session, settings: Settings, storage: LocalReportStorage
) -> None:
    arranged, scan, report = _arrange(admin_session)
    stale = settings.REPORT_STALE_AFTER_SECONDS

    job = report_tasks.claim_report(report.id, arranged.organization.id, stale_after_seconds=stale)
    assert job is not None
    assert (job.report_id, job.organization_id, job.scan_id) == (report.id, arranged.organization.id, scan.id)
    assert job.requested_by_user_id == arranged.user_id
    assert job.organization_slug == arranged.organization.slug
    assert job.generated_at.tzinfo is not None
    assert job.document is not None
    assert job.document.report_id == report.id

    key = report_key(arranged.organization.id, report.id)
    row = report_row(admin_session, report.id)
    assert row.status == "generating"
    assert row.storage_key == key
    assert row.size_bytes is None
    assert row.sha256 is None
    assert row.generated_at is None
    assert storage.exists(key) is False
    assert report_audit_actions(admin_session, report.id) == []

    # A second delivery while the first worker holds the report finds nothing.
    assert report_tasks.claim_report(report.id, arranged.organization.id, stale_after_seconds=stale) is None

    # The claim can still end in a failure, and the failure is final.
    assert report_tasks.fail_report(job, error=REPORT_ERROR_STORAGE) is True
    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_STORAGE)
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]
    assert _audit(admin_session, report.id, "report.failed").meta == {
        "reason": REPORT_ERROR_STORAGE,
        "scan_id": str(scan.id),
    }
    assert [item.type for item in report_notifications(admin_session, report.id)] == ["report_failed"]
    assert report_tasks.fail_report(job, error=REPORT_ERROR_INTERNAL) is False
    assert report_row(admin_session, report.id).error == REPORT_ERROR_STORAGE


def test_a_generating_report_whose_worker_was_lost_can_be_taken_over(
    report_tasks: Any, admin_session: Session, settings: Settings
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    stale = settings.REPORT_STALE_AFTER_SECONDS
    report.status = "generating"

    # Younger than the threshold: a worker may still be generating it.
    age_report(admin_session, report, seconds=stale - 30)
    assert report_tasks.claim_report(report.id, arranged.organization.id, stale_after_seconds=stale) is None

    # Older than the threshold (which exceeds the hard time limit): the worker is gone.
    age_report(admin_session, report, seconds=stale + 30)
    job = report_tasks.claim_report(report.id, arranged.organization.id, stale_after_seconds=stale)
    assert job is not None
    row = report_row(admin_session, report.id)
    assert row.status == "generating"
    assert row.storage_key == report_key(arranged.organization.id, report.id)


def test_two_deliveries_of_one_message_claim_the_report_once(
    report_tasks: Any, admin_session: Session, settings: Settings
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    barrier = threading.Barrier(2)
    outcomes: list[Any] = []

    def claim() -> None:
        barrier.wait(30)
        try:
            outcomes.append(
                report_tasks.claim_report(
                    report.id, arranged.organization.id, stale_after_seconds=settings.REPORT_STALE_AFTER_SECONDS
                )
            )
        except Exception as exc:  # recorded, so that a failure is reported rather than lost in a thread
            outcomes.append(exc)

    threads = [threading.Thread(target=claim) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)

    assert len(outcomes) == 2
    assert not any(isinstance(outcome, Exception) for outcome in outcomes), outcomes
    assert sum(outcome is None for outcome in outcomes) == 1
    assert sum(isinstance(outcome, report_tasks.ReportJob) for outcome in outcomes) == 1
    assert report_row(admin_session, report.id).status == "generating"
    assert report_audit_actions(admin_session, report.id) == []


def test_a_claimed_report_that_has_already_ended_is_not_failed_again(
    report_tasks: Any, admin_session: Session, settings: Settings
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    job = report_tasks.claim_report(
        report.id, arranged.organization.id, stale_after_seconds=settings.REPORT_STALE_AFTER_SECONDS
    )
    assert job is not None

    # The row ended meanwhile.
    row = report_row(admin_session, report.id)
    row.status = "ready"
    admin_session.commit()
    assert report_tasks.fail_report(job, error=REPORT_ERROR_INTERNAL) is False
    assert report_row(admin_session, report.id).status == "ready"
    assert report_audit_actions(admin_session, report.id) == []

    # The row is gone (the organization was purged).
    admin_session.execute(delete(Report).where(Report.id == report.id))
    admin_session.commit()
    assert report_tasks.fail_report(job, error=REPORT_ERROR_INTERNAL) is False


@pytest.mark.parametrize("status", ["queued", "generating", "ready", "failed", "missing"])
def test_only_a_queued_report_is_failed_without_a_claim(status: str, report_tasks: Any, admin_session: Session) -> None:
    arranged, scan, report = _arrange(admin_session)
    report.status = status
    admin_session.commit()

    failed = report_tasks.fail_queued_report(report.id, arranged.organization.id, error=REPORT_ERROR_WORKER_UNAVAILABLE)
    assert failed is (status == "queued")

    row = report_row(admin_session, report.id)
    if status == "queued":
        assert (row.status, row.error) == ("failed", REPORT_ERROR_WORKER_UNAVAILABLE)
        assert report_audit_actions(admin_session, report.id) == ["report.failed"]
        assert _audit(admin_session, report.id, "report.failed").meta == {
            "reason": REPORT_ERROR_WORKER_UNAVAILABLE,
            "scan_id": str(scan.id),
        }
        assert [item.type for item in report_notifications(admin_session, report.id)] == ["report_failed"]
    else:
        assert row.status == status
        assert report_audit_actions(admin_session, report.id) == []

    unknown = report_tasks.fail_queued_report(
        uuid.uuid4(), arranged.organization.id, error=REPORT_ERROR_WORKER_UNAVAILABLE
    )
    assert unknown is False


# ------------------------------------------------------------------ failures of the generation


@pytest.mark.parametrize("status", ["queued", "running", "failed", "cancelled"])
def test_a_report_whose_assessment_is_not_completed_is_failed(
    status: str,
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
) -> None:
    arranged, scan, report = _arrange(admin_session, status=status)

    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_FAILED

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_SCAN_NOT_COMPLETED)
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]
    assert _audit(admin_session, report.id, "report.failed").meta == {
        "reason": REPORT_ERROR_SCAN_NOT_COMPLETED,
        "scan_id": str(scan.id),
    }
    notifications = report_notifications(admin_session, report.id)
    assert [item.type for item in notifications] == ["report_failed"]
    assert notifications[0].payload == {
        "report_id": str(report.id),
        "scan_id": str(scan.id),
        "status": "failed",
        "error": REPORT_ERROR_SCAN_NOT_COMPLETED,
    }
    assert REPORT_ERROR_SCAN_NOT_COMPLETED in (notifications[0].body or "")


def test_a_report_above_the_cap_is_failed_and_nothing_is_stored(
    report_tasks: Any, admin_session: Session, settings: Settings, storage: LocalReportStorage
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    small = settings.model_copy(update={"REPORT_MAX_BYTES": 1024})

    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=small, storage=storage)
    assert outcome == report_tasks.OUTCOME_FAILED

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_TOO_LARGE)
    assert row.size_bytes is None
    assert row.sha256 is None
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]


class _FullDiskStorage(LocalReportStorage):
    """Writes the file and then fails, as a full disk does."""

    def put(self, key: str, data: bytes) -> None:
        super().put(key, data)
        raise OSError("no space left on device")


def test_a_storage_failure_fails_the_report_and_leaves_no_file(
    report_tasks: Any, admin_session: Session, settings: Settings, tmp_path: Any
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    storage = _FullDiskStorage(tmp_path / "reports")

    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_FAILED

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_STORAGE)
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]


def test_a_storage_that_refuses_the_write_fails_the_report(
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged, _scan, report = _arrange(admin_session)

    def refuse(key: str, data: bytes) -> None:
        raise OSError("permission denied")

    monkeypatch.setattr(storage, "put", refuse)
    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_FAILED

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_STORAGE)
    assert list(storage.root.rglob("*")) == []


def test_the_time_limit_fails_the_report(
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged, _scan, report = _arrange(admin_session)

    def expired(document: Any, *, max_bytes: int) -> bytes:
        raise SoftTimeLimitExceeded()

    monkeypatch.setattr(report_tasks, "build_report_pdf", expired)
    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_FAILED

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_TIME_LIMIT)
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]


def test_an_unexpected_failure_fails_the_report_and_is_raised(
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged, _scan, report = _arrange(admin_session)

    def broken(document: Any, *, max_bytes: int) -> bytes:
        raise RuntimeError("the builder is broken")

    monkeypatch.setattr(report_tasks, "build_report_pdf", broken)
    with pytest.raises(RuntimeError, match="the builder is broken"):
        report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_INTERNAL)
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]
    assert [item.type for item in report_notifications(admin_session, report.id)] == ["report_failed"]


def test_a_failure_after_the_file_was_written_removes_the_file(
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    real_audit = report_tasks._audit

    def broken(session: Any, job: Any, *, action: str, meta: dict[str, Any]) -> None:
        # The file is on disk; the transaction that would have made the report ready fails.
        if action == report_tasks.GENERATED_ACTION:
            raise RuntimeError("the database went away")
        real_audit(session, job, action=action, meta=meta)

    monkeypatch.setattr(report_tasks, "_audit", broken)
    with pytest.raises(RuntimeError, match="the database went away"):
        report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)

    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_INTERNAL)
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]


def test_the_time_limit_after_the_file_was_written_removes_the_file(
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    real_audit = report_tasks._audit

    def expired(session: Any, job: Any, *, action: str, meta: dict[str, Any]) -> None:
        if action == report_tasks.GENERATED_ACTION:
            raise SoftTimeLimitExceeded()
        real_audit(session, job, action=action, meta=meta)

    monkeypatch.setattr(report_tasks, "_audit", expired)
    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_FAILED

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_TIME_LIMIT)
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]


def test_a_filesystem_error_while_the_pdf_is_built_fails_the_report(
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged, _scan, report = _arrange(admin_session)

    def broken(document: Any, *, max_bytes: int) -> bytes:
        raise OSError("a font file is missing")

    monkeypatch.setattr(report_tasks, "build_report_pdf", broken)
    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_FAILED

    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_STORAGE)
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    assert report_audit_actions(admin_session, report.id) == ["report.failed"]


@pytest.mark.parametrize("ending", ["purged", "failed"])
def test_a_report_that_ended_while_it_was_built_is_left_as_it_is(
    ending: str,
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged, _scan, report = _arrange(admin_session)
    real_build = report_tasks.build_report_pdf

    def build_then_end(document: Any, *, max_bytes: int) -> bytes:
        data = real_build(document, max_bytes=max_bytes)
        if ending == "purged":
            # The organization was purged while the file was being built.
            admin_session.execute(delete(Report).where(Report.id == report.id))
        else:
            # A new request superseded the report, which had lost its worker.
            row = report_row(admin_session, report.id)
            row.status = "failed"
            row.error = REPORT_ERROR_WORKER_LOST
        admin_session.commit()
        return data

    monkeypatch.setattr(report_tasks, "build_report_pdf", build_then_end)
    outcome = report_tasks.execute_report(report.id, arranged.organization.id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_SKIPPED

    # Nothing was written for a report that is no longer being generated.
    assert storage.exists(report_key(arranged.organization.id, report.id)) is False
    admin_session.expire_all()
    row = admin_session.get(Report, report.id)
    if ending == "purged":
        assert row is None
    else:
        assert row is not None
        assert (row.status, row.error) == ("failed", REPORT_ERROR_WORKER_LOST)
    assert report_audit_actions(admin_session, report.id) == []
    assert report_notifications(admin_session, report.id) == []


@pytest.mark.parametrize("winner", ["first", "second"])
def test_a_worker_that_lost_its_claim_writes_nothing(
    winner: str,
    report_tasks: Any,
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A worker that stopped answering comes back after another one took the report over."""
    arranged, _scan, report = _arrange(admin_session)
    organization_id = arranged.organization.id
    stale = settings.REPORT_STALE_AFTER_SECONDS
    key = report_key(organization_id, report.id)
    built: list[bytes] = []

    def build(document: Any, *, max_bytes: int) -> bytes:
        built.append(f"%PDF-1.7 attempt {len(built) + 1}".encode())
        return built[-1]

    monkeypatch.setattr(report_tasks, "build_report_pdf", build)

    first = report_tasks.claim_report(report.id, organization_id, stale_after_seconds=stale)
    assert first is not None
    # The first worker stops answering. The report is stale, and a second delivery takes it over.
    age_report(admin_session, report, seconds=stale + 30)
    second = report_tasks.claim_report(report.id, organization_id, stale_after_seconds=stale)
    assert second is not None
    assert second.generated_at >= first.generated_at

    attempts = {
        "first": (first, report_tasks.build_report_pdf(first.document, max_bytes=settings.REPORT_MAX_BYTES)),
        "second": (second, report_tasks.build_report_pdf(second.document, max_bytes=settings.REPORT_MAX_BYTES)),
    }
    loser = "second" if winner == "first" else "first"
    winner_job, winner_data = attempts[winner]
    loser_job, loser_data = attempts[loser]
    assert winner_data != loser_data

    assert report_tasks._complete(winner_job, key=key, data=winner_data, storage=storage) is True
    assert report_tasks._complete(loser_job, key=key, data=loser_data, storage=storage) is False

    # The file is the winner's, and the row's checksum is the file's.
    assert storage.get(key) == winner_data
    row = report_row(admin_session, report.id)
    assert row.status == "ready"
    assert row.sha256 == hashlib.sha256(winner_data).hexdigest()
    assert row.size_bytes == len(winner_data)
    assert report_audit_actions(admin_session, report.id) == ["report.generated"]
    assert len(report_notifications(admin_session, report.id)) == 1


# ------------------------------------------------------------------ failures of the worker itself


def test_a_database_failure_before_the_claim_is_transient(
    report_tasks: Any, admin_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    arranged, _scan, report = _arrange(admin_session)

    def failing_scope(*args: object, **kwargs: object) -> None:
        raise OperationalError("SELECT 1", {}, Exception("the database is unreachable"))

    monkeypatch.setattr(report_tasks, "worker_session_scope", failing_scope)
    with pytest.raises(report_tasks.TransientReportError):
        report_tasks.claim_report(report.id, arranged.organization.id, stale_after_seconds=300)
    assert report_row(admin_session, report.id).status == "queued"

    # A constraint violation is not transient: retrying would fail the same way.
    def violating_scope(*args: object, **kwargs: object) -> None:
        raise IntegrityError("UPDATE reports", {}, Exception("duplicate key"))

    monkeypatch.setattr(report_tasks, "worker_session_scope", violating_scope)
    with pytest.raises(IntegrityError):
        report_tasks.claim_report(report.id, arranged.organization.id, stale_after_seconds=300)


def test_the_task_retries_a_transient_claim_failure_and_then_fails_the_report(
    report_tasks: Any, admin_session: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Celery task, run in process: three retries, then the report is failed."""
    arranged, scan, report = _arrange(admin_session)
    attempts: list[tuple[uuid.UUID, uuid.UUID]] = []

    def failing_execute(report_id: uuid.UUID, organization_id: uuid.UUID, **kwargs: object) -> str:
        attempts.append((report_id, organization_id))
        raise report_tasks.TransientReportError("the report could not be claimed")

    monkeypatch.setattr(report_tasks, "execute_report", failing_execute)
    # `apply` runs the task in process, retries included; nothing is published.
    result = report_tasks.generate_report.apply(args=[str(report.id), str(arranged.organization.id)])

    assert len(attempts) == settings.REPORT_TASK_MAX_RETRIES + 1
    assert set(attempts) == {(report.id, arranged.organization.id)}
    assert result.state == "FAILURE"
    assert isinstance(result.result, report_tasks.TransientReportError)

    # The report does not wait for a worker forever.
    row = report_row(admin_session, report.id)
    assert (row.status, row.error) == ("failed", REPORT_ERROR_WORKER_UNAVAILABLE)
    assert _audit(admin_session, report.id, "report.failed").meta == {
        "reason": REPORT_ERROR_WORKER_UNAVAILABLE,
        "scan_id": str(scan.id),
    }
    assert [item.type for item in report_notifications(admin_session, report.id)] == ["report_failed"]


def test_the_retry_delay_grows_and_is_jittered(report_tasks: Any, settings: Settings) -> None:
    base = float(settings.REPORT_TASK_RETRY_DELAY_SECONDS)
    for retries in range(settings.REPORT_TASK_MAX_RETRIES):
        low = base * (2**retries)
        delays = [report_tasks.retry_delay(settings, retries) for _ in range(20)]
        assert all(low <= delay < low + base for delay in delays)
        # Jitter: the workers do not retry in lockstep.
        assert len(set(delays)) > 1


# ------------------------------------------------------------------ the task and its publication


def test_the_task_is_registered_with_its_delivery_settings(report_tasks: Any, settings: Settings) -> None:
    task = celery_app.tasks[GENERATE_REPORT_TASK]
    # The registered task runs this module's function (the module attribute is Celery's proxy to the task).
    assert task.name == report_tasks.generate_report.name == GENERATE_REPORT_TASK
    assert task.run.__func__ is report_tasks.generate_report.run.__func__
    assert task.acks_late is True
    assert task.reject_on_worker_lost is True
    assert task.soft_time_limit == settings.REPORT_SOFT_TIME_LIMIT_SECONDS
    assert task.time_limit == settings.REPORT_HARD_TIME_LIMIT_SECONDS


def test_publishing_a_report_names_its_queue_and_time_limits(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: dict[str, Any] = {}

    def send_task(name: str, args: list[str] | None = None, **kwargs: Any) -> Any:
        sent.update(name=name, args=args, **kwargs)
        return SimpleNamespace(id="task-1")

    monkeypatch.setattr(celery_app, "send_task", send_task)
    report_id, organization_id = uuid.uuid4(), uuid.uuid4()

    assert enqueue_report(report_id, organization_id, settings=settings) == "task-1"
    assert sent["name"] == GENERATE_REPORT_TASK
    assert sent["args"] == [str(report_id), str(organization_id)]
    assert sent["queue"] == settings.REPORTS_QUEUE
    assert sent["soft_time_limit"] == settings.REPORT_SOFT_TIME_LIMIT_SECONDS
    assert sent["time_limit"] == settings.REPORT_HARD_TIME_LIMIT_SECONDS
    assert sent["retry"] is False
    assert sent["ignore_result"] is True

    def unreachable(name: str, args: list[str] | None = None, **kwargs: Any) -> Any:
        raise KombuError("the broker is unreachable")

    monkeypatch.setattr(celery_app, "send_task", unreachable)
    with pytest.raises(BrokerUnavailable):
        enqueue_report(report_id, organization_id, settings=settings)


def test_the_dispatcher_of_the_api_publishes_through_the_same_function(
    reports_api: TestClient, admin_session: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the test's recorder the route publishes with `enqueue_report`."""
    sent: list[tuple[uuid.UUID, uuid.UUID]] = []

    def send_task(name: str, args: list[str] | None = None, **kwargs: Any) -> Any:
        assert name == GENERATE_REPORT_TASK
        assert args is not None
        sent.append((uuid.UUID(args[0]), uuid.UUID(args[1])))
        return SimpleNamespace(id="task-1")

    monkeypatch.setattr(celery_app, "send_task", send_task)
    reports_api.app.dependency_overrides.pop(get_report_dispatcher, None)  # type: ignore[attr-defined]
    arranged = arrange_organization(reports_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())

    response = reports_api.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers=csrf(reports_api))
    assert response.status_code == 202, response.text
    assert sent == [(uuid.UUID(response.json()["id"]), arranged.organization.id)]
