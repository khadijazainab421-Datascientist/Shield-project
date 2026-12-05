"""Cancelling an assessment (WP5-B, plan Section 5.5).

A queued scan is cancelled at once. A running scan cannot be interrupted in the
middle of a request, so it is asked to stop: the flag is durable, and the worker
notices it between two check groups. Nothing a cancelled scan observed is stored.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.constants import SCAN_JOB_GROUPS
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.notifications.models import Notification
from app.modules.scans.models import Scan, ScanJob, ScanScope
from tests.support.factories import now
from tests.support.http import login
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    arrange_scan,
    cancel_url,
    create_verified_asset,
    csrf,
    scan_url,
    sign_in_verified,
    verify_user,
)

pytestmark = pytest.mark.integration


def _jobs(admin_session: Session, scan_id: object) -> list[ScanJob]:
    admin_session.expire_all()
    return list(admin_session.scalars(select(ScanJob).where(ScanJob.scan_id == scan_id)))


def _audit_actions(admin_session: Session, scan_id: object) -> list[str]:
    admin_session.expire_all()
    return sorted(admin_session.scalars(select(AuditLog.action).where(AuditLog.resource_id == scan_id)))


def _scan_notifications(admin_session: Session) -> list[Notification]:
    """The notifications about scans; the verification ones are not the subject here."""
    admin_session.expire_all()
    return list(admin_session.scalars(select(Notification).where(Notification.type.startswith("scan_"))))


def test_a_queued_scan_is_cancelled_at_once(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com", "www.example.com"))

    response = scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api))
    assert response.status_code == 200, response.text
    detail = response.json()
    assert detail["status"] == "cancelled"
    assert detail["cancel_requested_at"] is not None
    assert detail["finished_at"] is not None
    assert detail["error"] is None
    assert detail["summary"] is None
    assert detail["observations"] == []
    assert {job["status"] for job in detail["jobs"]} == {"skipped"}
    assert detail["progress"]["skipped"] == 2 * len(SCAN_JOB_GROUPS)

    admin_session.expire_all()
    scan = admin_session.get(Scan, arranged.scan_id)
    assert scan is not None and scan.status == "cancelled"
    assert {job.status for job in _jobs(admin_session, arranged.scan_id)} == {"skipped"}
    assert all(job.error == "cancelled" for job in _jobs(admin_session, arranged.scan_id))
    assert all(
        row.released_at is not None
        for row in admin_session.scalars(select(ScanScope).where(ScanScope.scan_id == arranged.scan_id))
    )
    assert _audit_actions(admin_session, arranged.scan_id) == ["scan.cancelled", "scan.created"]
    # The caller cancelled their own scan: there is nobody else to tell.
    assert _scan_notifications(admin_session) == []


def test_cancelling_someone_elses_queued_scan_tells_the_requester(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    analyst = verify_user(admin_session, add_member(arranged.organization_id, "analyst"))
    analyst_client = make_client()
    assert login(analyst_client, analyst.email).status_code == 200

    response = analyst_client.post(cancel_url(arranged.scan_id), headers=csrf(analyst_client))
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "cancelled"

    notifications = _scan_notifications(admin_session)
    assert len(notifications) == 1
    assert notifications[0].user_id == arranged.user_id
    assert notifications[0].type == "scan_cancelled"
    assert notifications[0].payload == {"scan_id": str(arranged.scan_id), "status": "cancelled"}
    audit = admin_session.scalar(
        select(AuditLog).where(AuditLog.action == "scan.cancelled", AuditLog.resource_id == arranged.scan_id)
    )
    assert audit is not None
    assert audit.actor_user_id == analyst.id
    assert audit.actor_role == "analyst"


def test_a_running_scan_is_asked_to_stop_and_keeps_running_until_the_worker_notices(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    # The worker claimed it: it is running and its first check group is under way.
    admin_session.execute(
        update(Scan).where(Scan.id == arranged.scan_id).values(status="running", started_at=now(), heartbeat_at=now())
    )
    admin_session.execute(
        update(ScanJob)
        .where(ScanJob.scan_id == arranged.scan_id, ScanJob.check_group == "https")
        .values(status="running", attempt=1, started_at=now())
    )
    admin_session.commit()

    response = scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api))
    assert response.status_code == 200, response.text
    detail = response.json()
    assert detail["status"] == "running"
    assert detail["cancel_requested_at"] is not None
    assert detail["finished_at"] is None
    assert detail["progress"]["running"] == 1
    assert detail["progress"]["queued"] == len(SCAN_JOB_GROUPS) - 1

    admin_session.expire_all()
    # The hostname is still held: the scan is not over.
    assert all(
        row.released_at is None
        for row in admin_session.scalars(select(ScanScope).where(ScanScope.scan_id == arranged.scan_id))
    )
    assert _audit_actions(admin_session, arranged.scan_id) == ["scan.cancel_requested", "scan.created"]
    # The worker tells the requester once it has actually stopped.
    assert _scan_notifications(admin_session) == []


def test_asking_a_running_scan_to_stop_twice_changes_nothing(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    admin_session.execute(
        update(Scan).where(Scan.id == arranged.scan_id).values(status="running", started_at=now(), heartbeat_at=now())
    )
    admin_session.commit()

    first = scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api))
    second = scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api))
    assert first.status_code == second.status_code == 200
    assert second.json()["cancel_requested_at"] == first.json()["cancel_requested_at"]
    assert _audit_actions(admin_session, arranged.scan_id) == ["scan.cancel_requested", "scan.created"]


@pytest.mark.parametrize("status", ["completed", "failed", "cancelled"])
def test_a_scan_that_has_already_finished_cannot_be_cancelled(
    status: str,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    admin_session.execute(update(Scan).where(Scan.id == arranged.scan_id).values(status=status, finished_at=now()))
    admin_session.commit()

    response = scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api))
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "scan_not_cancellable"
    assert response.json()["error"]["details"] == {"status": status}
    assert _audit_actions(admin_session, arranged.scan_id) == ["scan.created"]


def test_cancelling_a_scan_that_does_not_exist_is_not_found(
    scans_api: TestClient, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    sign_in_verified(scans_api, mailer)
    create_verified_asset(scans_api, resolver)
    assert scans_api.post(cancel_url(uuid.uuid4()), headers=csrf(scans_api)).status_code == 404
    assert scans_api.post(cancel_url("not-a-uuid"), headers=csrf(scans_api)).status_code == 422


def test_cancelling_requires_the_csrf_header(
    scans_api: TestClient, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    response = scans_api.post(cancel_url(arranged.scan_id))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    assert scans_api.get(scan_url(arranged.scan_id)).json()["status"] == "queued"


def test_a_cancelled_scan_leaves_no_trace_of_an_assessment(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    from app.modules.assets.models import AssetComponent
    from app.modules.findings.models import Finding

    arranged = arrange_scan(scans_api, mailer, resolver)
    assert scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api)).status_code == 200

    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 0
    assert admin_session.scalar(select(func.count()).select_from(AssetComponent)) == 0
    scan = admin_session.get(Scan, arranged.scan_id)
    assert scan is not None
    assert scan.summary is None and scan.observations == []
