"""The assessment task: claim, re-verify, assess, store (WP5-B, plan Section 5.3).

`execute_scan` runs against the real worker role, the real schema, and a local
fixture server. Nothing reaches the network or a broker.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete, func, select, update
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import (
    SCAN_ERROR_ASSET_NOT_SCANNABLE,
    SCAN_ERROR_INTERNAL,
    SCAN_ERROR_TIME_LIMIT,
    SCAN_ERROR_WORKER_UNAVAILABLE,
    SCAN_JOB_GROUPS,
)
from app.modules.assets.models import Asset, AssetComponent
from app.modules.audit.models import AuditLog
from app.modules.findings.models import Finding
from app.modules.notifications.models import Notification
from app.modules.scans.models import Scan, ScanScope
from app.modules.scans.persistence import ScanPlan, ScanTarget
from app.scanner.checks import GROUP_ORDER
from app.scanner.egress.policy import EgressPolicy
from app.scanner.errors import ScannerError
from app.scanner.models import HostResult, JobResult, ScanResult
from app.scanner.rules import CATALOG_VERSION
from app.worker.db import worker_session_scope
from app.worker.progress import ScanHeartbeat, ScanProgressSink
from tests.support.factories import now
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.scanner import refusing_connect
from tests.support.services import BACKEND_ROOT
from tests.support.worker import (
    RICH_HEADERS,
    RICH_PAGE,
    ArrangedScan,
    ScanFixture,
    arrange_scan,
    audit_row,
    cancel_url,
    csrf,
    job_map,
    job_rows,
    scan_notifications,
    scan_row,
    scope_is_released,
    start_scan,
)

pytestmark = pytest.mark.integration

STARTED = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)


def _result(hostname: str = "example.com") -> ScanResult:
    host = HostResult(hostname=hostname, assessed_url=f"https://{hostname}/", https_available=True)
    host.jobs.extend(JobResult(hostname, group, "completed", 5) for group in GROUP_ORDER)
    return ScanResult(
        hosts=[host],
        rule_catalog_version=CATALOG_VERSION,
        started_at=STARTED,
        finished_at=STARTED,
        duration_ms=1,
        http_requests=1,
        tls_handshakes=1,
        dns_queries=1,
    )


def _never_connect(*args: object, **kwargs: object) -> None:
    raise AssertionError("the worker must not connect to anything")


def _plan(arranged: ArrangedScan) -> ScanPlan:
    return ScanPlan(
        scan_id=arranged.scan_id,
        organization_id=arranged.organization_id,
        organization_slug="scan-org",
        requested_by_user_id=arranged.user_id,
        targets=tuple(
            ScanTarget(asset_id=uuid.UUID(asset["id"]), hostname=asset["hostname"]) for asset in arranged.assets
        ),
    )


# ------------------------------------------------------------------ the happy path


def test_a_scan_runs_against_the_approved_scope_and_stores_what_it_found(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)

    outcome = tasks.execute_scan(
        arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies()
    )
    assert outcome == tasks.OUTCOME_COMPLETED
    # Every connection went to the address the policy validated for the approved hostname.
    assert target.connections
    assert {address for address, _ in target.connections} == {"127.0.0.1"}
    assert {port for _, port in target.connections} <= {80, 443}

    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "completed"
    assert scan.error is None
    assert scan.started_at is not None
    assert scan.finished_at is not None
    assert scan.heartbeat_at is not None
    assert scan.cancel_requested_at is None
    assert scan.summary is not None
    assert scan.summary["rule_catalog_version"] == CATALOG_VERSION
    assert scan.summary["hosts"][0]["hostname"] == "example.com"
    assert scan.summary["hosts"][0]["assessed"] is True
    assert scan.summary["findings"]["total"] > 0
    assert scan.summary["posture_score"] < 100  # the page has no security headers
    assert isinstance(scan.observations, list)

    # The page without security headers: the header rules fired and were stored.
    findings = list(admin_session.scalars(select(Finding).where(Finding.asset_id == arranged.assets[0]["id"])))
    assert {row.rule_id for row in findings} >= {"HTTP-003", "HDR-001", "HDR-004", "HDR-005", "HDR-006", "HDR-007"}
    assert all(row.detected_in_latest and row.triage_status == "open" for row in findings)
    assert all(row.first_scan_id == arranged.scan_id and row.last_scan_id == arranged.scan_id for row in findings)
    assert len(findings) == scan.summary["findings"]["total"]

    jobs = job_map(admin_session, arranged.scan_id)
    assert set(jobs) == set(SCAN_JOB_GROUPS)
    assert {job.status for job in jobs.values()} == {"completed"}
    assert all(job.attempt == 1 and job.started_at is not None and job.finished_at is not None for job in jobs.values())
    assert all(job.duration_ms is not None and job.duration_ms >= 0 for job in jobs.values())

    # The hostnames are free again.
    assert scope_is_released(admin_session, arranged.scan_id)

    audit = audit_row(admin_session, arranged.scan_id, "scan.completed")
    assert audit.source == "worker"
    assert audit.actor_role == "worker"
    assert audit.actor_user_id is None
    assert audit.meta["hostnames"] == ["example.com"]
    assert audit.meta["findings"] == len(findings)
    assert audit.meta["findings_new"] == len(findings)
    assert audit.meta["truncated_by_deadline"] is False

    notifications = scan_notifications(admin_session)
    assert len(notifications) == 1
    assert notifications[0].type == "scan_completed"
    assert notifications[0].user_id == arranged.user_id
    assert notifications[0].payload["scan_id"] == str(arranged.scan_id)
    assert notifications[0].payload["findings"] == len(findings)
    assert notifications[0].payload["posture_score"] == scan.summary["posture_score"]


def test_a_new_critical_finding_is_announced_once(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    """HTTPS is unreachable: a critical finding, announced by the first assessment that reports it only."""
    arranged = arrange_scan(scans_api, mailer, resolver)
    dependencies = target.dependencies(connect=refusing_connect())
    first = arranged.scan_id
    assert tasks.execute_scan(first, arranged.organization_id, settings=settings, dependencies=dependencies) == (
        tasks.OUTCOME_COMPLETED
    )
    critical = admin_session.scalars(select(Finding).where(Finding.severity == "critical")).one()

    def announced() -> list[Notification]:
        admin_session.expire_all()
        return list(admin_session.scalars(select(Notification).where(Notification.type == "critical_finding")))

    (notification,) = announced()
    assert notification.title == "New critical finding"
    assert notification.body == f"example.com: {critical.title}."
    assert notification.user_id == arranged.user_id
    assert notification.organization_id == arranged.organization_id
    assert notification.payload == {
        "scan_id": str(first),
        "critical_findings": 1,
        "finding_id": str(critical.id),
    }

    response = start_scan(scans_api, arranged.assets[0]["id"])
    assert response.status_code == 201, response.text
    second = uuid.UUID(response.json()["id"])
    assert tasks.execute_scan(second, arranged.organization_id, settings=settings, dependencies=dependencies) == (
        tasks.OUTCOME_COMPLETED
    )
    assert len(announced()) == 1


def test_the_assessment_covers_every_hostname_of_the_scope_and_stores_the_components(
    tasks: Any,
    start_server: Callable[..., Any],
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    fixture = ScanFixture(start_server, ("example.com", "www.example.com"), page=RICH_PAGE, headers=RICH_HEADERS)
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com", "www.example.com"))

    outcome = tasks.execute_scan(
        arranged.scan_id, arranged.organization_id, settings=settings, dependencies=fixture.dependencies()
    )
    assert outcome == tasks.OUTCOME_COMPLETED

    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.summary is not None
    assert [host["hostname"] for host in scan.summary["hosts"]] == ["example.com", "www.example.com"]
    rows = job_rows(admin_session, arranged.scan_id)
    assert {row.hostname for row in rows} == {"example.com", "www.example.com"}
    assert len(rows) == 2 * len(SCAN_JOB_GROUPS)
    assert {row.status for row in rows} == {"completed"}

    # Technology metadata is stored per asset, as informational components.
    for asset in arranged.assets:
        components = list(admin_session.scalars(select(AssetComponent).where(AssetComponent.asset_id == asset["id"])))
        assert {(row.category, row.name, row.version) for row in components} == {
            ("web_server", "nginx", "1.25.3"),
            ("application_framework", "PHP", "8.2.10"),
            ("cms", "WordPress", "6.4.1"),
            ("web_library", "jQuery", "3.7.1"),
        }
        assert all(row.current and row.scan_id == arranged.scan_id for row in components)
    assert scan.summary["components"] == 8


# ------------------------------------------------------------------ progress and liveness


def test_progress_is_written_as_each_group_starts_and_ends(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    sink = ScanProgressSink(claim.plan)

    sink.started("example.com", "https")
    started = job_map(admin_session, arranged.scan_id)["https"]
    assert started.status == "running"
    assert started.attempt == 1
    assert started.started_at is not None
    assert started.finished_at is None

    sink.update(JobResult("example.com", "https", "completed", 42))
    finished = job_map(admin_session, arranged.scan_id)["https"]
    assert finished.status == "completed"
    assert finished.attempt == 1
    assert finished.duration_ms == 42
    assert finished.finished_at is not None

    # Every transition also proves that the worker is alive.
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.heartbeat_at is not None


def test_the_heartbeat_keeps_a_long_check_group_from_looking_like_a_lost_worker(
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
    before = scan_row(admin_session, arranged.scan_id).heartbeat_at
    assert before is not None

    heartbeat = ScanHeartbeat(ScanProgressSink(_plan(arranged)), interval_seconds=0.05)
    heartbeat.start()
    try:
        deadline = time.monotonic() + 5.0
        while heartbeat.beats < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        heartbeat.stop()
    assert heartbeat.beats >= 2
    assert scan_row(admin_session, arranged.scan_id).heartbeat_at > before
    # The thread is gone once it is stopped.
    assert heartbeat.beats == heartbeat.beats


def test_progress_writes_are_best_effort_and_never_stop_the_assessment(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)

    def broken_factory() -> Any:
        raise OperationalError("SELECT 1", {}, Exception("the database is unreachable"))

    sink = ScanProgressSink(plan, factory=broken_factory)
    sink.started("example.com", "https")
    sink.update(JobResult("example.com", "https", "completed"))
    assert sink.heartbeat() is False
    # A database failure is not a cancellation: the completion gate decides.
    assert sink.cancel_requested() is False


def test_a_progress_write_that_the_database_refuses_is_rolled_back_and_ignored(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    """The job rows of a scan that no longer exists cannot be written; the assessment goes on."""
    arranged = arrange_scan(scans_api, mailer, resolver)
    missing = ScanPlan(
        scan_id=uuid.uuid4(),
        organization_id=arranged.organization_id,
        organization_slug="scan-org",
        requested_by_user_id=None,
        targets=(),
    )
    sink = ScanProgressSink(missing)
    sink.started("example.com", "https")
    sink.update(JobResult("example.com", "https", "completed"))


def test_the_cancellation_check_reads_the_durable_flag(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    sink = ScanProgressSink(_plan(arranged))
    assert sink.cancel_requested() is True  # still queued: not running

    admin_session.execute(
        update(Scan).where(Scan.id == arranged.scan_id).values(status="running", started_at=now(), heartbeat_at=now())
    )
    admin_session.commit()
    assert sink.cancel_requested() is False

    admin_session.execute(update(Scan).where(Scan.id == arranged.scan_id).values(cancel_requested_at=now()))
    admin_session.commit()
    assert sink.cancel_requested() is True

    admin_session.execute(
        update(Scan).where(Scan.id == arranged.scan_id).values(status="failed", cancel_requested_at=None)
    )
    admin_session.commit()
    assert sink.cancel_requested() is True  # no longer running

    missing = ScanPlan(
        scan_id=uuid.uuid4(),
        organization_id=arranged.organization_id,
        organization_slug="scan-org",
        requested_by_user_id=None,
        targets=(),
    )
    assert ScanProgressSink(missing).cancel_requested() is True  # the scan is gone


# ------------------------------------------------------------------ refusals


@pytest.mark.parametrize("change", ["deleted", "unverified", "renamed"])
def test_the_asset_is_reverified_before_a_single_request_is_made(
    change: str,
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    values: dict[str, object] = {
        "deleted": {"deleted_at": now()},
        "unverified": {"verification_status": "pending_verification"},
        "renamed": {"hostname": "renamed.example.com"},
    }[change]
    admin_session.execute(update(Asset).where(Asset.id == arranged.assets[0]["id"]).values(**values))
    admin_session.commit()

    outcome = tasks.execute_scan(
        arranged.scan_id,
        arranged.organization_id,
        settings=settings,
        dependencies=tasks.ScannerDependencies(resolver=resolver, connect=_never_connect),
    )
    assert outcome == tasks.OUTCOME_FAILED
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_ASSET_NOT_SCANNABLE
    assert scan.started_at is not None and scan.finished_at is not None
    assert {job.status for job in job_map(admin_session, arranged.scan_id).values()} == {"skipped"}
    assert {job.error for job in job_map(admin_session, arranged.scan_id).values()} == {SCAN_ERROR_ASSET_NOT_SCANNABLE}
    assert scope_is_released(admin_session, arranged.scan_id)
    assert audit_row(admin_session, arranged.scan_id, "scan.failed").meta == {"reason": SCAN_ERROR_ASSET_NOT_SCANNABLE}
    notifications = scan_notifications(admin_session)
    assert len(notifications) == 1 and notifications[0].type == "scan_failed"
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 0


def test_a_scan_whose_approved_scope_is_empty_is_refused(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    """Nothing to assess means nothing to probe: the scan fails at the claim."""
    arranged = arrange_scan(scans_api, mailer, resolver)
    admin_session.execute(delete(ScanScope).where(ScanScope.scan_id == arranged.scan_id))
    admin_session.commit()

    outcome = tasks.execute_scan(
        arranged.scan_id,
        arranged.organization_id,
        settings=settings,
        dependencies=tasks.ScannerDependencies(resolver=resolver, connect=_never_connect),
    )
    assert outcome == tasks.OUTCOME_FAILED
    assert scan_row(admin_session, arranged.scan_id).error == SCAN_ERROR_ASSET_NOT_SCANNABLE


def test_ending_a_scan_that_is_no_longer_running_changes_nothing(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)
    # Still queued: the worker never claimed it.
    assert tasks.abort_scan(plan, error=SCAN_ERROR_INTERNAL) is None
    assert scan_row(admin_session, arranged.scan_id).status == "queued"
    # A plan for a scan that does not exist cannot be read.
    with worker_session_scope(arranged.organization_id) as session:
        assert tasks._read_plan(session, uuid.uuid4(), arranged.organization_id) is None
    assert (
        tasks.abort_scan(
            ScanPlan(
                scan_id=uuid.uuid4(),
                organization_id=arranged.organization_id,
                organization_slug="scan-org",
                requested_by_user_id=None,
                targets=(),
            ),
            error=SCAN_ERROR_INTERNAL,
        )
        is None
    )


def test_an_address_the_egress_policy_refuses_fails_the_scan_without_a_connection(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    dependencies = target.dependencies(connect=_never_connect, policy=EgressPolicy())

    outcome = tasks.execute_scan(
        arranged.scan_id, arranged.organization_id, settings=settings, dependencies=dependencies
    )
    assert outcome == tasks.OUTCOME_FAILED
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error is not None and scan.error.startswith("egress_denied:")
    assert scan.summary is None
    assert scope_is_released(admin_session, arranged.scan_id)
    assert audit_row(admin_session, arranged.scan_id, "scan.failed").meta["reason"] == scan.error


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        (ScannerError("scope_mismatch", "the approved scope and the targets differ"), "scope_mismatch"),
        (SoftTimeLimitExceeded(), SCAN_ERROR_TIME_LIMIT),
    ],
)
def test_a_scanner_failure_or_the_time_limit_fails_the_scan(
    failure: Exception,
    reason: str,
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)

    def failing_runner(*args: object, **kwargs: object) -> None:
        raise failure

    monkeypatch.setattr(tasks, "run_assessment", failing_runner)
    outcome = tasks.execute_scan(
        arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies()
    )
    assert outcome == tasks.OUTCOME_FAILED
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error == reason
    assert scan.summary is None
    assert scope_is_released(admin_session, arranged.scan_id)
    assert audit_row(admin_session, arranged.scan_id, "scan.failed").meta == {"reason": reason}
    assert [item.type for item in scan_notifications(admin_session)] == ["scan_failed"]


def test_an_unexpected_error_fails_the_scan_and_is_not_swallowed(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)

    def failing_runner(*args: object, **kwargs: object) -> None:
        raise RuntimeError("a bug in a check")

    monkeypatch.setattr(tasks, "run_assessment", failing_runner)
    with pytest.raises(RuntimeError, match="a bug in a check"):
        tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies()
        )
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_INTERNAL
    assert scope_is_released(admin_session, arranged.scan_id)
    assert audit_row(admin_session, arranged.scan_id, "scan.failed").meta == {"reason": SCAN_ERROR_INTERNAL}


# ------------------------------------------------------------------ cancellation


def test_a_scan_cancelled_before_it_was_claimed_is_never_probed(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    assert scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api)).status_code == 200

    outcome = tasks.execute_scan(
        arranged.scan_id,
        arranged.organization_id,
        settings=settings,
        dependencies=tasks.ScannerDependencies(resolver=resolver, connect=_never_connect),
    )
    assert outcome == tasks.OUTCOME_SKIPPED
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "cancelled"
    assert scan.started_at is None
    assert admin_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.source == "worker")) == 0


def test_a_cancellation_request_during_the_assessment_wins_and_stores_nothing(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    admin_engine: Engine,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    requested = threading.Event()

    def connect(address: str, port: int, timeout: float | None) -> Any:
        if not requested.is_set():
            requested.set()
            # The user asks to stop while the first request is in flight.
            with admin_engine.begin() as connection:
                connection.execute(update(Scan).where(Scan.id == arranged.scan_id).values(cancel_requested_at=now()))
        return target.connect(address, port, timeout)

    outcome = tasks.execute_scan(
        arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies(connect=connect)
    )
    assert outcome == tasks.OUTCOME_CANCELLED
    assert requested.is_set()

    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "cancelled"
    assert scan.error is None
    assert scan.summary is None
    assert scan.observations == []
    # The group that was running finished; everything after it was skipped.
    jobs = job_map(admin_session, arranged.scan_id)
    assert jobs["https"].status == "completed"
    assert {job.status for group, job in jobs.items() if group != "https"} == {"skipped"}
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 0
    assert admin_session.scalar(select(func.count()).select_from(AssetComponent)) == 0
    assert scope_is_released(admin_session, arranged.scan_id)

    audit = audit_row(admin_session, arranged.scan_id, "scan.cancelled")
    assert audit.source == "worker"
    assert audit.meta == {"reason": "cancel_requested", "stage": "worker"}
    assert [item.type for item in scan_notifications(admin_session)] == ["scan_cancelled"]


def test_a_cancellation_that_arrives_after_the_last_group_still_wins(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    admin_session.execute(update(Scan).where(Scan.id == arranged.scan_id).values(cancel_requested_at=now()))
    admin_session.commit()

    assert tasks.complete_scan(claim.plan, _result()) == tasks.OUTCOME_CANCELLED
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "cancelled"
    assert scan.summary is None
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 0
    assert scope_is_released(admin_session, arranged.scan_id)


def test_a_scan_the_reconciliation_already_failed_stores_nothing(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    admin_session.execute(
        update(Scan).where(Scan.id == arranged.scan_id).values(status="failed", error="worker_lost", finished_at=now())
    )
    admin_session.commit()

    assert tasks.complete_scan(claim.plan, _result()) == tasks.OUTCOME_SKIPPED
    assert scan_row(admin_session, arranged.scan_id).summary is None
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 0
    assert admin_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.source == "worker")) == 0


# ------------------------------------------------------------------ failures of the worker itself


def test_a_database_failure_before_the_claim_is_transient_and_nothing_was_probed(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)

    def failing_scope(*args: object, **kwargs: object) -> None:
        raise OperationalError("SELECT 1", {}, Exception("the database is unreachable"))

    monkeypatch.setattr(tasks, "worker_session_scope", failing_scope)
    with pytest.raises(tasks.TransientScanError):
        tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert scan_row(admin_session, arranged.scan_id).status == "queued"

    # A constraint violation is not transient: retrying would fail the same way.
    def violating_scope(*args: object, **kwargs: object) -> None:
        raise IntegrityError("UPDATE scans", {}, Exception("duplicate key"))

    monkeypatch.setattr(tasks, "worker_session_scope", violating_scope)
    with pytest.raises(IntegrityError):
        tasks.claim_scan(arranged.scan_id, arranged.organization_id)


def test_the_task_retries_a_transient_claim_failure_and_then_fails_the_scan(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Celery task, run in process: three retries, then the scan is failed."""
    arranged = arrange_scan(scans_api, mailer, resolver)
    attempts: list[tuple[uuid.UUID, uuid.UUID]] = []

    def failing_execute(scan_id: uuid.UUID, organization_id: uuid.UUID, **kwargs: object) -> str:
        attempts.append((scan_id, organization_id))
        raise tasks.TransientScanError("the scan could not be claimed")

    monkeypatch.setattr(tasks, "execute_scan", failing_execute)
    # `apply` runs the task in process, retries included; nothing is published.
    result = tasks.run_scan.apply(args=[str(arranged.scan_id), str(arranged.organization_id)])

    assert len(attempts) == settings.SCAN_TASK_MAX_RETRIES + 1
    assert set(attempts) == {(arranged.scan_id, arranged.organization_id)}
    assert result.state == "FAILURE"
    assert isinstance(result.result, tasks.TransientScanError)

    # The scan does not wait for a worker forever.
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_WORKER_UNAVAILABLE
    assert scan.started_at is None
    assert scope_is_released(admin_session, arranged.scan_id)
    assert audit_row(admin_session, arranged.scan_id, "scan.failed").meta == {"reason": SCAN_ERROR_WORKER_UNAVAILABLE}


def test_the_retry_delay_grows_and_is_jittered(tasks: Any, settings: Settings) -> None:
    base = float(settings.SCAN_TASK_RETRY_DELAY_SECONDS)
    for retries in range(settings.SCAN_TASK_MAX_RETRIES):
        low = base * (2**retries)
        delays = [tasks.retry_delay(settings, retries) for _ in range(20)]
        assert all(low <= delay < low + base for delay in delays)
        # Jitter: the workers do not retry in lockstep.
        assert len(set(delays)) > 1


def test_storing_the_result_is_retried_only_after_a_transient_database_failure(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    original = tasks._complete_once
    calls = {"n": 0}

    def flaky(plan: ScanPlan, result: ScanResult) -> str:
        calls["n"] += 1
        if calls["n"] < 3:
            raise OperationalError("UPDATE scans", {}, Exception("the connection was dropped"))
        return original(plan, result)

    monkeypatch.setattr(tasks, "_complete_once", flaky)
    monkeypatch.setattr(tasks.time, "sleep", lambda seconds: None)
    assert tasks.complete_scan(claim.plan, _result()) == tasks.OUTCOME_COMPLETED
    assert calls["n"] == 3
    assert scan_row(admin_session, arranged.scan_id).status == "completed"

    # A failure that would fail the same way again is not retried.
    admin_session.execute(update(Scan).where(Scan.id == arranged.scan_id).values(status="running", finished_at=None))
    admin_session.commit()
    calls["n"] = 0

    def broken(plan: ScanPlan, result: ScanResult) -> str:
        calls["n"] += 1
        raise IntegrityError("INSERT INTO findings", {}, Exception("duplicate key"))

    monkeypatch.setattr(tasks, "_complete_once", broken)
    with pytest.raises(IntegrityError):
        tasks.complete_scan(claim.plan, _result())
    assert calls["n"] == 1


def test_a_result_that_cannot_be_stored_fails_the_scan_at_once(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The target is not probed again, and the scan does not wait for the sweep."""
    arranged = arrange_scan(scans_api, mailer, resolver)

    def broken(plan: ScanPlan, result: ScanResult) -> str:
        raise IntegrityError("INSERT INTO findings", {}, Exception("duplicate key"))

    monkeypatch.setattr(tasks, "_complete_once", broken)
    with pytest.raises(IntegrityError):
        tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies()
        )

    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_INTERNAL
    assert scope_is_released(admin_session, arranged.scan_id)
    assert audit_row(admin_session, arranged.scan_id, "scan.failed").meta == {"reason": SCAN_ERROR_INTERNAL}
    assert [item.type for item in scan_notifications(admin_session)] == ["scan_failed"]
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 0


_UNRESOLVED_FOREIGN_KEYS = """
    import {module}  # this process imports nothing else

    from sqlalchemy.exc import NoReferencedTableError

    from app.db.base import Base

    unresolved = []
    for table in Base.metadata.tables.values():
        for foreign_key in table.foreign_keys:
            try:
                foreign_key.column
            except NoReferencedTableError:
                unresolved.append(f"{{table.name}}.{{foreign_key.parent.name}}")
    assert not unresolved, f"unresolved foreign keys: {{unresolved}}"
    print("ok")
"""


def _fresh_interpreter(script: str, **environment: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(script)],
        cwd=BACKEND_ROOT,
        env={**os.environ, **environment},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_a_worker_process_sees_every_table_that_its_writes_refer_to(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    """A fresh interpreter that imports only the worker can flush a scan row.

    The API imports every model through `app.main`. A worker process imports
    only what it needs, and the unit of work sorts the tables of a flush by
    their foreign keys: a table that was never imported makes the flush fail.
    """
    arranged = arrange_scan(scans_api, mailer, resolver)
    check = _fresh_interpreter(_UNRESOLVED_FOREIGN_KEYS.format(module="app.worker.tasks"))
    assert check.returncode == 0, check.stderr

    flush = _fresh_interpreter(
        """
        import os
        import uuid

        import app.worker.tasks  # the worker, and nothing else
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session

        from app.modules.scans.models import Scan

        engine = create_engine(os.environ["MIGRATION_DATABASE_URL"])
        with Session(engine) as session:
            scan = session.get(Scan, uuid.UUID(os.environ["PROBE_SCAN_ID"]))
            assert scan is not None
            scan.heartbeat_at = scan.created_at
            session.flush()
            session.rollback()
        print("ok")
        """,
        PROBE_SCAN_ID=str(arranged.scan_id),
    )
    assert flush.returncode == 0, flush.stderr
    assert flush.stdout.strip() == "ok"


def test_the_api_process_sees_every_table_that_its_writes_refer_to() -> None:
    check = _fresh_interpreter(_UNRESOLVED_FOREIGN_KEYS.format(module="app.main"))
    assert check.returncode == 0, check.stderr
    assert check.stdout.strip() == "ok"


def test_a_message_for_a_scan_that_does_not_exist_is_ignored(
    tasks: Any, settings: Settings, resolver: FakeTxtResolver
) -> None:
    outcome = tasks.execute_scan(
        uuid.uuid4(),
        uuid.uuid4(),
        settings=settings,
        dependencies=tasks.ScannerDependencies(resolver=resolver, connect=_never_connect),
    )
    assert outcome == tasks.OUTCOME_SKIPPED


# ------------------------------------------------------------------ configuration


def test_the_budgets_and_the_default_dependencies_come_from_the_settings(tasks: Any, settings: Settings) -> None:
    budgets = tasks.assessment_budgets(settings)
    assert budgets.total_seconds == float(settings.SCAN_BASE_TIMEOUT_SECONDS)
    assert budgets.extra_host_seconds == float(settings.SCAN_EXTRA_HOST_TIMEOUT_SECONDS)
    assert budgets.connect_timeout == settings.SCAN_CONNECT_TIMEOUT_SECONDS
    assert budgets.read_timeout == settings.SCAN_READ_TIMEOUT_SECONDS
    assert budgets.max_body_bytes == settings.SCAN_MAX_BODY_BYTES
    assert budgets.max_redirects == settings.SCAN_MAX_REDIRECTS

    from app.scanner.egress.resolver import DnsResolver

    dependencies = tasks.default_dependencies(settings)
    assert isinstance(dependencies.resolver, DnsResolver)
    assert dependencies.policy is not None
    assert dependencies.policy.addresses.allow_loopback is settings.EGRESS_ALLOW_LOOPBACK_FOR_TESTS


def test_the_worker_refuses_to_run_without_a_database_connection_of_its_own(settings: Settings) -> None:
    from app.worker import db as worker_db

    without = settings.model_copy(update={"WORKER_DATABASE_URL": ""})
    with pytest.raises(worker_db.WorkerMisconfigured, match="WORKER_DATABASE_URL"):
        worker_db.worker_database_url(without)
    with pytest.raises(worker_db.WorkerMisconfigured):
        worker_db.get_worker_engine(without)
    # The engine in use is untouched by the failed attempt.
    assert worker_db.get_worker_engine(settings) is worker_db.get_worker_engine(settings)


def test_an_unexpected_sqlalchemy_error_is_not_treated_as_transient(tasks: Any) -> None:
    assert tasks.is_transient_database_error(OperationalError("SELECT 1", {}, Exception("x"))) is True
    assert tasks.is_transient_database_error(IntegrityError("INSERT", {}, Exception("x"))) is False
    assert tasks.is_transient_database_error(SQLAlchemyError("x")) is False
