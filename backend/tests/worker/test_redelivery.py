"""Redelivery, lost workers, broker outages, and the periodic reconciliation (WP5-B).

Delivery is at-least-once, so every message may arrive more than once. The
properties under test:

* a message that is delivered again never starts a second assessment and never
  re-probes a target;
* a worker that dies after claiming a scan is not replaced by a redelivery: the
  reconciliation fails the scan once its heartbeat is too old;
* a queued scan whose message the broker lost is published again, and a
  duplicate publication is refused by the claim gate;
* a scan that is being stored and a cancellation that arrives at the same moment
  end in exactly one of two ways: stored completely, or cancelled with nothing
  stored.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import (
    AI_QUEUE,
    ANALYZE_FINDINGS_TASK,
    GENERATE_REPORT_TASK,
    RECONCILE_SCANS_TASK,
    RUN_SCAN_TASK,
    SCAN_ERROR_WORKER_LOST,
    START_DUE_MONITORS_TASK,
)
from app.modules.audit.models import AuditLog
from app.modules.findings.models import Finding
from app.modules.scans.models import Scan
from app.scanner.checks import GROUP_ORDER
from app.scanner.models import FindingCandidate, HostResult, JobResult, ScanResult
from app.scanner.rules import CATALOG_VERSION
from app.worker.celery_app import (
    BrokerUnavailable,
    clear_dispatched,
    configure_celery,
    dispatch_marker_present,
    dispatch_marker_ttl,
    enqueue_scan,
    mark_dispatched,
)
from tests.support.factories import now
from tests.support.http import login
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    ScanFixture,
    arrange_scan,
    audit_row,
    cancel_url,
    csrf,
    job_map,
    job_rows,
    never_connect,
    scan_notifications,
    scan_row,
    scope_is_released,
    start_scan,
    wait_for_blocked_lock,
)

pytestmark = pytest.mark.integration

STARTED = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
UNREACHABLE_BROKER = "redis://127.0.0.1:1/0"


def _result(hostname: str = "example.com") -> ScanResult:
    """A finished assessment with one finding, as the store step would receive it."""
    host = HostResult(hostname=hostname, assessed_url=f"https://{hostname}/", https_available=True)
    host.findings.append(
        FindingCandidate(
            rule_id="HTTP-003",
            host=hostname,
            discriminator="",
            evidence={"header": "strict-transport-security", "present": False},
        )
    )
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


def _blind(tasks: Any, resolver: FakeTxtResolver) -> Any:
    """Dependencies that fail the test if a connection is made."""
    return tasks.ScannerDependencies(resolver=resolver, connect=never_connect)


def _age_heartbeat(admin_session: Session, scan_id: object, seconds: int) -> None:
    admin_session.execute(
        update(Scan).where(Scan.id == scan_id).values(heartbeat_at=func.now() - text(f"interval '{seconds} seconds'"))
    )
    admin_session.commit()


def _age_creation(admin_session: Session, scan_id: object, seconds: int) -> None:
    admin_session.execute(
        update(Scan).where(Scan.id == scan_id).values(created_at=func.now() - text(f"interval '{seconds} seconds'"))
    )
    admin_session.commit()


# ------------------------------------------------------------------ redelivery


def test_a_message_delivered_again_after_a_completed_scan_finds_nothing_to_claim(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    assert (
        tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies()
        )
        == tasks.OUTCOME_COMPLETED
    )
    finished = scan_row(admin_session, arranged.scan_id)
    connections = len(target.connections)
    findings = len(list(admin_session.scalars(select(Finding))))

    # The same message arrives again (the worker lost its connection before acknowledging it).
    outcome = tasks.execute_scan(
        arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies()
    )
    assert outcome == tasks.OUTCOME_SKIPPED
    assert len(target.connections) == connections

    again = scan_row(admin_session, arranged.scan_id)
    assert (again.status, again.finished_at, again.summary) == (finished.status, finished.finished_at, finished.summary)
    assert len(list(admin_session.scalars(select(Finding)))) == findings
    assert len(scan_notifications(admin_session)) == 1


def test_two_deliveries_of_one_message_start_one_assessment(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    entered = threading.Event()
    release = threading.Event()

    def connect(address: str, port: int, timeout: float | None) -> Any:
        entered.set()
        assert release.wait(30), "the first delivery was never released"
        return target.connect(address, port, timeout)

    outcomes: list[str] = []
    first = threading.Thread(
        target=lambda: outcomes.append(
            tasks.execute_scan(
                arranged.scan_id,
                arranged.organization_id,
                settings=settings,
                dependencies=target.dependencies(connect=connect),
            )
        )
    )
    first.start()
    try:
        assert entered.wait(30), "the first delivery never reached the target"
        # While the first worker is assessing, the broker delivers the same message again.
        before = len(target.connections)
        second = tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=_blind(tasks, resolver)
        )
        assert second == tasks.OUTCOME_SKIPPED
        assert len(target.connections) == before
    finally:
        release.set()
    first.join(60)

    assert outcomes == [tasks.OUTCOME_COMPLETED]
    assert scan_row(admin_session, arranged.scan_id).status == "completed"
    assert scan_notifications(admin_session)[0].type == "scan_completed"


@pytest.mark.parametrize("status", ["cancelled", "failed"])
def test_a_message_for_a_scan_that_has_ended_finds_nothing_to_claim(
    status: str,
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    admin_session.execute(update(Scan).where(Scan.id == arranged.scan_id).values(status=status, finished_at=now()))
    admin_session.commit()

    outcome = tasks.execute_scan(
        arranged.scan_id, arranged.organization_id, settings=settings, dependencies=_blind(tasks, resolver)
    )
    assert outcome == tasks.OUTCOME_SKIPPED
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == status
    assert scan.started_at is None
    assert admin_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.source == "worker")) == 0


def test_a_message_delivered_again_after_the_claim_never_re_probes_the_target(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    assert claim.asset_error is None
    assert scan_row(admin_session, arranged.scan_id).status == "running"

    # A duplicate publication, delivered while the first worker holds the scan.
    again = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert again.plan is None
    assert (
        tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=_blind(tasks, resolver)
        )
        == tasks.OUTCOME_SKIPPED
    )
    assert scan_row(admin_session, arranged.scan_id).status == "running"


# ------------------------------------------------------------------ a lost worker


def test_a_worker_that_dies_mid_scan_is_not_replaced_and_is_failed_by_the_reconciliation(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    running = scan_row(admin_session, arranged.scan_id)
    assert running.status == "running" and running.heartbeat_at is not None

    # The worker process is killed. Its message goes back to the queue and is delivered again.
    assert (
        tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=_blind(tasks, resolver)
        )
        == tasks.OUTCOME_SKIPPED
    )
    assert scan_row(admin_session, arranged.scan_id).status == "running"

    # Nobody heartbeats any more. After the stale window the sweep fails the scan.
    _age_heartbeat(admin_session, arranged.scan_id, settings.SCAN_STALE_AFTER_SECONDS + 60)
    published: list[tuple[Any, ...]] = []
    report = tasks.reconcile_stale_scans(
        settings=settings, enqueue=lambda *args, **kwargs: published.append((args, kwargs))
    )
    assert report == tasks.ReconcileReport(examined=1, failed=1, requeued=0)
    assert published == []

    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_WORKER_LOST
    assert scan.finished_at is not None
    assert scan.summary is None
    assert {job.status for job in job_rows(admin_session, arranged.scan_id)} == {"skipped"}
    assert {job.error for job in job_rows(admin_session, arranged.scan_id)} == {SCAN_ERROR_WORKER_LOST}
    assert scope_is_released(admin_session, arranged.scan_id)
    audit = audit_row(admin_session, arranged.scan_id, "scan.failed")
    assert audit.source == "worker"
    assert audit.meta == {"reason": SCAN_ERROR_WORKER_LOST}
    assert [item.type for item in scan_notifications(admin_session)] == ["scan_failed"]

    # The sweep is idempotent, and a redelivery after it does nothing.
    assert (
        tasks.reconcile_stale_scans(settings=settings, enqueue=lambda *args, **kwargs: None) == tasks.ReconcileReport()
    )
    assert (
        tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=_blind(tasks, resolver)
        )
        == tasks.OUTCOME_SKIPPED
    )
    assert len(scan_notifications(admin_session)) == 1


def test_a_scan_whose_worker_heartbeats_is_never_failed(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The tenant re-check decides: a candidate whose heartbeat became fresh is left alone."""
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    candidate = tasks.StaleCandidate(
        organization_id=arranged.organization_id, scan_id=arranged.scan_id, status="running"
    )
    monkeypatch.setattr(tasks, "_stale_candidates", lambda settings: [candidate])

    report = tasks.reconcile_stale_scans(settings=settings, enqueue=lambda *args, **kwargs: None)
    assert report == tasks.ReconcileReport(examined=1, failed=0, requeued=0)
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "running"
    assert scan.error is None
    assert not scope_is_released(admin_session, arranged.scan_id)
    assert scan_notifications(admin_session) == []


def test_a_scan_the_sweep_cannot_see_any_more_is_left_alone(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None
    _age_heartbeat(admin_session, arranged.scan_id, settings.SCAN_STALE_AFTER_SECONDS + 60)
    # The scan ended between the candidate lookup and the tenant re-check.
    admin_session.execute(update(Scan).where(Scan.id == arranged.scan_id).values(status="completed", finished_at=now()))
    admin_session.commit()
    candidate = tasks.StaleCandidate(
        organization_id=arranged.organization_id, scan_id=arranged.scan_id, status="running"
    )
    monkeypatch.setattr(tasks, "_stale_candidates", lambda settings: [candidate])

    report = tasks.reconcile_stale_scans(settings=settings, enqueue=lambda *args, **kwargs: None)
    assert report == tasks.ReconcileReport(examined=1, failed=0, requeued=0)
    assert scan_row(admin_session, arranged.scan_id).status == "completed"


# ------------------------------------------------------------------ a lost message


def test_a_queued_scan_the_broker_lost_is_published_again(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    clean_redis: None,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    _age_creation(admin_session, arranged.scan_id, settings.SCAN_STALE_AFTER_SECONDS + 60)
    assert dispatch_marker_present(arranged.scan_id, settings=settings) is False

    published: list[tuple[Any, ...]] = []
    report = tasks.reconcile_stale_scans(
        settings=settings, enqueue=lambda *args, **kwargs: published.append((args, kwargs))
    )
    assert report == tasks.ReconcileReport(examined=1, failed=0, requeued=1)
    assert [args for args, _ in published] == [(arranged.scan_id, arranged.organization_id)]
    assert published[0][1] == {"settings": settings}
    # Re-publishing does not change the scan: it is still waiting for a worker.
    assert scan_row(admin_session, arranged.scan_id).status == "queued"

    # The re-published message is delivered, and the scan runs once.
    assert (
        tasks.execute_scan(
            arranged.scan_id, arranged.organization_id, settings=settings, dependencies=target.dependencies()
        )
        == tasks.OUTCOME_COMPLETED
    )
    assert scan_row(admin_session, arranged.scan_id).status == "completed"


def test_a_queued_scan_whose_message_is_still_in_the_queue_is_not_published_again(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    clean_redis: None,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    _age_creation(admin_session, arranged.scan_id, settings.SCAN_STALE_AFTER_SECONDS + 60)
    mark_dispatched(arranged.scan_id, settings=settings)

    published: list[tuple[Any, ...]] = []
    report = tasks.reconcile_stale_scans(
        settings=settings, enqueue=lambda *args, **kwargs: published.append((args, kwargs))
    )
    assert report == tasks.ReconcileReport()
    assert published == []


def test_a_recent_queued_scan_is_not_a_candidate(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    settings: Settings,
    clean_redis: None,
) -> None:
    arrange_scan(scans_api, mailer, resolver)
    published: list[tuple[Any, ...]] = []
    report = tasks.reconcile_stale_scans(
        settings=settings, enqueue=lambda *args, **kwargs: published.append((args, kwargs))
    )
    assert report == tasks.ReconcileReport()
    assert published == []


def test_the_dispatch_marker_round_trips_and_forgets_the_scan_once_it_is_claimed(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    settings: Settings,
    clean_redis: None,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    assert (
        dispatch_marker_ttl(settings)
        == settings.SCAN_STALE_AFTER_SECONDS + 2 * settings.SCAN_RECONCILE_INTERVAL_SECONDS
    )
    assert dispatch_marker_present(arranged.scan_id, settings=settings) is False

    mark_dispatched(arranged.scan_id, settings=settings)
    assert dispatch_marker_present(arranged.scan_id, settings=settings) is True
    # Another organization's scan, and an unknown one, are unaffected.
    assert dispatch_marker_present(uuid.uuid4(), settings=settings) is False

    clear_dispatched(arranged.scan_id, settings=settings)
    assert dispatch_marker_present(arranged.scan_id, settings=settings) is False


def test_without_redis_the_marker_is_unknown_and_the_claim_gate_decides(
    settings: Settings,
) -> None:
    unreachable = settings.model_copy(update={"REDIS_URL": UNREACHABLE_BROKER, "CELERY_BROKER_URL": ""})
    scan_id = uuid.uuid4()
    # Recording the marker is best effort; reading it back says "not known", so the
    # sweep publishes again and the claim gate refuses the duplicate.
    mark_dispatched(scan_id, settings=unreachable)
    assert dispatch_marker_present(scan_id, settings=unreachable) is False
    clear_dispatched(scan_id, settings=unreachable)


# ------------------------------------------------------------------ broker outages


def test_publishing_to_an_unreachable_broker_is_reported_at_once(settings: Settings) -> None:
    unreachable = settings.model_copy(update={"REDIS_URL": UNREACHABLE_BROKER, "CELERY_BROKER_URL": ""})
    configure_celery(unreachable)
    try:
        started = time.monotonic()
        with pytest.raises(BrokerUnavailable):
            enqueue_scan(uuid.uuid4(), uuid.uuid4(), settings=unreachable)
        # The publish is not retried behind the caller's back.
        assert time.monotonic() - started < 30
    finally:
        configure_celery(settings)


def test_a_sweep_that_cannot_publish_leaves_the_scan_queued_for_the_next_sweep(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
    clean_redis: None,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    _age_creation(admin_session, arranged.scan_id, settings.SCAN_STALE_AFTER_SECONDS + 60)

    def failing_enqueue(*args: object, **kwargs: object) -> str:
        raise BrokerUnavailable("the assessment could not be queued")

    with pytest.raises(BrokerUnavailable):
        tasks.reconcile_stale_scans(settings=settings, enqueue=failing_enqueue)
    assert scan_row(admin_session, arranged.scan_id).status == "queued"
    assert scan_notifications(admin_session) == []


def test_the_periodic_task_returns_what_the_sweep_did(tasks: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tasks, "reconcile_stale_scans", lambda: tasks.ReconcileReport(examined=3, failed=1, requeued=2))
    result = tasks.reconcile_stale_scans_task.apply()
    assert result.get() == {"examined": 3, "failed": 1, "requeued": 2}


def test_the_celery_configuration_matches_the_settings(tasks: Any, settings: Settings) -> None:
    from app.worker.celery_app import celery_configuration

    configuration = celery_configuration(settings)
    assert configuration["broker_url"] == settings.broker_url
    assert configuration["task_default_queue"] == settings.SCAN_QUEUE
    assert configuration["task_routes"] == {
        RUN_SCAN_TASK: {"queue": settings.SCAN_QUEUE},
        RECONCILE_SCANS_TASK: {"queue": settings.MAINTENANCE_QUEUE},
        START_DUE_MONITORS_TASK: {"queue": settings.MAINTENANCE_QUEUE},
        GENERATE_REPORT_TASK: {"queue": settings.REPORTS_QUEUE},
        ANALYZE_FINDINGS_TASK: {"queue": AI_QUEUE},
    }
    # At-least-once delivery, with a visibility timeout longer than the hard time limit.
    assert configuration["task_acks_late"] is True
    assert configuration["task_reject_on_worker_lost"] is True
    assert configuration["task_acks_on_failure_or_timeout"] is True
    assert configuration["broker_transport_options"]["visibility_timeout"] == settings.SCAN_VISIBILITY_TIMEOUT_SECONDS
    assert settings.SCAN_VISIBILITY_TIMEOUT_SECONDS > settings.SCAN_HARD_TIME_LIMIT_SECONDS
    assert configuration["worker_prefetch_multiplier"] == 1
    assert configuration["worker_concurrency"] == settings.WORKER_CONCURRENCY
    assert configuration["task_always_eager"] is settings.CELERY_TASK_ALWAYS_EAGER

    schedule = configuration["beat_schedule"]["reconcile-stale-scans"]
    assert schedule["task"] == RECONCILE_SCANS_TASK
    assert schedule["schedule"] == float(settings.SCAN_RECONCILE_INTERVAL_SECONDS)
    assert schedule["options"]["queue"] == settings.MAINTENANCE_QUEUE
    assert schedule["options"]["expires"] == settings.SCAN_RECONCILE_INTERVAL_SECONDS

    schedule = configuration["beat_schedule"]["start-due-monitors"]
    assert schedule["task"] == START_DUE_MONITORS_TASK
    assert schedule["schedule"] == float(settings.MONITOR_SWEEP_INTERVAL_SECONDS)
    assert schedule["options"]["queue"] == settings.MAINTENANCE_QUEUE

    # The task itself carries the time limits.
    assert tasks.run_scan.soft_time_limit == settings.SCAN_SOFT_TIME_LIMIT_SECONDS
    assert tasks.run_scan.time_limit == settings.SCAN_HARD_TIME_LIMIT_SECONDS
    assert tasks.run_scan.acks_late is True

    # The report task runs on its own queue, with its own time limits, and its
    # visibility timeout covers it as well (WP9).
    from app.worker import report_tasks

    assert report_tasks.generate_report.soft_time_limit == settings.REPORT_SOFT_TIME_LIMIT_SECONDS
    assert report_tasks.generate_report.time_limit == settings.REPORT_HARD_TIME_LIMIT_SECONDS
    assert report_tasks.generate_report.acks_late is True
    assert report_tasks.generate_report.name == GENERATE_REPORT_TASK
    assert settings.SCAN_VISIBILITY_TIMEOUT_SECONDS > settings.REPORT_HARD_TIME_LIMIT_SECONDS


# ------------------------------------------------------------------ races


def test_a_cancellation_that_arrives_while_the_result_is_stored_waits_for_the_row_lock(
    tasks: Any,
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    admin_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Storing the result holds the scan row: the cancellation waits, then finds it finished."""
    arranged = arrange_scan(scans_api, mailer, resolver)
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None

    # The same user, in a second client: the cancellation is a real API request.
    second_client = make_client()
    assert login(second_client, arranged.email).status_code == 200

    entered = threading.Event()
    release = threading.Event()
    original = tasks.persist_result

    def blocking_persist(session: Session, plan: Any, result: ScanResult) -> Any:
        entered.set()
        assert release.wait(30), "the store step was never released"
        return original(session, plan, result)

    monkeypatch.setattr(tasks, "persist_result", blocking_persist)
    outcomes: list[str] = []
    worker = threading.Thread(target=lambda: outcomes.append(tasks.complete_scan(claim.plan, _result())))
    worker.start()
    responses: list[Any] = []
    canceller: threading.Thread | None = None
    try:
        assert entered.wait(30), "the store step never started"
        # The user asks to stop while the worker is writing the findings.
        canceller = threading.Thread(
            target=lambda: responses.append(
                second_client.post(cancel_url(arranged.scan_id), headers=csrf(second_client))
            )
        )
        canceller.start()
        assert wait_for_blocked_lock(admin_engine), "the cancellation never waited for the scan row"
    finally:
        release.set()
    worker.join(60)
    assert canceller is not None
    canceller.join(60)

    # The store step won: everything is stored, and the cancellation is refused.
    assert outcomes == [tasks.OUTCOME_COMPLETED]
    assert [response.status_code for response in responses] == [409]
    assert responses[0].json()["error"]["code"] == "scan_not_cancellable"
    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "completed"
    assert scan.cancel_requested_at is None
    assert scan.summary is not None
    assert scan.summary["findings"]["total"] == 1
    assert [row.rule_id for row in admin_session.scalars(select(Finding))] == ["HTTP-003"]
    assert audit_row(admin_session, arranged.scan_id, "scan.completed").source == "worker"
    assert [item.type for item in scan_notifications(admin_session)] == ["scan_completed"]
    assert scope_is_released(admin_session, arranged.scan_id)


def test_a_new_scan_may_take_the_hostname_the_moment_the_worker_releases_it(
    tasks: Any,
    target: ScanFixture,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    asset_id = arranged.assets[0]["id"]
    claim = tasks.claim_scan(arranged.scan_id, arranged.organization_id)
    assert claim.plan is not None

    # While the scan runs, the hostname is held.
    refused = start_scan(scans_api, asset_id)
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "scan_already_active"

    assert tasks.complete_scan(claim.plan, _result()) == tasks.OUTCOME_COMPLETED
    # It is free again as soon as the worker has stored the result.
    accepted = start_scan(scans_api, asset_id)
    assert accepted.status_code == 201, accepted.text
    assert {job.status for job in job_map(admin_session, accepted.json()["id"]).values()} == {"queued"}


def test_a_scan_that_never_started_can_be_failed_by_the_worker(
    tasks: Any,
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    from app.core.constants import SCAN_ERROR_WORKER_UNAVAILABLE

    arranged = arrange_scan(scans_api, mailer, resolver)
    assert (
        tasks.fail_queued_scan(arranged.scan_id, arranged.organization_id, error=SCAN_ERROR_WORKER_UNAVAILABLE) is True
    )

    scan = scan_row(admin_session, arranged.scan_id)
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_WORKER_UNAVAILABLE
    assert scan.started_at is None
    assert {job.status for job in job_map(admin_session, arranged.scan_id).values()} == {"skipped"}
    assert scope_is_released(admin_session, arranged.scan_id)
    assert [item.type for item in scan_notifications(admin_session)] == ["scan_failed"]

    # A second attempt changes nothing: the scan is no longer queued.
    assert (
        tasks.fail_queued_scan(arranged.scan_id, arranged.organization_id, error=SCAN_ERROR_WORKER_UNAVAILABLE) is False
    )
    assert len(scan_notifications(admin_session)) == 1
