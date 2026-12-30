"""The Celery application for the assessment and report worker (WP5-B, WP9).

    celery -A app.worker.celery_app:celery_app worker -Q scans,maintenance,reports,ai --concurrency 1
    celery -A app.worker.celery_app:celery_app beat

Four queues:

* `scans` carries `scans.run_scan`. A message names one scan and the
  organization that owns it; everything else (the approved scope, the targets)
  is read from the database inside the worker's own tenant-scoped transaction.
* `maintenance` carries `scans.reconcile_stale`, the periodic sweep that fails
  scans whose worker was lost and re-publishes queued scans whose message the
  broker lost. It has a queue of its own so that the sweep can run on a second
  worker process (`-Q maintenance`) and is never queued behind assessments on
  the `scans` queue. With a single worker at concurrency 1 the sweep runs
  between two assessments.
* `reports` carries `reports.generate` (WP9). A message names one report row
  and its organization; the task reads the assessment from the database inside
  the worker's own tenant-scoped transaction, builds the PDF, and stores it. It
  has a queue of its own so that a report never waits behind an assessment.
* `ai` carries `ai.analyze_findings`, when the operator has set up the AI
  analyst. Only its worker needs the key of the AI service.

Delivery is at-least-once (`task_acks_late`) with a visibility timeout longer
than the hard time limit, so a healthy assessment is never redelivered, and
`task_reject_on_worker_lost` returns the message of a killed worker process to
the queue. Redelivery is safe because the task claims its scan with a single
conditional update and never re-probes a scan that has already started.

The API publishes through `enqueue_scan`, `enqueue_report`, and `enqueue_analysis`, which never
retry: a broker outage is reported to the caller at once instead of hiding
behind a retry loop.
"""

from __future__ import annotations

import contextlib
from typing import Any
from uuid import UUID

import redis
from celery import Celery
from kombu.exceptions import KombuError

from app.core.config import Settings, get_settings
from app.core.constants import (
    AI_HARD_TIME_LIMIT_SECONDS,
    AI_QUEUE,
    AI_SOFT_TIME_LIMIT_SECONDS,
    ANALYZE_FINDINGS_TASK,
    GENERATE_REPORT_TASK,
    RECONCILE_SCANS_TASK,
    RUN_SCAN_TASK,
    START_DUE_MONITORS_TASK,
)

# Redis key that records "a message for this scan is believed to be in the
# queue". It only suppresses duplicate re-publication by the reconciliation;
# correctness never depends on it, because a duplicate delivery is refused by
# the claim gate.
DISPATCH_KEY = "cybershield:scan:dispatched:{scan_id}"


class BrokerUnavailable(RuntimeError):
    """The task could not be published to the broker."""


def celery_configuration(settings: Settings) -> dict[str, Any]:
    """Every Celery setting the worker runs with, derived from the application settings."""
    return {
        "broker_url": settings.broker_url,
        "result_backend": settings.result_backend,
        "broker_connection_timeout": 5.0,
        "broker_connection_retry_on_startup": True,
        # `acks_late` redelivers an unacknowledged message after this timeout.
        "broker_transport_options": {"visibility_timeout": settings.SCAN_VISIBILITY_TIMEOUT_SECONDS},
        "task_serializer": "json",
        "accept_content": ["json"],
        "result_serializer": "json",
        "timezone": "UTC",
        "enable_utc": True,
        "task_default_queue": settings.SCAN_QUEUE,
        "task_routes": {
            RUN_SCAN_TASK: {"queue": settings.SCAN_QUEUE},
            RECONCILE_SCANS_TASK: {"queue": settings.MAINTENANCE_QUEUE},
            START_DUE_MONITORS_TASK: {"queue": settings.MAINTENANCE_QUEUE},
            GENERATE_REPORT_TASK: {"queue": settings.REPORTS_QUEUE},
            ANALYZE_FINDINGS_TASK: {"queue": AI_QUEUE},
        },
        "task_acks_late": True,
        "task_reject_on_worker_lost": True,
        "task_acks_on_failure_or_timeout": True,
        "task_track_started": True,
        "task_ignore_result": True,
        "task_always_eager": settings.CELERY_TASK_ALWAYS_EAGER,
        "task_eager_propagates": False,
        "worker_prefetch_multiplier": 1,
        "worker_concurrency": settings.WORKER_CONCURRENCY,
        "worker_cancel_long_running_tasks_on_connection_loss": True,
        "worker_hijack_root_logger": False,
        "worker_enable_remote_control": False,
        "worker_send_task_events": False,
        "beat_schedule": {
            "reconcile-stale-scans": {
                "task": RECONCILE_SCANS_TASK,
                "schedule": float(settings.SCAN_RECONCILE_INTERVAL_SECONDS),
                "options": {
                    "queue": settings.MAINTENANCE_QUEUE,
                    # A sweep that could not run in time is not worth running late.
                    "expires": settings.SCAN_RECONCILE_INTERVAL_SECONDS,
                },
            },
            "start-due-monitors": {
                "task": START_DUE_MONITORS_TASK,
                "schedule": float(settings.MONITOR_SWEEP_INTERVAL_SECONDS),
                "options": {
                    "queue": settings.MAINTENANCE_QUEUE,
                    "expires": settings.MONITOR_SWEEP_INTERVAL_SECONDS,
                },
            },
        },
    }


def build_celery_app(settings: Settings | None = None) -> Celery:
    app = Celery(
        "cybershield",
        include=(
            "app.worker.tasks",
            "app.worker.report_tasks",
            "app.worker.monitor_tasks",
            "app.worker.ai_tasks",
        ),
    )
    app.conf.update(celery_configuration(settings or get_settings()))
    return app


celery_app = build_celery_app()


def configure_celery(settings: Settings) -> None:
    """Re-apply the configuration (tests change the settings after import)."""
    celery_app.conf.update(celery_configuration(settings))


def enqueue_scan(scan_id: UUID | str, organization_id: UUID | str, *, settings: Settings | None = None) -> str:
    """Publish one assessment and return its task id.

    Raises `BrokerUnavailable` when the broker cannot be reached. The publish is
    not retried: the caller reports the outage instead of holding the request.
    """
    settings = settings or get_settings()
    try:
        result = celery_app.send_task(
            RUN_SCAN_TASK,
            args=[str(scan_id), str(organization_id)],
            queue=settings.SCAN_QUEUE,
            soft_time_limit=settings.SCAN_SOFT_TIME_LIMIT_SECONDS,
            time_limit=settings.SCAN_HARD_TIME_LIMIT_SECONDS,
            retry=False,
            retry_policy={"max_retries": 0},
            ignore_result=True,
        )
    except KombuError as exc:
        raise BrokerUnavailable("the assessment could not be queued") from exc
    mark_dispatched(scan_id, settings=settings)
    return str(result.id)


def enqueue_report(report_id: UUID | str, organization_id: UUID | str, *, settings: Settings | None = None) -> str:
    """Publish one report generation and return its task id (WP9).

    Raises `BrokerUnavailable` when the broker cannot be reached. The publish is
    not retried: the caller reports the outage instead of holding the request.
    """
    settings = settings or get_settings()
    try:
        result = celery_app.send_task(
            GENERATE_REPORT_TASK,
            args=[str(report_id), str(organization_id)],
            queue=settings.REPORTS_QUEUE,
            soft_time_limit=settings.REPORT_SOFT_TIME_LIMIT_SECONDS,
            time_limit=settings.REPORT_HARD_TIME_LIMIT_SECONDS,
            retry=False,
            retry_policy={"max_retries": 0},
            ignore_result=True,
        )
    except KombuError as exc:
        raise BrokerUnavailable("the report could not be queued") from exc
    return str(result.id)


def enqueue_analysis(analysis_id: UUID | str, organization_id: UUID | str) -> str:
    """Publish one AI analysis and return its task id. Not retried, like the others."""
    try:
        result = celery_app.send_task(
            ANALYZE_FINDINGS_TASK,
            args=[str(analysis_id), str(organization_id)],
            queue=AI_QUEUE,
            soft_time_limit=AI_SOFT_TIME_LIMIT_SECONDS,
            time_limit=AI_HARD_TIME_LIMIT_SECONDS,
            retry=False,
            retry_policy={"max_retries": 0},
            ignore_result=True,
        )
    except KombuError as exc:
        raise BrokerUnavailable("the analysis could not be queued") from exc
    return str(result.id)


def _redis_client(settings: Settings) -> redis.Redis:
    return redis.Redis.from_url(settings.broker_url, socket_connect_timeout=2, socket_timeout=2)


def dispatch_marker_ttl(settings: Settings) -> int:
    """How long a published message is assumed to still be in the queue."""
    return settings.SCAN_STALE_AFTER_SECONDS + 2 * settings.SCAN_RECONCILE_INTERVAL_SECONDS


def mark_dispatched(scan_id: UUID | str, *, settings: Settings | None = None) -> None:
    """Record that a message for the scan was published. Best effort."""
    settings = settings or get_settings()
    with contextlib.suppress(redis.RedisError):  # the marker only suppresses duplicates
        _redis_client(settings).set(DISPATCH_KEY.format(scan_id=scan_id), "1", ex=dispatch_marker_ttl(settings))


def clear_dispatched(scan_id: UUID | str, *, settings: Settings | None = None) -> None:
    """Forget the marker once the scan is claimed. Best effort."""
    settings = settings or get_settings()
    with contextlib.suppress(redis.RedisError):  # best effort
        _redis_client(settings).delete(DISPATCH_KEY.format(scan_id=scan_id))


def dispatch_marker_present(scan_id: UUID | str, *, settings: Settings | None = None) -> bool:
    """True while a published message for the scan is believed to be in the queue."""
    settings = settings or get_settings()
    try:
        return bool(_redis_client(settings).exists(DISPATCH_KEY.format(scan_id=scan_id)))
    except redis.RedisError:
        # Without the marker the sweep cannot tell; it re-publishes, and the
        # claim gate refuses the duplicate.
        return False


__all__ = [
    "DISPATCH_KEY",
    "BrokerUnavailable",
    "build_celery_app",
    "celery_app",
    "celery_configuration",
    "clear_dispatched",
    "configure_celery",
    "dispatch_marker_present",
    "dispatch_marker_ttl",
    "enqueue_analysis",
    "enqueue_report",
    "enqueue_scan",
    "mark_dispatched",
]
