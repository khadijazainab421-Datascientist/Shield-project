"""The periodic sweep that starts the scheduled assessments that are due.

`start_due_monitor` (migration 0005) decides and writes: it takes one due
schedule, creates the queued assessment of its asset, and sets the next date,
in one transaction. This module calls it until nothing is due, records each
assessment in the audit log in that same transaction, and publishes it. From
there on it is an assessment like any other.

A message that cannot be published is not lost: the assessment stays queued,
and the stale-scan reconciliation publishes it again.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from collections.abc import Callable

from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.core.constants import MONITOR_SWEEP_LIMIT, START_DUE_MONITORS_TASK
from app.core.logging import get_logger
from app.modules.audit.service import record
from app.modules.scans.service import scan_limits
from app.scanner.checks import GROUP_ORDER
from app.worker.celery_app import BrokerUnavailable, celery_app, enqueue_scan
from app.worker.db import get_worker_session_factory

logger = get_logger("app.worker.monitor_tasks")

_START = text("SELECT * FROM start_due_monitor(CAST(:groups AS text[]), CAST(:limits AS jsonb))")


def _start_one(settings: Settings) -> tuple[str, uuid.UUID | None, uuid.UUID] | None:
    """Handle one due schedule; returns its outcome, or None when nothing is due."""
    with get_worker_session_factory()() as session:
        parameters = {"groups": list(GROUP_ORDER), "limits": json.dumps(scan_limits(settings))}
        row = session.execute(_START, parameters).one_or_none()
        if row is None:
            return None
        started = row.out_scan_id is not None
        record(
            session,
            action="scan.created" if started else "monitor.skipped",
            organization_id=row.out_organization_id,
            organization_slug=row.out_organization_slug,
            actor_role="worker",
            resource_type="scan" if started else "asset",
            resource_id=row.out_scan_id if started else row.out_asset_id,
            meta={"hostname": row.out_hostname, "trigger": "schedule", "outcome": row.out_outcome},
            source="worker",
        )
        session.commit()
        return row.out_outcome, row.out_scan_id, row.out_organization_id


def start_due_monitors(
    *, settings: Settings | None = None, enqueue: Callable[..., object] | None = None
) -> dict[str, int]:
    """Start what is due; returns how many schedules had each outcome.

    One sweep handles a bounded number of schedules, so that it cannot hold the
    worker for long; the next one continues.
    """
    settings = settings or get_settings()
    enqueue = enqueue_scan if enqueue is None else enqueue
    outcomes: Counter[str] = Counter()
    for _ in range(MONITOR_SWEEP_LIMIT):
        handled = _start_one(settings)
        if handled is None:
            break
        outcome, scan_id, organization_id = handled
        outcomes[outcome] += 1
        if scan_id is None:
            continue
        try:
            enqueue(scan_id, organization_id, settings=settings)
        except BrokerUnavailable:
            logger.warning("scheduled scan %s could not be published; the reconciliation will", scan_id)
    return dict(outcomes)


@celery_app.task(name=START_DUE_MONITORS_TASK, acks_late=True)  # type: ignore[untyped-decorator]
def start_due_monitors_task() -> dict[str, int]:
    outcomes = start_due_monitors()
    if outcomes:
        logger.info("scheduled assessments", extra={"task": START_DUE_MONITORS_TASK, **outcomes})
    return outcomes


__all__ = ["start_due_monitors", "start_due_monitors_task"]
