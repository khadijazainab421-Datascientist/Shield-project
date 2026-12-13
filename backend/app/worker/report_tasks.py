"""The report task: claim, build, store (WP9, plan Section 5.3, "Report storage").

`generate_report` is the only code that builds a report file. It runs in four
steps:

1. **Claim.** One conditional update moves the report from `queued` to
   `generating` and makes the row name the file it is about to write. A
   redelivered message, a duplicate publication, or a report that was failed
   meanwhile changes no row, and the task returns without building anything. A
   `generating` row older than the stale threshold has lost its worker (the
   threshold exceeds the hard time limit) and may be taken over. A transient
   database failure before the claim is retried; nothing has been built at that
   point.
2. **Read.** Everything the report prints is read inside the claim's
   transaction, as the worker role and inside the organization's tenant
   context, and turned into a plain `ReportDocument`.
3. **Build.** The PDF is built in memory. A file above the configured cap is
   refused: the report is failed and nothing is stored.
4. **Store.** One transaction locks the row, writes the file to private
   storage, sets the row to `ready` with the size, the SHA-256, and the
   generation time, and appends the audit row and the notification. A row that
   is gone or is no longer `generating` (the organization was purged, the asset
   was deleted, or a worker that lost its claim came back) is left as it is and
   nothing is written: the file on disk is always the one the row's checksum
   names.

A failure after the claim records a machine-readable reason on the row. The
task never probes a target and never touches a scan.
"""

from __future__ import annotations

import contextlib
import hashlib
import random
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from celery import Task
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.constants import (
    GENERATE_REPORT_TASK,
    REPORT_ERROR_INTERNAL,
    REPORT_ERROR_SCAN_NOT_COMPLETED,
    REPORT_ERROR_STORAGE,
    REPORT_ERROR_TIME_LIMIT,
    REPORT_ERROR_TOO_LARGE,
    REPORT_ERROR_WORKER_UNAVAILABLE,
)
from app.core.logging import get_logger
from app.db.helpers import rowcount
from app.modules.audit.service import record
from app.modules.organizations.models import Organization
from app.modules.reports.collector import collect_document
from app.modules.reports.models import Report
from app.modules.reports.pdf import ReportDocument, ReportTooLarge, build_report_pdf
from app.modules.reports.storage import ReportStorage, build_report_storage, report_key
from app.modules.scans.persistence import notify_user
from app.worker.celery_app import celery_app
from app.worker.db import is_transient_database_error, worker_session_scope

logger = get_logger("app.worker.report_tasks")

OUTCOME_READY = "ready"
OUTCOME_FAILED = "failed"
OUTCOME_SKIPPED = "skipped"

WORKER_ACTOR_ROLE = "worker"
WORKER_SOURCE = "worker"
GENERATED_ACTION = "report.generated"
FAILED_ACTION = "report.failed"

# The statuses of a report whose generation has not ended.
_ACTIVE_STATUSES = ("queued", "generating")

_SETTINGS = get_settings()


class TransientReportError(RuntimeError):
    """A database failure before the report was claimed; a later attempt may succeed."""


@dataclass(frozen=True)
class ReportJob:
    """One claimed report: the row's identifiers and the document to print."""

    report_id: uuid.UUID
    organization_id: uuid.UUID
    organization_slug: str
    scan_id: uuid.UUID
    requested_by_user_id: uuid.UUID | None
    generated_at: datetime
    document: ReportDocument | None = None


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _lock(session: Session, report_id: uuid.UUID, organization_id: uuid.UUID) -> Report | None:
    """Read the report row and hold its lock until the transaction ends."""
    return session.execute(
        select(Report).where(Report.id == report_id, Report.organization_id == organization_id).with_for_update()
    ).scalar_one_or_none()


def _job(session: Session, report: Report, *, generated_at: datetime) -> ReportJob:
    organization = session.get(Organization, report.organization_id)
    return ReportJob(
        report_id=report.id,
        organization_id=report.organization_id,
        organization_slug=organization.slug if organization is not None else "",
        scan_id=report.scan_id,
        requested_by_user_id=report.requested_by_user_id,
        generated_at=generated_at,
    )


def _audit(session: Session, job: ReportJob, *, action: str, meta: dict[str, Any]) -> None:
    record(
        session,
        action=action,
        organization_id=job.organization_id,
        organization_slug=job.organization_slug,
        actor_user_id=None,
        actor_role=WORKER_ACTOR_ROLE,
        resource_type="report",
        resource_id=job.report_id,
        meta=meta,
        source=WORKER_SOURCE,
    )


# ------------------------------------------------------------------ claim


def claim_report(report_id: uuid.UUID, organization_id: uuid.UUID, *, stale_after_seconds: int) -> ReportJob | None:
    """Move a queued report to `generating` and read everything it prints.

    Returns `None` when the report is not claimable: a duplicate or redelivered
    message, a report that was failed or already generated, or an id that does
    not exist. A job without a document is a claim whose assessment is gone or
    is not completed.
    """
    try:
        with worker_session_scope(organization_id) as session:
            claimed = rowcount(
                session.execute(
                    update(Report)
                    .where(
                        Report.id == report_id,
                        Report.organization_id == organization_id,
                        or_(
                            Report.status == "queued",
                            and_(
                                Report.status == "generating",
                                Report.updated_at < func.now() - timedelta(seconds=stale_after_seconds),
                            ),
                        ),
                    )
                    .values(
                        status="generating",
                        # The row names its file before the file exists, so that a
                        # file can never be left behind without a row that names it.
                        storage_key=report_key(organization_id, report_id),
                        updated_at=func.now(),
                    )
                )
            )
            if not claimed:
                return None
            report = session.get(Report, report_id)
            if report is None:  # pragma: no cover - the row was just updated in this transaction
                return None
            generated_at = _utc_now()
            job = _job(session, report, generated_at=generated_at)
            return replace(
                job,
                document=collect_document(
                    session, organization_id=organization_id, report=report, generated_at=generated_at
                ),
            )
    except Exception as exc:
        if is_transient_database_error(exc):
            raise TransientReportError("the report could not be claimed") from exc
        raise


# ------------------------------------------------------------------ endings


def _end_failed(session: Session, job: ReportJob, report: Report, *, error: str) -> None:
    report.status = OUTCOME_FAILED
    report.error = error
    _audit(session, job, action=FAILED_ACTION, meta={"reason": error, "scan_id": str(job.scan_id)})
    notify_user(
        session,
        organization_id=job.organization_id,
        user_id=job.requested_by_user_id,
        kind="report_failed",
        title="Report failed",
        body=f"The PDF report of your assessment could not be generated ({error}).",
        payload={"report_id": job.report_id, "scan_id": job.scan_id, "status": OUTCOME_FAILED, "error": error},
    )


def fail_report(job: ReportJob, *, error: str) -> bool:
    """Record why a claimed report was not generated. False when it had already ended."""
    with worker_session_scope(job.organization_id) as session:
        report = _lock(session, job.report_id, job.organization_id)
        if report is None or report.status not in _ACTIVE_STATUSES:
            return False
        _end_failed(session, job, report, error=error)
        return True


def fail_queued_report(report_id: uuid.UUID, organization_id: uuid.UUID, *, error: str) -> bool:
    """Fail a report that was never claimed, so that it does not wait for a worker forever."""
    with worker_session_scope(organization_id) as session:
        report = _lock(session, report_id, organization_id)
        if report is None or report.status != "queued":
            return False
        _end_failed(session, _job(session, report, generated_at=_utc_now()), report, error=error)
        return True


def _complete(job: ReportJob, *, key: str, data: bytes, storage: ReportStorage) -> bool:
    """Write the file and store the outcome on the row, under the row's lock.

    False when the row is gone or is no longer being generated. Nothing is
    written in that case, so a worker that lost its claim can neither replace
    nor remove the file of the worker that holds the report: every report has
    exactly one file, and it is the one the row's checksum names.
    """
    digest = hashlib.sha256(data).hexdigest()
    with worker_session_scope(job.organization_id) as session:
        report = _lock(session, job.report_id, job.organization_id)
        if report is None or report.status != "generating":
            return False
        # The write is inside the lock and inside the transaction: two workers
        # of one report can never write the same key at the same time.
        storage.put(key, data)
        report.status = OUTCOME_READY
        report.storage_key = key
        report.size_bytes = len(data)
        report.sha256 = digest
        report.generated_at = job.generated_at
        report.error = None
        _audit(
            session,
            job,
            action=GENERATED_ACTION,
            meta={
                "scan_id": str(job.scan_id),
                "size_bytes": len(data),
                "sha256": digest,
                "findings": len(job.document.findings) if job.document is not None else 0,
            },
        )
        notify_user(
            session,
            organization_id=job.organization_id,
            user_id=job.requested_by_user_id,
            kind="report_ready",
            title="Report ready",
            body="The PDF report of your assessment is ready to download.",
            payload={"report_id": job.report_id, "scan_id": job.scan_id, "status": OUTCOME_READY},
        )
        return True


def _discard(storage: ReportStorage, key: str) -> None:
    """Remove a file that was written for a transaction that did not commit. Best effort: the row is the record."""
    with contextlib.suppress(OSError):
        storage.delete(key)


# ------------------------------------------------------------------ the generation


def execute_report(
    report_id: uuid.UUID,
    organization_id: uuid.UUID,
    *,
    settings: Settings | None = None,
    storage: ReportStorage | None = None,
) -> str:
    """Generate one report to its end. Returns the outcome; never raises for a report-level failure."""
    settings = settings or get_settings()
    storage = storage or build_report_storage(settings)
    job = claim_report(report_id, organization_id, stale_after_seconds=settings.REPORT_STALE_AFTER_SECONDS)
    if job is None:
        logger.info("report %s is not queued; nothing to do", report_id)
        return OUTCOME_SKIPPED
    if job.document is None:
        logger.warning("report %s refused: its assessment is not completed", report_id)
        fail_report(job, error=REPORT_ERROR_SCAN_NOT_COMPLETED)
        return OUTCOME_FAILED

    key = report_key(organization_id, report_id)
    data: bytes | None = None
    try:
        data = build_report_pdf(job.document, max_bytes=settings.REPORT_MAX_BYTES)
        if not _complete(job, key=key, data=data, storage=storage):
            # The row was removed or ended while the file was being built.
            logger.info("report %s ended while it was being generated", report_id)
            return OUTCOME_SKIPPED
    except ReportTooLarge as exc:
        logger.warning("report %s is larger than the cap: %s", report_id, exc)
        fail_report(job, error=REPORT_ERROR_TOO_LARGE)
        return OUTCOME_FAILED
    except SoftTimeLimitExceeded:
        logger.warning("report %s exceeded its time limit", report_id)
        if data is not None:
            _discard(storage, key)
        fail_report(job, error=REPORT_ERROR_TIME_LIMIT)
        return OUTCOME_FAILED
    except OSError as exc:
        logger.warning("report %s hit a filesystem error: %s", report_id, exc)
        if data is not None:
            _discard(storage, key)
        fail_report(job, error=REPORT_ERROR_STORAGE)
        return OUTCOME_FAILED
    except Exception:
        logger.exception("report %s failed unexpectedly", report_id)
        if data is not None:
            _discard(storage, key)
        try:
            fail_report(job, error=REPORT_ERROR_INTERNAL)
        except Exception:  # pragma: no cover - a later request for the assessment records it as lost
            logger.exception("report %s could not be marked as failed", report_id)
        raise
    return OUTCOME_READY


def retry_delay(settings: Settings, retries: int) -> float:
    """Exponential backoff with jitter, so that workers do not retry in lockstep."""
    base = float(settings.REPORT_TASK_RETRY_DELAY_SECONDS)
    return base * (2.0**retries) + random.uniform(0.0, base)


# ------------------------------------------------------------------ Celery task


@celery_app.task(  # type: ignore[untyped-decorator]  # Celery ships no type information
    bind=True,
    name=GENERATE_REPORT_TASK,
    acks_late=True,
    reject_on_worker_lost=True,
    soft_time_limit=_SETTINGS.REPORT_SOFT_TIME_LIMIT_SECONDS,
    time_limit=_SETTINGS.REPORT_HARD_TIME_LIMIT_SECONDS,
)
def generate_report(self: Task, report_id: str, organization_id: str) -> str:
    """Generate one report. Idempotent: a redelivered message finds nothing to claim."""
    settings = get_settings()
    identifiers = (uuid.UUID(report_id), uuid.UUID(organization_id))
    try:
        return execute_report(*identifiers, settings=settings)
    except TransientReportError as exc:
        if self.request.retries >= settings.REPORT_TASK_MAX_RETRIES:
            logger.error("report %s could not be claimed after %s attempts", report_id, self.request.retries)
            fail_queued_report(*identifiers, error=REPORT_ERROR_WORKER_UNAVAILABLE)
            raise
        # `retry` publishes a new message and raises; `from None` keeps the
        # chain short because the original database error is already the cause.
        raise self.retry(
            exc=exc,
            countdown=retry_delay(settings, self.request.retries),
            max_retries=settings.REPORT_TASK_MAX_RETRIES,
        ) from None


__all__ = [
    "FAILED_ACTION",
    "GENERATED_ACTION",
    "OUTCOME_FAILED",
    "OUTCOME_READY",
    "OUTCOME_SKIPPED",
    "ReportJob",
    "TransientReportError",
    "claim_report",
    "execute_report",
    "fail_queued_report",
    "fail_report",
    "generate_report",
    "retry_delay",
]
