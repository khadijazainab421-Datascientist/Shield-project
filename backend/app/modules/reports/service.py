"""Reports: request, list, read, and download (WP9, plan Sections 5.3 and 5.5).

Every function takes the request's database session. The tenant context is
already set when these functions run: the caller is authenticated, and
`get_current_principal` binds the session to the caller's organization. Every
query also names the organization, so a report or an assessment of another
organization is never found, whatever the caller's role.

The API never generates a PDF: it creates a `queued` row, commits it, and
publishes the task. The worker builds the file, stores it, and writes the
outcome to the row.

A download reads the file whose key the row holds, never a key from the
request, and checks the size and the SHA-256 against the row before a byte is
returned. A file that is absent or no longer matches marks the report
`missing`; the caller is told to request the report again.
"""

from __future__ import annotations

import calendar
import hashlib
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import (
    REPORT_ERROR_ENQUEUE_FAILED,
    REPORT_ERROR_FILE_MISSING,
    REPORT_ERROR_INTEGRITY,
    REPORT_ERROR_WORKER_LOST,
)
from app.core.errors import ConflictError, NotFoundError, ServiceUnavailableError
from app.core.pagination import PageParams
from app.modules.audit.service import record
from app.modules.auth.service import PrincipalLike, RequestContext, utcnow
from app.modules.reports.models import Report
from app.modules.reports.storage import InvalidReportKey, ReportStorage
from app.modules.scans.models import Scan
from app.modules.scans.service import get_scan

Enqueue = Callable[[uuid.UUID, uuid.UUID], object]

REQUESTED_ACTION = "report.requested"
DOWNLOADED_ACTION = "report.downloaded"
FAILED_ACTION = "report.failed"
MISSING_ACTION = "report.missing"

_NOT_FOUND = "Report not found."
_SCAN_NOT_COMPLETED = "Only a completed assessment can be reported."
_IN_PROGRESS = "A report for this assessment is already being generated."
_NOT_READY = "The report is not ready for download."
_FILE_MISSING = "The stored report file is missing. Request the report again."
_INTEGRITY = "The stored report file no longer matches the report. Request the report again."
_QUEUE_UNAVAILABLE = "The report could not be queued. Please try again in a moment."

# The statuses of a report whose generation has not ended.
_ACTIVE_STATUSES = ("queued", "generating")


def _add_months(moment: datetime, months: int) -> datetime:
    """`moment` plus whole calendar months; a day the target month does not have becomes its last day."""
    year = moment.year + (moment.month - 1 + months) // 12
    month = (moment.month - 1 + months) % 12 + 1
    return moment.replace(year=year, month=month, day=min(moment.day, calendar.monthrange(year, month)[1]))


def _audit(
    session: Session,
    *,
    principal: PrincipalLike,
    context: RequestContext,
    action: str,
    report: Report,
    meta: dict[str, object],
) -> None:
    record(
        session,
        action=action,
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="report",
        resource_id=report.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta=meta,
    )


def list_reports(
    session: Session,
    *,
    organization_id: uuid.UUID,
    params: PageParams,
    scan_id: uuid.UUID | None = None,
    status: str | None = None,
) -> tuple[list[Report], int]:
    """One page of the organization's reports, newest first.

    A filter that names an assessment of another organization matches nothing
    and is not an error.
    """
    filters = [Report.organization_id == organization_id]
    if scan_id is not None:
        filters.append(Report.scan_id == scan_id)
    if status is not None:
        filters.append(Report.status == status)
    total = int(session.scalar(select(func.count()).select_from(Report).where(*filters)) or 0)
    statement = select(Report).where(*filters).order_by(Report.created_at.desc(), Report.id.desc())
    return list(session.scalars(statement.limit(params.limit).offset(params.offset))), total


def get_report(session: Session, *, organization_id: uuid.UUID, report_id: uuid.UUID) -> Report:
    """The caller's report, or `NotFoundError`."""
    report = session.scalar(select(Report).where(Report.id == report_id, Report.organization_id == organization_id))
    if report is None:
        raise NotFoundError(_NOT_FOUND)
    return report


def _supersede_stale(
    session: Session,
    *,
    organization_id: uuid.UUID,
    scan_id: uuid.UUID,
    now: datetime,
    stale_after_seconds: int,
) -> None:
    """Refuse a second report while one is being generated; end one whose worker was lost.

    A `queued` or `generating` report that is younger than the stale threshold
    is in progress and the request is refused. An older one cannot have a live
    worker (the threshold exceeds the task's hard time limit), so it is
    recorded as failed and the new request takes its place.
    """
    rows = session.scalars(
        select(Report)
        .where(
            Report.organization_id == organization_id,
            Report.scan_id == scan_id,
            Report.status.in_(_ACTIVE_STATUSES),
        )
        .with_for_update()
    ).all()
    cutoff = now - timedelta(seconds=stale_after_seconds)
    for row in rows:
        if row.updated_at >= cutoff:
            raise ConflictError(_IN_PROGRESS, code="report_in_progress", details={"report_id": str(row.id)})
        row.status = "failed"
        row.error = REPORT_ERROR_WORKER_LOST


def create_report(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    scan_id: uuid.UUID,
    context: RequestContext,
    enqueue: Enqueue,
) -> Report:
    """Create a queued report of a completed assessment and publish it to the worker.

    The row is committed before the task is published, so the worker always
    finds the row it is asked to generate. When the broker cannot be reached
    the report is recorded as failed (it was never generated) and the caller is
    told that the queue is unavailable.

    The report is retained as long as the assessment it reports on: its
    `retention_until` is the end of the assessment plus the configured number
    of months.
    """
    organization_id = principal.organization.id
    scan = get_scan(session, organization_id=organization_id, scan_id=scan_id)
    # The assessment row is locked so that two requests for the same assessment
    # are applied one after the other: the second one sees the report the first
    # one created and is refused while it is in progress.
    if session.scalar(select(Scan.id).where(Scan.id == scan.id).with_for_update()) is None:
        raise NotFoundError("Assessment not found.")  # retention removed it since it was read
    if scan.status != "completed":
        raise ConflictError(_SCAN_NOT_COMPLETED, code="scan_not_completed", details={"status": scan.status})
    now = utcnow()
    _supersede_stale(
        session,
        organization_id=organization_id,
        scan_id=scan.id,
        now=now,
        stale_after_seconds=settings.REPORT_STALE_AFTER_SECONDS,
    )

    report = Report(
        id=uuid.uuid4(),
        organization_id=organization_id,
        scan_id=scan.id,
        asset_id=scan.asset_id,
        requested_by_user_id=principal.user.id,
        type="assessment",
        status="queued",
        retention_until=_add_months(scan.finished_at or scan.created_at, settings.SCAN_RETENTION_MONTHS),
    )
    session.add(report)
    _audit(
        session,
        principal=principal,
        context=context,
        action=REQUESTED_ACTION,
        report=report,
        meta={"scan_id": str(scan.id), "asset_id": str(scan.asset_id)},
    )
    session.commit()

    try:
        enqueue(report.id, organization_id)
    except Exception as exc:
        _fail_unpublished(session, report, principal=principal, context=context)
        raise ServiceUnavailableError(_QUEUE_UNAVAILABLE, details={"report_id": str(report.id)}) from exc
    return report


def _fail_unpublished(
    session: Session,
    report: Report,
    *,
    principal: PrincipalLike,
    context: RequestContext,
) -> None:
    """Record that the report was never generated because it could not be queued."""
    report.status = "failed"
    report.error = REPORT_ERROR_ENQUEUE_FAILED
    _audit(
        session,
        principal=principal,
        context=context,
        action=FAILED_ACTION,
        report=report,
        meta={"reason": REPORT_ERROR_ENQUEUE_FAILED, "stage": "api"},
    )
    session.commit()


def read_report_file(
    session: Session,
    *,
    principal: PrincipalLike,
    report_id: uuid.UUID,
    context: RequestContext,
    storage: ReportStorage,
) -> tuple[Report, bytes]:
    """The stored PDF of a ready report, with the row it belongs to.

    The key comes from the row. The file's size and SHA-256 must match the
    row; a file that is absent or no longer matches marks the report `missing`
    and raises `ConflictError`, so that the caller can request the report
    again. A successful read appends one `report.downloaded` audit row in the
    same transaction as the check.
    """
    organization_id = principal.organization.id
    report = session.execute(
        select(Report).where(Report.id == report_id, Report.organization_id == organization_id).with_for_update()
    ).scalar_one_or_none()
    if report is None:
        raise NotFoundError(_NOT_FOUND)
    if report.status != "ready":
        raise ConflictError(_NOT_READY, code="report_not_ready", details={"status": report.status})

    data: bytes | None = None
    error: str | None = None
    if report.storage_key is None:
        error = REPORT_ERROR_FILE_MISSING
    else:
        try:
            data = storage.get(report.storage_key)
        except (FileNotFoundError, InvalidReportKey):
            error = REPORT_ERROR_FILE_MISSING
    if data is not None and (
        len(data) != report.size_bytes or report.sha256 is None or hashlib.sha256(data).hexdigest() != report.sha256
    ):
        data, error = None, REPORT_ERROR_INTEGRITY
    if data is None:
        report.status = "missing"
        report.error = error
        _audit(
            session,
            principal=principal,
            context=context,
            action=MISSING_ACTION,
            report=report,
            meta={"reason": error, "scan_id": str(report.scan_id)},
        )
        session.commit()
        if error == REPORT_ERROR_INTEGRITY:
            raise ConflictError(_INTEGRITY, code="report_integrity_failed", details={"report_id": str(report.id)})
        raise ConflictError(_FILE_MISSING, code="report_file_missing", details={"report_id": str(report.id)})

    _audit(
        session,
        principal=principal,
        context=context,
        action=DOWNLOADED_ACTION,
        report=report,
        meta={"scan_id": str(report.scan_id), "size_bytes": len(data)},
    )
    session.commit()
    return report, data


__all__ = [
    "DOWNLOADED_ACTION",
    "FAILED_ACTION",
    "MISSING_ACTION",
    "REQUESTED_ACTION",
    "Enqueue",
    "create_report",
    "get_report",
    "list_reports",
    "read_report_file",
]
