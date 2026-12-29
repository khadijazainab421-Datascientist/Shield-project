"""Removal of assessments older than the retention period (plan Section 5.3).

`python -m app.cli retention run` calls this as the application role. Row-level
security limits every statement to one organization, and
`retention_organization_ids()` (migration 0001) lists the organizations.

An assessment that has ended is removed `SCAN_RETENTION_MONTHS` after its end,
with everything that belongs to it: its reports and their files, its jobs and
scope, and the findings and components whose latest observation it is. A
finding that a newer assessment observed again belongs to that assessment and
stays. An assessment that is queued or running is never removed.

Each batch is one transaction that also writes its audit row. The assessments,
their reports, and their findings are locked first:

- a report that is being generated holds its row's lock while its file is
  written, so the file is either removed here or never written;
- a finding that a worker is refreshing is read again after the worker commits,
  and then no longer belongs to the old assessment.

The files are removed last, before the commit. A file that cannot be removed
rolls the batch back, so a report row never disappears while its file is
stored, and the next run tries again.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import ColumnElement, delete, func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.constants import SCAN_RETENTION_BATCH_SIZE
from app.core.logging import get_logger
from app.db.helpers import rowcount
from app.db.session import set_tenant
from app.modules.assets.models import AssetComponent, AssetVerification
from app.modules.audit.service import record
from app.modules.findings.models import Finding, FindingEvent
from app.modules.organizations.models import Organization
from app.modules.organizations.purge import organization_ids
from app.modules.reports.models import Report
from app.modules.reports.storage import ReportStorage
from app.modules.scans.models import Scan, ScanJob, ScanScope

logger = get_logger("app.modules.scans.retention")

RETENTION_ACTION = "retention.assessments_removed"
_ENDED = ("completed", "failed", "cancelled")


@dataclass
class RetentionResult:
    """What one run changed in one organization."""

    organization_id: uuid.UUID
    slug: str
    removed: Counter[str] = field(default_factory=Counter)
    challenges_expired: int = 0
    failed: bool = False


def run_retention(
    session: Session, *, months: int, storage: ReportStorage, batch_size: int = SCAN_RETENTION_BATCH_SIZE
) -> list[RetentionResult]:
    """Apply the retention period to every organization.

    A failure ends the work on that organization, not on the others; its result
    says `failed`, and what its earlier batches removed stays removed.
    """
    cutoff = session.execute(select(func.now() - func.make_interval(0, months))).scalar_one()
    results: list[RetentionResult] = []
    for organization_id in organization_ids(session):
        session.rollback()  # no transaction may span two organizations
        set_tenant(session, organization_id)
        slug = session.scalar(select(Organization.slug).where(Organization.id == organization_id))
        if slug is None:  # purged since the ids were listed
            continue
        result = RetentionResult(organization_id=organization_id, slug=slug)
        results.append(result)
        try:
            result.challenges_expired = _expire_challenges(session, organization_id)
            while True:
                removed = _remove_batch(
                    session, result, cutoff=cutoff, months=months, storage=storage, batch_size=batch_size
                )
                result.removed.update(removed)
                if removed["scans"] < batch_size:
                    break
        except (OSError, ValueError, DBAPIError):
            # ValueError: a storage key that is not one of ours.
            session.rollback()
            logger.exception("retention failed for organization %s", organization_id)
            result.failed = True
    session.rollback()
    return results


def _expire_challenges(session: Session, organization_id: uuid.UUID) -> int:
    """Store the expiry of challenges nobody used. Reads and attempts already treat them as expired."""
    expired = rowcount(
        session.execute(
            update(AssetVerification)
            .where(
                AssetVerification.organization_id == organization_id,
                AssetVerification.status == "pending",
                AssetVerification.expires_at <= func.now(),
            )
            .values(status="expired")
            .execution_options(synchronize_session=False)
        )
    )
    session.commit()
    return expired


def _remove_batch(
    session: Session,
    result: RetentionResult,
    *,
    cutoff: datetime,
    months: int,
    storage: ReportStorage,
    batch_size: int,
) -> Counter[str]:
    """Remove up to `batch_size` old assessments in one transaction; returns the rows removed by table."""
    organization_id = result.organization_id
    ended_at = func.coalesce(Scan.finished_at, Scan.created_at)
    scan_ids = session.scalars(
        select(Scan.id)
        .where(Scan.organization_id == organization_id, Scan.status.in_(_ENDED), ended_at < cutoff)
        .order_by(ended_at, Scan.id)
        .limit(batch_size)
        # A second run, or a report request that holds the row, is left alone.
        .with_for_update(skip_locked=True)
    ).all()
    if not scan_ids:
        session.rollback()
        return Counter()
    reports = session.execute(
        select(Report.id, Report.storage_key)
        .where(Report.organization_id == organization_id, Report.scan_id.in_(scan_ids))
        .order_by(Report.id)
        .with_for_update()
    ).all()
    finding_ids = session.scalars(
        select(Finding.id)
        .where(Finding.organization_id == organization_id, Finding.last_scan_id.in_(scan_ids))
        .order_by(Finding.id)
        .with_for_update()
    ).all()

    # Children first, so that each count is what this run removed and not what a cascade did.
    removed: Counter[str] = Counter()
    steps: Sequence[tuple[type, ColumnElement[bool]]] = (
        (Report, Report.id.in_([row.id for row in reports])),
        (FindingEvent, FindingEvent.finding_id.in_(finding_ids)),
        (Finding, Finding.id.in_(finding_ids)),
        (AssetComponent, AssetComponent.scan_id.in_(scan_ids)),
        (ScanJob, ScanJob.scan_id.in_(scan_ids)),
        (ScanScope, ScanScope.scan_id.in_(scan_ids)),
        (Scan, Scan.id.in_(scan_ids)),
    )
    for model, where in steps:
        statement = delete(model).where(where, model.organization_id == organization_id)  # type: ignore[attr-defined]
        count = rowcount(session.execute(statement.execution_options(synchronize_session=False)))
        removed[model.__tablename__] = count  # type: ignore[attr-defined]

    record(
        session,
        action=RETENTION_ACTION,
        organization_id=organization_id,
        organization_slug=result.slug,
        resource_type="organization",
        resource_id=organization_id,
        user_agent="cli",
        meta={"cutoff": cutoff, "retention_months": months, "removed": dict(removed)},
        source="retention",
    )
    session.flush()
    for row in reports:
        if row.storage_key is not None:
            storage.delete(row.storage_key)
    session.commit()
    return removed


__all__ = ["RETENTION_ACTION", "RetentionResult", "run_retention"]
