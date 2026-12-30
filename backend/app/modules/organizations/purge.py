"""Purge of organizations whose owner requested deletion (plan Section 5.3).

The owner requests deletion through the API. That request makes the
organization unusable at once; this module removes its data. It runs as the
application role: row-level security hides every other organization, and the
`retention_organization_ids()` function (migration 0001) lists the ids the
command has to look at without granting any cross-tenant table access.

The purge is idempotent (an organization that is gone, or was never marked for
deletion, is skipped), batched (each batch is its own transaction, so a large
organization does not hold one long lock), and resumable (running the command
again continues where it stopped). The counts written to `organization.purged`
are the rows removed by that run.

`audit_logs` is never touched. The table has no foreign key to the
organization, and its triggers refuse `DELETE` for every role except the
retention purge, so the records stay for the retention period.

Report files are removed by the same command, before the rows that name
them: a report row is never deleted while its file is still stored. A file
that cannot be removed stops the purge; the command is resumable, and the next
run continues with the rows that are left.

The database cannot remove a file. A report row deleted by a cascade (a scan
or an asset row removed outside this command) therefore leaves its file
behind: removing old assessments has to go through this module, or delete the
report files first.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, cast

from sqlalchemy import ColumnElement, Table, select, text, tuple_
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.constants import ORGANIZATION_PURGE_BATCH_SIZE
from app.db.helpers import rowcount
from app.db.session import set_tenant
from app.modules.ai.models import AiAnalysis
from app.modules.assets.models import Asset, AssetComponent, AssetVerification
from app.modules.audit.service import record
from app.modules.auth.models import UserSession
from app.modules.findings.models import Finding, FindingEvent
from app.modules.monitoring.models import AssetMonitor
from app.modules.notifications.models import Notification
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.reports.models import Report
from app.modules.reports.storage import ReportStorage, build_report_storage
from app.modules.scans.models import Scan, ScanJob, ScanScope


def _table(model: type[Any]) -> Table:
    """The table behind an ORM model. The declarative attribute is typed as a generic `FromClause`."""
    return cast("Table", model.__table__)


# Foreign-key order: every child is deleted before the parent it references, so
# each table's count is the rows the command removed rather than rows a cascade
# removed with their parent. The organization row itself is deleted last,
# together with its audit record.
TENANT_TABLES_IN_DELETE_ORDER: tuple[Table, ...] = (
    _table(Report),
    _table(AiAnalysis),
    _table(FindingEvent),
    _table(Finding),
    _table(ScanJob),
    _table(ScanScope),
    _table(AssetComponent),
    _table(Scan),
    _table(AssetVerification),
    _table(AssetMonitor),
    _table(Asset),
    _table(Notification),
    _table(OrganizationMember),
    _table(UserSession),
)

PURGE_ACTION = "organization.purged"


@dataclass(frozen=True)
class PurgeResult:
    organization_id: uuid.UUID
    slug: str
    deleted: dict[str, int]
    audit_id: uuid.UUID


def purge_pending(
    session: Session,
    *,
    batch_size: int = ORGANIZATION_PURGE_BATCH_SIZE,
    storage: ReportStorage | None = None,
) -> list[PurgeResult]:
    """Purge every organization whose owner requested deletion."""
    results: list[PurgeResult] = []
    for organization_id in organization_ids(session):
        result = purge_organization(session, organization_id, batch_size=batch_size, storage=storage)
        if result is not None:
            results.append(result)
    return results


def organization_ids(session: Session) -> list[uuid.UUID]:
    """Every organization id, in creation order (a SECURITY DEFINER function; see the module docstring)."""
    rows = session.execute(text("SELECT retention_organization_ids()")).scalars().all()
    return [uuid.UUID(str(value)) for value in rows]


def purge_organization(
    session: Session,
    organization_id: uuid.UUID,
    *,
    batch_size: int = ORGANIZATION_PURGE_BATCH_SIZE,
    storage: ReportStorage | None = None,
) -> PurgeResult | None:
    """Remove one organization's data. Returns `None` when it is not pending deletion.

    `storage` is the private report storage the files are removed from; the
    configured one is used when it is not given.
    """
    storage = storage or build_report_storage(get_settings())
    set_tenant(session, organization_id)
    organizations = _table(Organization)
    row = session.execute(
        select(organizations.c.slug, organizations.c.deletion_requested_at).where(organizations.c.id == organization_id)
    ).one_or_none()
    session.rollback()  # end the read transaction; the deletes below open their own
    if row is None or row.deletion_requested_at is None:
        return None

    deleted: dict[str, int] = {}
    for table in TENANT_TABLES_IN_DELETE_ORDER:
        if table.name == Report.__tablename__:
            deleted[table.name] = _delete_reports(session, organization_id, storage, batch_size)
            continue
        deleted[table.name] = _delete_in_batches(session, table, table.c.organization_id == organization_id, batch_size)

    # The organization row and the record of its removal are one transaction:
    # a row cannot disappear without leaving the record behind.
    session.execute(organizations.delete().where(organizations.c.id == organization_id))
    audit_id = record(
        session,
        action=PURGE_ACTION,
        organization_id=organization_id,
        organization_slug=row.slug,
        resource_type="organization",
        resource_id=organization_id,
        user_agent="cli",
        meta={"deleted": deleted},
        source="cli",
    )
    session.commit()
    return PurgeResult(organization_id=organization_id, slug=row.slug, deleted=deleted, audit_id=audit_id)


def _delete_reports(session: Session, organization_id: uuid.UUID, storage: ReportStorage, batch_size: int) -> int:
    """Remove the organization's report files and report rows, one batch at a time.

    The files of a batch are removed before its rows, so a report row is never
    deleted while its file is still stored. A file that cannot be removed
    raises: the rows of that batch stay, and the next run tries again.
    """
    table = _table(Report)
    total = 0
    while True:
        rows = session.execute(
            select(table.c.id, table.c.storage_key).where(table.c.organization_id == organization_id).limit(batch_size)
        ).all()
        for _report_id, key in rows:
            if key is not None:
                storage.delete(str(key))
        result = session.execute(table.delete().where(table.c.id.in_([row.id for row in rows])))
        session.commit()
        total += rowcount(result)
        if len(rows) < batch_size:
            return total


def _delete_in_batches(session: Session, table: Table, where: ColumnElement[bool], batch_size: int) -> int:
    """Delete the matching rows `batch_size` at a time, committing each batch."""
    primary_key = list(table.primary_key.columns)
    total = 0
    while True:
        candidates = select(*primary_key).where(where).limit(batch_size)
        result = session.execute(table.delete().where(tuple_(*primary_key).in_(candidates)))
        session.commit()
        removed = rowcount(result)
        total += removed
        if removed < batch_size:
            return total
