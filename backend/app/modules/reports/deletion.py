"""Deletion of the reports of one asset: the rows and the files they name (WP9, plan Section 5.3).

Deleting an asset deletes its report rows and their stored files. The asset
itself is only soft deleted; its reports do not stay, because the plan requires
the rows and the files to go with the asset.

The order matters, because the database cannot remove a file:

* the rows are locked first, so a worker that is storing the file of one of
  them either finishes before the deletion reads the row, or finds no row
  afterwards and writes nothing;
* the files are removed before the rows, so a row is never deleted while its
  file is still stored;
* a file that cannot be removed raises, and the caller rolls its transaction
  back: the rows, and the asset, stay.

The function does not commit. It runs inside the caller's transaction, as the
application role and inside the caller's tenant context, so row-level security
hides every row of another organization. The organization is named in the query
as well.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.helpers import rowcount
from app.modules.reports.models import Report
from app.modules.reports.storage import ReportStorage


@dataclass(frozen=True)
class DeletedReports:
    """What one deletion removed: report rows, and the files that were stored for them."""

    rows: int
    files: int


def delete_reports_for_asset(
    session: Session,
    *,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    storage: ReportStorage,
) -> DeletedReports:
    """Delete the organization's report rows for one asset, and the files they name.

    Only rows of `organization_id` with `asset_id` are touched. A row without a
    storage key (queued, or failed before it was claimed) has no file. A key
    whose file is already gone is not an error: the row is deleted all the
    same.
    """
    rows = session.execute(
        select(Report.id, Report.storage_key)
        .where(Report.organization_id == organization_id, Report.asset_id == asset_id)
        # One order for the locks, so two deletions of the same asset can never
        # take them in opposite orders.
        .order_by(Report.id)
        .with_for_update()
    ).all()
    if not rows:
        return DeletedReports(rows=0, files=0)

    files = 0
    for _report_id, key in rows:
        if key is not None and storage.delete(str(key)):
            files += 1
    removed = rowcount(session.execute(delete(Report).where(Report.id.in_([row.id for row in rows]))))
    return DeletedReports(rows=removed, files=files)


__all__ = ["DeletedReports", "delete_reports_for_asset"]
