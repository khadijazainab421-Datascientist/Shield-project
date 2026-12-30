"""Schedules of assessments: list, set, and remove.

A schedule only says when an assessment is due. The worker's sweep starts it
(`app.worker.monitor_tasks`), with the same scope rules, limits, and checks as
an assessment a member starts.

The first assessment of a schedule is one full period after the schedule was
set, and changing the period starts it again. Setting and removing a schedule
in a loop therefore never starts an assessment, and cannot be used to pass the
hourly limit on starting them.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import ConflictError, ForbiddenError, NotFoundError
from app.core.pagination import PageParams
from app.modules.assets.models import Asset
from app.modules.assets.service import get_asset
from app.modules.audit.service import record
from app.modules.auth.service import PrincipalLike, RequestContext
from app.modules.monitoring.models import AssetMonitor
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan

_NOT_FOUND = "This asset has no schedule."
_NOT_VERIFIED = "The asset must be verified before its assessments can be scheduled."
_EMAIL_REQUIRED = "Verify your email address before scheduling assessments."

# Days for the periods of a fixed length; a month is a calendar month.
_PERIODS: dict[str, dict[str, int]] = {"daily": {"days": 1}, "weekly": {"days": 7}, "monthly": {"months": 1}}


@dataclass(frozen=True)
class MonitorView:
    """A schedule with its asset and the asset's two latest completed assessments, newest first."""

    monitor: AssetMonitor
    asset: Asset
    assessments: Sequence[Scan]


def _next_run(session: Session, frequency: str) -> datetime:
    period = _PERIODS[frequency]
    interval = func.make_interval(0, period.get("months", 0), 0, period.get("days", 0))
    due: datetime = session.execute(select(func.now() + interval)).scalar_one()
    return due


def _latest_assessments(
    session: Session, organization_id: uuid.UUID, asset_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[Scan]]:
    """The two latest completed assessments of each asset, as their primary asset."""
    rank = func.row_number().over(partition_by=Scan.asset_id, order_by=(Scan.finished_at.desc(), Scan.id))
    ranked = (
        select(Scan.id, rank.label("rank"))
        .where(Scan.organization_id == organization_id, Scan.asset_id.in_(asset_ids), Scan.status == "completed")
        .subquery()
    )
    found: dict[uuid.UUID, list[Scan]] = defaultdict(list)
    statement = select(Scan).join(ranked, ranked.c.id == Scan.id).where(ranked.c.rank <= 2).order_by(ranked.c.rank)
    for scan in session.scalars(statement):
        found[scan.asset_id].append(scan)
    return found


def _views(session: Session, organization_id: uuid.UUID, rows: Sequence[Any]) -> list[MonitorView]:
    latest = _latest_assessments(session, organization_id, [asset.id for _, asset in rows]) if rows else {}
    return [MonitorView(monitor=monitor, asset=asset, assessments=latest.get(asset.id, [])) for monitor, asset in rows]


def list_monitors(session: Session, *, organization_id: uuid.UUID, params: PageParams) -> tuple[list[MonitorView], int]:
    """One page of the organization's schedules, by hostname."""
    joined = (AssetMonitor.asset_id == Asset.id) & (Asset.organization_id == organization_id)
    filters = (AssetMonitor.organization_id == organization_id, Asset.deleted_at.is_(None))
    total = session.scalar(select(func.count()).select_from(AssetMonitor).join(Asset, joined).where(*filters))
    rows = session.execute(
        select(AssetMonitor, Asset)
        .join(Asset, joined)
        .where(*filters)
        .order_by(Asset.hostname, AssetMonitor.id)
        .limit(params.limit)
        .offset(params.offset)
    ).all()
    return _views(session, organization_id, rows), int(total or 0)


def set_monitor(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    asset_id: uuid.UUID,
    frequency: str,
    context: RequestContext,
) -> MonitorView:
    """Schedule the assessments of a verified asset, or change how often they run."""
    if not principal.email_verified:
        raise ForbiddenError(_EMAIL_REQUIRED, code="email_not_verified")
    organization_id = principal.organization.id
    asset = get_asset(session, organization_id=organization_id, asset_id=asset_id)
    if not asset.is_scannable:
        raise ConflictError(_NOT_VERIFIED, code="asset_not_verified", details={"asset_id": str(asset.id)})
    # Serializes the changes of one organization, so that the limit holds.
    session.execute(select(Organization.id).where(Organization.id == organization_id).with_for_update())
    monitor = session.scalar(
        select(AssetMonitor).where(AssetMonitor.organization_id == organization_id, AssetMonitor.asset_id == asset.id)
    )
    if monitor is not None and monitor.frequency == frequency:
        return _views(session, organization_id, [(monitor, asset)])[0]
    previous = monitor.frequency if monitor is not None else None
    next_run_at = _next_run(session, frequency)
    if monitor is None:
        count = session.scalar(
            select(func.count()).select_from(AssetMonitor).where(AssetMonitor.organization_id == organization_id)
        )
        if int(count or 0) >= settings.MONITOR_MAX_PER_ORGANIZATION:
            raise ConflictError(
                f"An organization can schedule the assessments of at most "
                f"{settings.MONITOR_MAX_PER_ORGANIZATION} assets.",
                code="monitor_limit_reached",
                details={"max": settings.MONITOR_MAX_PER_ORGANIZATION},
            )
        monitor = AssetMonitor(id=uuid.uuid4(), organization_id=organization_id, asset_id=asset.id)
        session.add(monitor)
    monitor.frequency = frequency
    monitor.next_run_at = next_run_at
    monitor.created_by_user_id = principal.user.id
    session.flush()
    _audit(session, principal, context, asset, "monitor.set", {"frequency": frequency, "previous": previous})
    session.commit()
    session.refresh(monitor)
    return _views(session, organization_id, [(monitor, asset)])[0]


def remove_monitor(session: Session, *, principal: PrincipalLike, asset_id: uuid.UUID, context: RequestContext) -> None:
    """Stop the scheduled assessments of an asset. What they stored stays."""
    organization_id = principal.organization.id
    asset = get_asset(session, organization_id=organization_id, asset_id=asset_id)
    monitor = session.scalar(
        select(AssetMonitor)
        .where(AssetMonitor.organization_id == organization_id, AssetMonitor.asset_id == asset.id)
        .with_for_update()
    )
    if monitor is None:
        raise NotFoundError(_NOT_FOUND)
    frequency = monitor.frequency
    session.delete(monitor)
    _audit(session, principal, context, asset, "monitor.removed", {"frequency": frequency})
    session.commit()


def _audit(
    session: Session,
    principal: PrincipalLike,
    context: RequestContext,
    asset: Asset,
    action: str,
    meta: dict[str, Any],
) -> None:
    record(
        session,
        action=action,
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="asset",
        resource_id=asset.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"hostname": asset.hostname, **meta},
    )


__all__ = ["MonitorView", "list_monitors", "remove_monitor", "set_monitor"]
