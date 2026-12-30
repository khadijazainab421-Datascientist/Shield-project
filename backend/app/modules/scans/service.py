"""Scans: start, list, read, and cancel (WP5-B, plan Sections 5.3 and 5.5).

Every function takes the request's database session and commits exactly once,
at the end, so a change and its audit row are written together.

The tenant context is already set when these functions run. Every query also
names the organization, so a scan or an asset of another organization is never
found, whatever the caller's role.

The approved scope of a scan is written here and only here: the primary asset
plus the listed additional assets, all verified, not deleted, of the caller's
organization and of the same type. The worker reads that scope back from
`scan_scope` and cannot add to it.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence

from sqlalchemy import case, exists, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import ACTIVE_SCAN_STATUSES, SCAN_ERROR_ENQUEUE_FAILED
from app.core.errors import ConflictError, ForbiddenError, NotFoundError, ServiceUnavailableError, ValidationError
from app.core.pagination import PageParams
from app.db.helpers import violates_constraint
from app.modules.assets.service import get_asset
from app.modules.audit.service import record
from app.modules.auth.service import PrincipalLike, RequestContext, utcnow
from app.modules.scans.models import Scan, ScanJob, ScanScope
from app.modules.scans.persistence import ScanPlan as _Plan
from app.modules.scans.persistence import create_jobs, finish_unfinished_jobs, notify_user, release_scope
from app.scanner.checks import GROUP_ORDER

_NOT_FOUND = "Scan not found."
_ALREADY_ACTIVE = "An assessment of one of these hostnames is already queued or running."
_NOT_VERIFIED = "Every asset in the scope must be verified before it can be assessed."
_NOT_CANCELLABLE = "The scan has already finished."
_EMAIL_REQUIRED = "Verify your email address before starting an assessment."
_QUEUE_UNAVAILABLE = "The assessment could not be queued. Please try again in a moment."

Enqueue = Callable[[uuid.UUID, uuid.UUID], object]


def scan_limits(settings: Settings) -> dict[str, int]:
    """The limits stored with an assessment."""
    return {
        "base_timeout_seconds": settings.SCAN_BASE_TIMEOUT_SECONDS,
        "extra_host_timeout_seconds": settings.SCAN_EXTRA_HOST_TIMEOUT_SECONDS,
        "max_redirects": settings.SCAN_MAX_REDIRECTS,
        "max_body_bytes": settings.SCAN_MAX_BODY_BYTES,
    }


def _active_hostnames(session: Session, organization_id: uuid.UUID, hostnames: Sequence[str]) -> list[str]:
    """The hostnames of the scope that a queued or running scan already holds."""
    rows = session.execute(
        select(ScanScope.hostname)
        .join(Scan, Scan.id == ScanScope.scan_id)
        .where(
            ScanScope.organization_id == organization_id,
            ScanScope.hostname.in_(list(hostnames)),
            ScanScope.released_at.is_(None),
            Scan.status.in_(ACTIVE_SCAN_STATUSES),
        )
        .order_by(ScanScope.hostname)
    ).scalars()
    return list(rows)


def create_scan(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    asset_id: uuid.UUID,
    additional_asset_ids: Sequence[uuid.UUID],
    context: RequestContext,
    enqueue: Enqueue,
) -> Scan:
    """Create a queued scan for the approved scope and publish it to the worker.

    The scan row, its scope, and its planned jobs are committed before the task
    is published, so the worker always finds the row it is asked to run. When
    the broker cannot be reached the scan is recorded as failed (it never ran)
    and the caller is told that the queue is unavailable.
    """
    if not principal.email_verified:
        raise ForbiddenError(_EMAIL_REQUIRED, code="email_not_verified")
    if len(additional_asset_ids) > settings.SCAN_MAX_ADDITIONAL_ASSETS:
        raise ValidationError(
            f"At most {settings.SCAN_MAX_ADDITIONAL_ASSETS} additional assets may be assessed with the primary asset.",
            details={"field": "additional_asset_ids", "max": settings.SCAN_MAX_ADDITIONAL_ASSETS},
        )
    if len(set(additional_asset_ids)) != len(additional_asset_ids):
        raise ValidationError("The same asset was listed more than once.", details={"field": "additional_asset_ids"})
    if asset_id in additional_asset_ids:
        raise ValidationError(
            "The primary asset must not be listed again as an additional asset.",
            details={"field": "additional_asset_ids"},
        )

    organization_id = principal.organization.id
    primary = get_asset(session, organization_id=organization_id, asset_id=asset_id)
    assets = [
        primary,
        *(get_asset(session, organization_id=organization_id, asset_id=item) for item in additional_asset_ids),
    ]
    for asset in assets[1:]:
        if asset.type != primary.type:
            raise ValidationError(
                "Every additional asset must be of the same type as the primary asset.",
                details={"field": "additional_asset_ids", "asset_id": str(asset.id), "type": asset.type},
            )
    for asset in assets:
        if not asset.is_scannable:
            raise ConflictError(_NOT_VERIFIED, code="asset_not_verified", details={"asset_id": str(asset.id)})
    hostnames = tuple(asset.hostname for asset in assets)
    taken = _active_hostnames(session, organization_id, hostnames)
    if taken:
        raise ConflictError(_ALREADY_ACTIVE, code="scan_already_active", details={"hostnames": taken})

    scan = Scan(
        id=uuid.uuid4(),
        organization_id=organization_id,
        asset_id=primary.id,
        requested_by_user_id=principal.user.id,
        status="queued",
        configuration={
            "hostnames": list(hostnames),
            "asset_ids": [str(asset.id) for asset in assets],
            "limits": scan_limits(settings),
        },
    )
    session.add(scan)
    # The scope rows are inserted one at a time, in hostname order. Every
    # request then takes the partial unique index's locks in the same order, so
    # two requests whose scopes overlap cannot wait for each other and
    # deadlock, whatever order the caller listed the assets in. The index still
    # decides which request wins: the loser waits for the winner's commit and
    # is refused by the unique index.
    scope_rows = sorted(
        (
            {
                "scan_id": scan.id,
                "asset_id": asset.id,
                "organization_id": organization_id,
                "role": "primary" if asset is primary else "additional",
                "hostname": asset.hostname,
            }
            for asset in assets
        ),
        key=lambda row: (row["hostname"], row["asset_id"]),
    )
    try:
        with session.begin_nested():
            session.flush()  # the scan row every scope row refers to
            for row in scope_rows:
                session.execute(pg_insert(ScanScope).values(**row))
    except IntegrityError as exc:
        # Another request created a scan for one of these hostnames first. The
        # partial unique index on the scope is what makes that impossible to miss.
        if not violates_constraint(exc, "uq_scan_scope_active_hostname"):
            raise
        raise ConflictError(
            _ALREADY_ACTIVE, code="scan_already_active", details={"hostnames": list(hostnames)}
        ) from exc
    # After the flush: the job rows refer to a scan row that exists.
    create_jobs(session, scan_id=scan.id, organization_id=organization_id, hostnames=hostnames)

    record(
        session,
        action="scan.created",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="scan",
        resource_id=scan.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"hostnames": list(hostnames), "asset_ids": [str(asset.id) for asset in assets]},
    )
    session.commit()

    try:
        enqueue(scan.id, organization_id)
    except Exception as exc:
        _fail_unpublished(session, scan, principal=principal, context=context)
        raise ServiceUnavailableError(_QUEUE_UNAVAILABLE, details={"scan_id": str(scan.id)}) from exc
    return scan


def _fail_unpublished(
    session: Session,
    scan: Scan,
    *,
    principal: PrincipalLike,
    context: RequestContext,
) -> None:
    """Record that the scan never ran because it could not be queued."""
    plan = _Plan(
        scan_id=scan.id,
        organization_id=scan.organization_id,
        organization_slug=principal.organization.slug,
        requested_by_user_id=scan.requested_by_user_id,
        targets=(),
    )
    scan.status = "failed"
    scan.error = SCAN_ERROR_ENQUEUE_FAILED
    scan.finished_at = utcnow()
    finish_unfinished_jobs(session, plan, error=SCAN_ERROR_ENQUEUE_FAILED)
    release_scope(session, scan_id=scan.id, organization_id=scan.organization_id)
    record(
        session,
        action="scan.failed",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="scan",
        resource_id=scan.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"reason": SCAN_ERROR_ENQUEUE_FAILED},
    )
    session.commit()


def list_scans(
    session: Session,
    *,
    organization_id: uuid.UUID,
    params: PageParams,
    status: str | None = None,
    asset_id: uuid.UUID | None = None,
) -> tuple[list[Scan], int]:
    """One page of the organization's scans, newest first."""
    filters = [Scan.organization_id == organization_id]
    if status is not None:
        filters.append(Scan.status == status)
    if asset_id is not None:
        filters.append(exists().where(ScanScope.scan_id == Scan.id, ScanScope.asset_id == asset_id))
    total = int(session.scalar(select(func.count()).select_from(Scan).where(*filters)) or 0)
    statement = select(Scan).where(*filters).order_by(Scan.created_at.desc(), Scan.id.desc()).limit(params.limit)
    return list(session.scalars(statement.offset(params.offset))), total


def list_asset_scans(
    session: Session,
    *,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    params: PageParams,
) -> tuple[list[Scan], int]:
    """One page of the scans whose approved scope contains the asset, newest first."""
    get_asset(session, organization_id=organization_id, asset_id=asset_id)  # 404 for another organization
    return list_scans(session, organization_id=organization_id, params=params, asset_id=asset_id)


def get_scan(session: Session, *, organization_id: uuid.UUID, scan_id: uuid.UUID) -> Scan:
    """The caller's scan, or `NotFoundError`."""
    scan = session.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization_id))
    if scan is None:
        raise NotFoundError(_NOT_FOUND)
    return scan


def get_scan_detail(
    session: Session, *, organization_id: uuid.UUID, scan_id: uuid.UUID
) -> tuple[Scan, list[ScanScope], list[ScanJob]]:
    """The scan, its approved scope (primary asset first), and its jobs in the order they run."""
    scan = get_scan(session, organization_id=organization_id, scan_id=scan_id)
    scope = list(
        session.scalars(
            select(ScanScope)
            .where(ScanScope.scan_id == scan.id, ScanScope.organization_id == organization_id)
            .order_by(case((ScanScope.role == "primary", 0), else_=1), ScanScope.hostname)
        )
    )
    group_order = case({group: index for index, group in enumerate(GROUP_ORDER)}, value=ScanJob.check_group)
    host_order = case({row.hostname: index for index, row in enumerate(scope)}, value=ScanJob.hostname)
    jobs = list(
        session.scalars(
            select(ScanJob)
            .where(ScanJob.scan_id == scan.id, ScanJob.organization_id == organization_id)
            .order_by(host_order, group_order)
        )
    )
    return scan, scope, jobs


def cancel_scan(
    session: Session,
    *,
    principal: PrincipalLike,
    scan_id: uuid.UUID,
    context: RequestContext,
) -> Scan:
    """Cancel a scan. A queued scan is cancelled at once; a running scan is asked to stop.

    A running scan keeps its `running` status until the worker notices the
    request between two check groups: the assessment cannot be interrupted in
    the middle of a request, and nothing it has seen is stored.
    """
    organization_id = principal.organization.id
    scan = session.execute(
        select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization_id).with_for_update()
    ).scalar_one_or_none()
    if scan is None:
        raise NotFoundError(_NOT_FOUND)
    now = utcnow()
    if scan.status == "queued":
        scan.status = "cancelled"
        scan.cancel_requested_at = now
        scan.finished_at = now
        plan = _Plan(
            scan_id=scan.id,
            organization_id=organization_id,
            organization_slug=principal.organization.slug,
            requested_by_user_id=scan.requested_by_user_id,
            targets=(),
        )
        finish_unfinished_jobs(session, plan, error="cancelled")
        release_scope(session, scan_id=scan.id, organization_id=organization_id)
        action = "scan.cancelled"
    elif scan.status == "running":
        if scan.cancel_requested_at is not None:
            return scan  # already asked to stop; asking again changes nothing
        scan.cancel_requested_at = now
        action = "scan.cancel_requested"
    else:
        raise ConflictError(_NOT_CANCELLABLE, code="scan_not_cancellable", details={"status": scan.status})

    record(
        session,
        action=action,
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="scan",
        resource_id=scan.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"status": scan.status},
    )
    if scan.status == "cancelled" and scan.requested_by_user_id not in (None, principal.user.id):
        notify_user(
            session,
            organization_id=organization_id,
            user_id=scan.requested_by_user_id,
            kind="scan_cancelled",
            title="Assessment cancelled",
            body="An assessment you requested was cancelled.",
            payload={"scan_id": scan.id, "status": "cancelled"},
        )
    session.commit()
    return scan


__all__ = [
    "Enqueue",
    "cancel_scan",
    "create_scan",
    "get_scan",
    "get_scan_detail",
    "list_asset_scans",
    "list_scans",
    "scan_limits",
]
