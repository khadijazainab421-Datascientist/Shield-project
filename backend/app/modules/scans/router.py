"""Scan routes (WP5-B, plan Sections 5.3 and 5.5).

Every route is scoped to the caller's organization: a scan or an asset of
another organization is not found, whatever the caller's role. Starting an
assessment requires a verified email address and is rate limited per
organization. The routes never contact a target: they write the approved scope
and publish a task, and the worker does the rest.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import client_address, get_app_settings, get_limiter, user_agent
from app.core.pagination import Page, PageParams
from app.core.permissions import Action, protected
from app.core.rate_limit import RateLimiter, enforce
from app.db.session import get_db
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.auth.service import RequestContext
from app.modules.scans import service
from app.modules.scans.models import Scan, ScanJob, ScanScope
from app.modules.scans.schemas import (
    CreateScanRequest,
    ScanDetailOut,
    ScanJobOut,
    ScanJobStatus,
    ScanOut,
    ScanProgress,
    ScanScopeOut,
    ScanStatus,
)

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])
asset_scans_router = APIRouter(prefix="/api/v1/assets", tags=["scans"])

JOB_STATUSES: tuple[ScanJobStatus, ...] = ("queued", "running", "completed", "failed", "skipped", "not_assessed")


def _context(request: Request, settings: Settings) -> RequestContext:
    return RequestContext(ip_address=client_address(request, settings), user_agent=user_agent(request))


def get_scan_dispatcher(settings: Settings = Depends(get_app_settings)) -> Callable[[uuid.UUID, uuid.UUID], object]:
    """The function that publishes a scan to the worker.

    Imported here, not at module import, so that the Celery application is
    built from the settings the running application was created with.
    """
    from app.worker.celery_app import configure_celery, enqueue_scan

    configure_celery(settings)

    def dispatch(scan_id: uuid.UUID, organization_id: uuid.UUID) -> object:
        return enqueue_scan(scan_id, organization_id, settings=settings)

    return dispatch


def _scan_out(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id,
        organization_id=scan.organization_id,
        asset_id=scan.asset_id,
        requested_by_user_id=scan.requested_by_user_id,
        status=scan.status,  # type: ignore[arg-type]
        cancel_requested_at=scan.cancel_requested_at,
        configuration=scan.configuration,
        summary=scan.summary,
        observations=scan.observations,
        error=scan.error,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        created_at=scan.created_at,
        updated_at=scan.updated_at,
    )


def _job_out(job: ScanJob) -> ScanJobOut:
    return ScanJobOut(
        id=job.id,
        hostname=job.hostname,
        check_group=job.check_group,  # type: ignore[arg-type]
        status=job.status,  # type: ignore[arg-type]
        attempt=job.attempt,
        started_at=job.started_at,
        finished_at=job.finished_at,
        duration_ms=job.duration_ms,
        error=job.error,
    )


def _scope_out(row: ScanScope) -> ScanScopeOut:
    return ScanScopeOut(asset_id=row.asset_id, hostname=row.hostname, role=row.role)  # type: ignore[arg-type]


def _progress(jobs: list[ScanJob]) -> ScanProgress:
    counts: dict[str, Any] = dict.fromkeys(JOB_STATUSES, 0)
    for job in jobs:
        counts[job.status] = counts.get(job.status, 0) + 1
    return ScanProgress(total=len(jobs), **counts)


def _detail_out(scan: Scan, scope: list[ScanScope], jobs: list[ScanJob]) -> ScanDetailOut:
    return ScanDetailOut(
        **_scan_out(scan).model_dump(),
        scope=[_scope_out(row) for row in scope],
        jobs=[_job_out(job) for job in jobs],
        progress=_progress(jobs),
    )


@router.post(
    "",
    response_model=ScanOut,
    **protected(
        Action.SCAN_CREATE,
        summary="Start an assessment",
        description=(
            "Creates a queued assessment of the primary asset and, optionally, of up to three further "
            "assets of the same organization and type. Every asset must be verified and not deleted, and "
            "no queued or running assessment may already hold one of the hostnames. The caller must have "
            "a verified email address. Starting assessments is rate limited per organization."
        ),
        csrf=True,
        status_code=201,
    ),
)
def create_scan(
    payload: CreateScanRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
    enqueue: Callable[[uuid.UUID, uuid.UUID], object] = Depends(get_scan_dispatcher),
) -> ScanOut:
    enforce(
        limiter,
        bucket="scan",
        identifier=str(principal.organization.id),
        limit=settings.SCAN_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )
    scan = service.create_scan(
        db,
        settings,
        principal=principal,
        asset_id=payload.asset_id,
        additional_asset_ids=payload.additional_asset_ids,
        context=_context(request, settings),
        enqueue=enqueue,
    )
    return _scan_out(scan)


@router.get(
    "",
    response_model=Page[ScanOut],
    **protected(Action.SCAN_READ, summary="List the organization's assessments"),
)
def list_scans(
    params: PageParams = Depends(),
    status: ScanStatus | None = Query(default=None, description="Filter by scan status."),
    asset_id: uuid.UUID | None = Query(default=None, description="Only scans whose scope contains this asset."),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Page[ScanOut]:
    rows, total = service.list_scans(
        db,
        organization_id=principal.organization.id,
        params=params,
        status=status,
        asset_id=asset_id,
    )
    return Page[ScanOut](
        items=[_scan_out(scan) for scan in rows], total=total, limit=params.limit, offset=params.offset
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetailOut,
    **protected(
        Action.SCAN_READ,
        summary="Read one assessment",
        description="Returns the scan, its approved scope, and the progress of every check group.",
    ),
)
def read_scan(
    scan_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> ScanDetailOut:
    scan, scope, jobs = service.get_scan_detail(db, organization_id=principal.organization.id, scan_id=scan_id)
    return _detail_out(scan, scope, jobs)


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanDetailOut,
    **protected(
        Action.SCAN_CANCEL,
        summary="Cancel an assessment",
        description=(
            "A queued assessment is cancelled at once. A running assessment is asked to stop: it keeps "
            "its running status until the worker notices the request between two check groups, and "
            "nothing it has observed is stored. An assessment that has already finished cannot be cancelled."
        ),
        csrf=True,
    ),
)
def cancel_scan(
    scan_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> ScanDetailOut:
    service.cancel_scan(db, principal=principal, scan_id=scan_id, context=_context(request, settings))
    scan, scope, jobs = service.get_scan_detail(db, organization_id=principal.organization.id, scan_id=scan_id)
    return _detail_out(scan, scope, jobs)


@asset_scans_router.get(
    "/{asset_id}/scans",
    response_model=Page[ScanOut],
    **protected(
        Action.SCAN_READ,
        summary="List an asset's assessments",
        description="Every assessment whose approved scope contains the asset, whether primary or additional.",
    ),
)
def list_asset_scans(
    asset_id: uuid.UUID,
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Page[ScanOut]:
    rows, total = service.list_asset_scans(
        db, organization_id=principal.organization.id, asset_id=asset_id, params=params
    )
    return Page[ScanOut](
        items=[_scan_out(scan) for scan in rows], total=total, limit=params.limit, offset=params.offset
    )


__all__ = ["asset_scans_router", "get_scan_dispatcher", "router"]
