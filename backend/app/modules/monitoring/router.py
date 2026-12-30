"""Monitoring routes: the schedules of assessments and what they found.

The routes never start an assessment and never contact a target. The worker's
periodic sweep starts what is due.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import client_address, get_app_settings, user_agent
from app.core.pagination import Page, PageParams
from app.core.permissions import Action, protected
from app.db.session import get_db
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.auth.service import RequestContext
from app.modules.monitoring import service
from app.modules.monitoring.schemas import MonitorAssessmentOut, MonitorOut, SetMonitorRequest
from app.modules.scans.models import Scan

router = APIRouter(prefix="/api/v1/monitors", tags=["monitoring"])
asset_monitor_router = APIRouter(prefix="/api/v1/assets", tags=["monitoring"])


def _context(request: Request, settings: Settings) -> RequestContext:
    return RequestContext(ip_address=client_address(request, settings), user_agent=user_agent(request))


def _assessment_out(scan: Scan) -> MonitorAssessmentOut:
    summary: dict[str, Any] = scan.summary or {}
    findings: dict[str, Any] = summary.get("findings") or {}
    return MonitorAssessmentOut(
        scan_id=scan.id,
        finished_at=scan.finished_at,
        posture_score=summary.get("posture_score"),
        findings=findings.get("total"),
        new=findings.get("new"),
        returned=findings.get("returned"),
        no_longer_detected=findings.get("absent"),
    )


def _monitor_out(view: service.MonitorView) -> MonitorOut:
    assessments = [_assessment_out(scan) for scan in view.assessments]
    monitor = view.monitor
    return MonitorOut(
        id=monitor.id,
        asset_id=view.asset.id,
        asset_name=view.asset.name,
        hostname=view.asset.hostname,
        asset_verified=view.asset.is_scannable,
        frequency=monitor.frequency,  # type: ignore[arg-type]
        next_run_at=monitor.next_run_at,
        last_run_at=monitor.last_run_at,
        last_outcome=monitor.last_outcome,  # type: ignore[arg-type]
        latest=assessments[0] if assessments else None,
        previous=assessments[1] if len(assessments) > 1 else None,
        created_at=monitor.created_at,
        updated_at=monitor.updated_at,
    )


@router.get(
    "",
    response_model=Page[MonitorOut],
    **protected(
        Action.MONITOR_READ,
        summary="List the organization's schedules",
        description="Every schedule with the asset's two latest completed assessments, by hostname.",
    ),
)
def list_monitors(
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Page[MonitorOut]:
    views, total = service.list_monitors(db, organization_id=principal.organization.id, params=params)
    return Page[MonitorOut](
        items=[_monitor_out(view) for view in views], total=total, limit=params.limit, offset=params.offset
    )


@asset_monitor_router.put(
    "/{asset_id}/monitor",
    response_model=MonitorOut,
    **protected(
        Action.MONITOR_MANAGE,
        summary="Schedule an asset's assessments",
        description=(
            "Creates the schedule, or changes its frequency. The next assessment is one full period from "
            "now. The asset must be verified and the caller must have a verified email address; the caller "
            "receives the notifications. Repeating the request changes nothing."
        ),
        csrf=True,
    ),
)
def set_monitor(
    asset_id: uuid.UUID,
    payload: SetMonitorRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> MonitorOut:
    view = service.set_monitor(
        db,
        settings,
        principal=principal,
        asset_id=asset_id,
        frequency=payload.frequency,
        context=_context(request, settings),
    )
    return _monitor_out(view)


@asset_monitor_router.delete(
    "/{asset_id}/monitor",
    response_model=None,
    **protected(
        Action.MONITOR_MANAGE,
        summary="Remove an asset's schedule",
        description="No further assessment is started. The assessments that ran stay.",
        csrf=True,
        status_code=204,
    ),
)
def remove_monitor(
    asset_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> None:
    service.remove_monitor(db, principal=principal, asset_id=asset_id, context=_context(request, settings))


__all__ = ["asset_monitor_router", "router"]
