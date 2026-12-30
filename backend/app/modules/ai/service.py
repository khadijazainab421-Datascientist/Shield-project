"""Requesting and reading analyses. The worker asks the AI service (`app.worker.ai_tasks`)."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import AI_ERROR_ENQUEUE_FAILED, AI_ERROR_WORKER_LOST, AI_STALE_AFTER_SECONDS
from app.core.errors import ConflictError, NotFoundError, ServiceUnavailableError
from app.core.pagination import PageParams
from app.modules.ai.models import AiAnalysis
from app.modules.assets.models import Asset
from app.modules.audit.service import record
from app.modules.auth.dependencies import Principal
from app.modules.auth.service import RequestContext, utcnow
from app.modules.findings.models import Finding
from app.modules.scans.models import Scan
from app.modules.scans.service import get_scan

ACTIVE_STATUSES = ("queued", "running")


def open_findings(organization_id: uuid.UUID, scan_id: uuid.UUID) -> tuple[ColumnElement[bool], ...]:
    """The findings an analysis is about: observed by the assessment, and not closed or accepted by a member."""
    return (
        Finding.organization_id == organization_id,
        Finding.last_scan_id == scan_id,
        Finding.triage_status.in_(("open", "in_progress")),
    )


def list_analyses(
    session: Session, *, organization_id: uuid.UUID, params: PageParams
) -> tuple[list[tuple[AiAnalysis, str]], int]:
    """One page of analyses with the hostname of their asset, newest first."""
    owned = AiAnalysis.organization_id == organization_id
    total = int(session.scalar(select(func.count()).select_from(AiAnalysis).where(owned)) or 0)
    rows = session.execute(
        select(AiAnalysis, Asset.hostname)
        .join(Asset, Asset.id == AiAnalysis.asset_id)
        .where(owned)
        .order_by(AiAnalysis.created_at.desc(), AiAnalysis.id.desc())
        .limit(params.limit)
        .offset(params.offset)
    )
    return [(analysis, hostname) for analysis, hostname in rows], total


def get_analysis(session: Session, *, organization_id: uuid.UUID, analysis_id: uuid.UUID) -> tuple[AiAnalysis, str]:
    row = session.execute(
        select(AiAnalysis, Asset.hostname)
        .join(Asset, Asset.id == AiAnalysis.asset_id)
        .where(AiAnalysis.id == analysis_id, AiAnalysis.organization_id == organization_id)
    ).one_or_none()
    if row is None:
        raise NotFoundError("Analysis not found.")
    return row[0], row[1]


def _supersede_stale(session: Session, *, organization_id: uuid.UUID, scan_id: uuid.UUID) -> None:
    """Refuse a second analysis while one is in progress; end one whose worker was lost."""
    cutoff = utcnow() - timedelta(seconds=AI_STALE_AFTER_SECONDS)
    active = session.scalars(
        select(AiAnalysis)
        .where(
            AiAnalysis.organization_id == organization_id,
            AiAnalysis.scan_id == scan_id,
            AiAnalysis.status.in_(ACTIVE_STATUSES),
        )
        .with_for_update()
    )
    for row in active.all():
        if row.updated_at >= cutoff:
            raise ConflictError(
                "The findings of this assessment are being analysed already.",
                code="analysis_in_progress",
                details={"analysis_id": str(row.id)},
            )
        row.status = "failed"
        row.error = AI_ERROR_WORKER_LOST


def create_analysis(
    session: Session,
    settings: Settings,
    *,
    principal: Principal,
    scan_id: uuid.UUID,
    context: RequestContext,
    enqueue: Callable[[uuid.UUID, uuid.UUID], object],
) -> tuple[AiAnalysis, str]:
    """Queue an analysis of the asset's latest assessment.

    An older assessment is refused: a finding belongs to the assessment that
    observed it last, so what is left under an older one is not what it found.
    """
    organization_id = principal.organization.id
    scan = get_scan(session, organization_id=organization_id, scan_id=scan_id)
    # Locked, so that of two requests at the same time the second one sees the first one's row.
    if session.scalar(select(Scan.id).where(Scan.id == scan.id).with_for_update()) is None:
        raise NotFoundError("Assessment not found.")
    if scan.status != "completed":
        raise ConflictError("The assessment has not completed.", code="scan_not_completed")
    latest = session.scalar(
        select(Scan.id)
        .where(Scan.organization_id == organization_id, Scan.asset_id == scan.asset_id, Scan.status == "completed")
        .order_by(Scan.finished_at.desc().nulls_last(), Scan.id.desc())
        .limit(1)
    )
    if latest != scan.id:
        raise ConflictError(
            "The asset has a newer assessment. Only the latest one can be analysed.", code="scan_not_latest"
        )
    if session.scalar(select(Finding.id).where(*open_findings(organization_id, scan.id)).limit(1)) is None:
        raise ConflictError("The assessment has no open findings to explain.", code="no_open_findings")
    _supersede_stale(session, organization_id=organization_id, scan_id=scan.id)

    hostname = session.scalars(select(Asset.hostname).where(Asset.id == scan.asset_id)).one()
    analysis = AiAnalysis(
        id=uuid.uuid4(),
        organization_id=organization_id,
        scan_id=scan.id,
        asset_id=scan.asset_id,
        requested_by_user_id=principal.user.id,
        status="queued",
    )
    session.add(analysis)
    record(
        session,
        action="ai.analysis_requested",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="ai_analysis",
        resource_id=analysis.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"scan_id": str(scan.id), "asset_id": str(scan.asset_id)},
    )
    session.commit()

    # Published after the commit, so that the worker always finds the row.
    try:
        enqueue(analysis.id, organization_id)
    except Exception as exc:
        analysis.status = "failed"
        analysis.error = AI_ERROR_ENQUEUE_FAILED
        session.commit()
        raise ServiceUnavailableError("The analysis could not be queued. Please try again.") from exc
    return analysis, hostname
