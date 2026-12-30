"""AI analyst routes. None of them calls the AI service: the worker does."""

from __future__ import annotations

import uuid
from collections.abc import Callable

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import client_address, get_app_settings, get_limiter, user_agent
from app.core.errors import ConflictError
from app.core.pagination import Page, PageParams
from app.core.permissions import Action, protected
from app.core.rate_limit import RateLimiter, enforce
from app.db.session import get_db
from app.modules.ai import service
from app.modules.ai.models import AiAnalysis
from app.modules.ai.schemas import AiStatusOut, AnalysisOut, AnalysisSummaryOut, CreateAnalysisRequest
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.auth.service import RequestContext

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])

CREATE_BUCKET = "ai_analysis"
WINDOW_SECONDS = 86_400


def get_analysis_dispatcher(settings: Settings = Depends(get_app_settings)) -> Callable[[uuid.UUID, uuid.UUID], object]:
    """The function that publishes an analysis. Imported late, like the report dispatcher."""
    from app.worker.celery_app import configure_celery, enqueue_analysis

    configure_celery(settings)

    def dispatch(analysis_id: uuid.UUID, organization_id: uuid.UUID) -> object:
        return enqueue_analysis(analysis_id, organization_id)

    return dispatch


def _fields(analysis: AiAnalysis, hostname: str) -> dict[str, object]:
    return {
        "id": analysis.id,
        "scan_id": analysis.scan_id,
        "asset_id": analysis.asset_id,
        "hostname": hostname,
        "status": analysis.status,
        "error": analysis.error,
        "model": analysis.model,
        "created_at": analysis.created_at,
        "completed_at": analysis.completed_at,
    }


def _analysis_out(analysis: AiAnalysis, hostname: str) -> AnalysisOut:
    return AnalysisOut.model_validate({**_fields(analysis, hostname), "result": analysis.result})


@router.get(
    "/status",
    response_model=AiStatusOut,
    **protected(
        Action.ANALYSIS_READ,
        summary="Read whether the AI analyst is set up",
        description="`available` is false until the operator names a model. It does not test the connection.",
    ),
)
def read_status(settings: Settings = Depends(get_app_settings)) -> AiStatusOut:
    return AiStatusOut(available=bool(settings.AI_MODEL))


@router.get(
    "/analyses",
    response_model=Page[AnalysisSummaryOut],
    **protected(
        Action.ANALYSIS_READ,
        summary="List the organization's analyses",
        description="One page of the caller's organization's analyses, newest first, without their text.",
    ),
)
def list_analyses(
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Page[AnalysisSummaryOut]:
    rows, total = service.list_analyses(db, organization_id=principal.organization.id, params=params)
    return Page[AnalysisSummaryOut](
        items=[AnalysisSummaryOut.model_validate(_fields(*row)) for row in rows],
        total=total,
        limit=params.limit,
        offset=params.offset,
    )


@router.get(
    "/analyses/{analysis_id}",
    response_model=AnalysisOut,
    **protected(
        Action.ANALYSIS_READ,
        summary="Read one analysis",
        description=(
            "The state of one analysis of the caller's organization and, once it is `ready`, its text. The title, "
            "severity, and hostname of each item are those of the finding when it was analysed."
        ),
    ),
)
def read_analysis(
    analysis_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> AnalysisOut:
    return _analysis_out(*service.get_analysis(db, organization_id=principal.organization.id, analysis_id=analysis_id))


@router.post(
    "/analyses",
    response_model=AnalysisOut,
    **protected(
        Action.ANALYSIS_CREATE,
        summary="Request an explanation of an assessment's findings",
        description=(
            "Queues an analysis of the open findings of an asset's latest completed assessment. The worker sends the "
            "text of the matching rules to the AI service; no hostname, evidence, or note is sent. Requests are "
            "limited per organization and day."
        ),
        csrf=True,
        status_code=202,
    ),
)
def create_analysis(
    payload: CreateAnalysisRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
    enqueue: Callable[[uuid.UUID, uuid.UUID], object] = Depends(get_analysis_dispatcher),
) -> AnalysisOut:
    if not settings.AI_MODEL:
        raise ConflictError("The AI analyst is not set up.", code="ai_not_configured")
    enforce(
        limiter,
        bucket=CREATE_BUCKET,
        identifier=str(principal.organization.id),
        limit=settings.AI_RATE_LIMIT_PER_DAY,
        window_seconds=WINDOW_SECONDS,
    )
    return _analysis_out(
        *service.create_analysis(
            db,
            settings,
            principal=principal,
            scan_id=payload.scan_id,
            context=RequestContext(ip_address=client_address(request, settings), user_agent=user_agent(request)),
            enqueue=enqueue,
        )
    )


__all__ = ["CREATE_BUCKET", "WINDOW_SECONDS", "get_analysis_dispatcher", "router"]
