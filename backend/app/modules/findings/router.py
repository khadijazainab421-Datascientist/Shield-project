"""Finding routes (WP6).

Every route is scoped to the caller's organization: a finding of another
organization is not found, whatever the caller's role. The findings of an
asset that was soft-deleted stay readable. No route takes an organization id.

`/findings/summary` is declared before `/findings/{finding_id}`, so the fixed
path is never read as an identifier.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import client_address, get_app_settings, get_limiter, user_agent
from app.core.pagination import Page, PageParams
from app.core.permissions import Action, protected
from app.core.rate_limit import RateLimiter, enforce
from app.db.session import get_db
from app.modules.assets.models import AssetComponent
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.auth.service import RequestContext
from app.modules.findings import service
from app.modules.findings.models import FindingEvent
from app.modules.findings.schemas import (
    AssetComponentOut,
    FindingCountsOut,
    FindingEventOut,
    FindingOut,
    FindingSummaryOut,
    Severity,
    TriageFindingRequest,
    TriageStatus,
)

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])
scan_findings_router = APIRouter(prefix="/api/v1/scans", tags=["findings"])
asset_components_router = APIRouter(prefix="/api/v1/assets", tags=["components"])

# The width of `findings.rule_id`.
RULE_ID_MAX_LENGTH = 20

# One allowance per member for every read route of the package, one for the
# organization as a whole, and the same two for triage updates. All four
# limits are settings.
READ_BUCKET = "findings.read"
READ_MEMBER_BUCKET = "findings.read.member"
TRIAGE_BUCKET = "findings.triage"
TRIAGE_MEMBER_BUCKET = "findings.triage.member"
WINDOW_SECONDS = 3600


def _count(
    limiter: RateLimiter,
    principal: Principal,
    *,
    member_bucket: str,
    member_limit: int,
    bucket: str,
    limit: int,
) -> None:
    """Count one request of the member, then one of the member's organization.

    The member's own allowance is checked first, so a member who is over it
    does not use any of the organization's allowance. The organization limit
    is the ceiling for all members together, so one member can never lock the
    others out. The bucket in the `429` tells which of the two refused.
    """
    enforce(
        limiter,
        bucket=member_bucket,
        identifier=f"{principal.organization.id}:{principal.user.id}",
        limit=member_limit,
        window_seconds=WINDOW_SECONDS,
    )
    enforce(
        limiter,
        bucket=bucket,
        identifier=str(principal.organization.id),
        limit=limit,
        window_seconds=WINDOW_SECONDS,
    )


def limit_reads(
    principal: Principal = Depends(get_current_principal),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> None:
    """Count one read of the caller and of the caller's organization.

    A dependency, so that it runs after the route's action check (and its CSRF
    check) and before the request's own parameters are validated: every
    request that passes authentication and authorization counts once in each
    allowance, whatever its parameters and whatever it finds.
    """
    _count(
        limiter,
        principal,
        member_bucket=READ_MEMBER_BUCKET,
        member_limit=settings.FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR,
        bucket=READ_BUCKET,
        limit=settings.FINDINGS_READ_RATE_LIMIT_PER_HOUR,
    )


def limit_triage(
    principal: Principal = Depends(get_current_principal),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> None:
    """Count one triage update of the caller and of the caller's organization, like `limit_reads`."""
    _count(
        limiter,
        principal,
        member_bucket=TRIAGE_MEMBER_BUCKET,
        member_limit=settings.FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR,
        bucket=TRIAGE_BUCKET,
        limit=settings.FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR,
    )


def _context(request: Request, settings: Settings) -> RequestContext:
    return RequestContext(ip_address=client_address(request, settings), user_agent=user_agent(request))


def _summary_out(row: service.FindingRow) -> FindingSummaryOut:
    finding = row.finding
    return FindingSummaryOut(
        id=finding.id,
        asset_id=finding.asset_id,
        asset_hostname=row.asset_hostname,
        asset_deleted=row.asset_deleted,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        severity=finding.severity,  # type: ignore[arg-type]
        evidence_status=finding.evidence_status,  # type: ignore[arg-type]
        triage_status=finding.triage_status,  # type: ignore[arg-type]
        title=finding.title,
        detected_in_latest=finding.detected_in_latest,
        first_seen_at=finding.first_seen_at,
        last_seen_at=finding.last_seen_at,
        triaged_at=finding.triaged_at,
    )


def _finding_out(row: service.FindingRow) -> FindingOut:
    finding = row.finding
    return FindingOut(
        **_summary_out(row).model_dump(),
        description=finding.description,
        evidence=finding.evidence,
        remediation=finding.remediation,
        verification_steps=finding.verification_steps,
        references=finding.references,
        triage_note=finding.triage_note,
        triaged_by_user_id=finding.triaged_by_user_id,
        first_scan_id=finding.first_scan_id,
        last_scan_id=finding.last_scan_id,
        created_at=finding.created_at,
        updated_at=finding.updated_at,
    )


def _component_out(component: AssetComponent) -> AssetComponentOut:
    return AssetComponentOut(
        id=component.id,
        asset_id=component.asset_id,
        scan_id=component.scan_id,
        category=component.category,
        name=component.name,
        version=component.version,
        detection_source=component.detection_source,
        evidence=component.evidence,
        first_seen_at=component.first_seen_at,
        last_seen_at=component.last_seen_at,
        current=component.current,
    )


def _event_out(event: FindingEvent) -> FindingEventOut:
    return FindingEventOut(
        id=event.id,
        finding_id=event.finding_id,
        event_type=event.event_type,
        previous_status=event.previous_status,  # type: ignore[arg-type]
        new_status=event.new_status,  # type: ignore[arg-type]
        note=event.note,
        actor_user_id=event.actor_user_id,
        created_at=event.created_at,
    )


@router.get(
    "",
    response_model=Page[FindingSummaryOut],
    **protected(
        Action.FINDING_READ,
        summary="List the organization's findings",
        description=(
            "The findings of the caller's organization, most recently seen first. The findings of an "
            "asset that was deleted stay in the list with `asset_deleted` set. The list omits the "
            "evidence and the long rule texts; read one finding for those."
        ),
    ),
)
def list_findings(
    params: PageParams = Depends(),
    severity: Severity | None = Query(default=None, description="Filter by severity."),
    triage_status: TriageStatus | None = Query(default=None, description="Filter by triage status."),
    asset_id: uuid.UUID | None = Query(default=None, description="Only findings of this asset."),
    detected_in_latest: bool | None = Query(
        default=None, description="Only findings detected (or not detected) in the asset's latest assessment."
    ),
    rule_id: str | None = Query(default=None, max_length=RULE_ID_MAX_LENGTH, description="Filter by rule id."),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> Page[FindingSummaryOut]:
    rows, total = service.list_findings(
        db,
        organization_id=principal.organization.id,
        params=params,
        severity=severity,
        triage_status=triage_status,
        asset_id=asset_id,
        detected_in_latest=detected_in_latest,
        rule_id=rule_id,
    )
    return Page[FindingSummaryOut](
        items=[_summary_out(row) for row in rows], total=total, limit=params.limit, offset=params.offset
    )


@router.get(
    "/summary",
    response_model=FindingCountsOut,
    **protected(
        Action.FINDING_READ,
        summary="Read the organization's current counts",
        description=(
            "Counts by severity and triage status over the findings detected in the latest assessment "
            "of their asset, the current open risk (`open` and `in_progress`), and a provisional posture "
            "score computed from it. `false_positive`, `resolved`, and `accepted` findings are not open "
            "risk. The per-scan score stored with an assessment is never recalculated."
        ),
    ),
)
def read_finding_summary(
    asset_id: uuid.UUID | None = Query(default=None, description="Narrow the counts to this asset."),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> FindingCountsOut:
    return service.finding_counts(db, organization_id=principal.organization.id, asset_id=asset_id)


@router.get(
    "/{finding_id}",
    response_model=FindingOut,
    **protected(
        Action.FINDING_READ,
        summary="Read one finding",
        description="Returns the finding with its evidence exactly as the assessment stored it.",
    ),
)
def read_finding(
    finding_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> FindingOut:
    return _finding_out(service.get_finding(db, organization_id=principal.organization.id, finding_id=finding_id))


@router.get(
    "/{finding_id}/events",
    response_model=Page[FindingEventOut],
    **protected(
        Action.FINDING_READ,
        summary="List a finding's history",
        description="Every recorded change of the finding's triage status, newest first.",
    ),
)
def list_finding_events(
    finding_id: uuid.UUID,
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> Page[FindingEventOut]:
    events, total = service.list_finding_events(
        db, organization_id=principal.organization.id, finding_id=finding_id, params=params
    )
    return Page[FindingEventOut](
        items=[_event_out(event) for event in events], total=total, limit=params.limit, offset=params.offset
    )


@router.patch(
    "/{finding_id}",
    response_model=FindingOut,
    **protected(
        Action.FINDING_TRIAGE,
        summary="Triage one finding",
        description=(
            "Sets the triage status and the note of a finding; both are always sent, and a `null` note "
            "clears the note. A note is required for `false_positive` and `accepted`. A status and note "
            "that are both unchanged write nothing. A change updates the finding, appends one history "
            "event, and appends one audit entry in one transaction; the note is never copied into the "
            "audit entry. The findings of an asset that was deleted can be triaged."
        ),
        csrf=True,
    ),
)
def triage_finding(
    finding_id: uuid.UUID,
    payload: TriageFindingRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    _: None = Depends(limit_triage),
) -> FindingOut:
    row = service.triage_finding(
        db,
        principal=principal,
        finding_id=finding_id,
        triage_status=payload.triage_status,
        triage_note=payload.triage_note,
        context=_context(request, settings),
    )
    return _finding_out(row)


@scan_findings_router.get(
    "/{scan_id}/findings",
    response_model=Page[FindingSummaryOut],
    **protected(
        Action.SCAN_READ,
        summary="List an assessment's findings",
        description=(
            "The findings whose most recent observation is this assessment, most severe first. This is not "
            "a snapshot: a finding that a later assessment observed again is listed under that later "
            "assessment only, and the evidence that the finding's detail returns is the latest observation "
            "of the finding. The list omits the evidence and the long rule texts; read one finding for those."
        ),
    ),
)
def list_scan_findings(
    scan_id: uuid.UUID,
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> Page[FindingSummaryOut]:
    rows, total = service.list_scan_findings(
        db, organization_id=principal.organization.id, scan_id=scan_id, params=params
    )
    return Page[FindingSummaryOut](
        items=[_summary_out(row) for row in rows], total=total, limit=params.limit, offset=params.offset
    )


@asset_components_router.get(
    "/{asset_id}/components",
    response_model=Page[AssetComponentOut],
    **protected(
        Action.COMPONENT_READ,
        summary="List an asset's detected components",
        description=(
            "The technologies detected on the asset, by category and name. These are informational "
            "metadata, never a vulnerability claim. An asset that was deleted is not found."
        ),
    ),
)
def list_asset_components(
    asset_id: uuid.UUID,
    params: PageParams = Depends(),
    current: bool | None = Query(
        default=None, description="Only components detected (or no longer detected) in the asset's latest assessment."
    ),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> Page[AssetComponentOut]:
    components, total = service.list_asset_components(
        db, organization_id=principal.organization.id, asset_id=asset_id, params=params, current=current
    )
    return Page[AssetComponentOut](
        items=[_component_out(component) for component in components],
        total=total,
        limit=params.limit,
        offset=params.offset,
    )


__all__ = [
    "READ_BUCKET",
    "READ_MEMBER_BUCKET",
    "RULE_ID_MAX_LENGTH",
    "TRIAGE_BUCKET",
    "TRIAGE_MEMBER_BUCKET",
    "asset_components_router",
    "router",
    "scan_findings_router",
]
