"""Asset routes and ownership verification (plan Section 5.5).

Every route is scoped to the caller's organization: an asset of another
organization is not found, whatever the caller's role. Verification is the only
outbound request these routes make, and it is limited to the exact DNS name or
the exact file URL of the challenge.

The list of an asset's assessments and of its detected components belongs to
the scan and findings work packages and is not mounted here.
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
from app.core.schemas import MessageOut
from app.db.session import get_db
from app.modules.assets import service, verification
from app.modules.assets.models import Asset, AssetVerification
from app.modules.assets.probes import (
    FileFetcher,
    TxtResolver,
    challenge_value,
    file_url,
    get_file_fetcher,
    get_txt_resolver,
    record_name,
)
from app.modules.assets.schemas import (
    AssetOut,
    AssetType,
    ChallengeOut,
    CreateAssetRequest,
    IssueChallengeRequest,
    UpdateAssetRequest,
    VerificationAttemptOut,
    VerificationMethod,
    VerificationOut,
    VerificationStatus,
    VerifyAssetRequest,
)
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.auth.service import RequestContext, utcnow
from app.modules.reports.dependencies import get_report_storage
from app.modules.reports.storage import ReportStorage

router = APIRouter(prefix="/api/v1/assets", tags=["assets"])

DELETED_MESSAGE = "The asset was deleted."


def _context(request: Request, settings: Settings) -> RequestContext:
    return RequestContext(ip_address=client_address(request, settings), user_agent=user_agent(request))


def _asset_out(asset: Asset) -> AssetOut:
    return AssetOut(
        id=asset.id,
        type=asset.type,  # type: ignore[arg-type]
        name=asset.name,
        hostname=asset.hostname,
        scheme=asset.scheme,  # type: ignore[arg-type]
        notes=asset.notes,
        verification_status=asset.verification_status,  # type: ignore[arg-type]
        verification_method=asset.verification_method,  # type: ignore[arg-type]
        verified_at=asset.verified_at,
        verification_id=asset.verification_id,
        scannable=asset.is_scannable,
        attested_by_user_id=asset.attestation_user_id,
        attested_at=asset.attestation_at,
        attestation_version=asset.attestation_version,
        created_at=asset.created_at,
        updated_at=asset.updated_at,
    )


def _verification_out(row: AssetVerification, asset: Asset, settings: Settings) -> VerificationOut:
    return VerificationOut(
        id=row.id,
        asset_id=row.asset_id,
        method=row.method,  # type: ignore[arg-type]
        status=verification.effective_status(row, utcnow()),  # type: ignore[arg-type]
        record_name=record_name(asset.hostname) if row.method == "dns_txt" else None,
        file_url=file_url(asset.hostname) if row.method == "http_file" else None,
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        verified_at=row.verified_at,
        attempt_count=row.attempt_count,
        attempts_remaining=verification.attempts_remaining(row, settings),
        failure_reason=row.failure_reason,
        evidence=row.evidence,
    )


def _limit_verification(limiter: RateLimiter, settings: Settings, principal: Principal) -> None:
    """Issuing a challenge and attempting a verification share one limit per organization."""
    enforce(
        limiter,
        bucket="verification",
        identifier=str(principal.organization.id),
        limit=settings.VERIFICATION_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )


@router.get(
    "",
    response_model=Page[AssetOut],
    **protected(Action.ASSET_READ, summary="List the organization's assets"),
)
def list_assets(
    params: PageParams = Depends(),
    type: AssetType | None = Query(default=None, description="Filter by asset type."),
    status: VerificationStatus | None = Query(default=None, description="Filter by verification status."),
    search: str | None = Query(default=None, max_length=200, description="Match part of the hostname or name."),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Page[AssetOut]:
    rows, total = service.list_assets(
        db,
        organization_id=principal.organization.id,
        params=params,
        asset_type=type,
        status=status,
        search=search,
    )
    return Page[AssetOut](
        items=[_asset_out(asset) for asset in rows], total=total, limit=params.limit, offset=params.offset
    )


@router.post(
    "",
    response_model=AssetOut,
    **protected(
        Action.ASSET_CREATE,
        summary="Create an asset",
        description=(
            "Creates one origin (a hostname with scheme http or https) in the caller's organization. "
            "The caller confirms that they are authorized to assess the target; the confirmation is "
            "recorded with the user, the time, and the address. A new asset is not verified and "
            "cannot be assessed until ownership is verified."
        ),
        csrf=True,
        status_code=201,
    ),
)
def create_asset(
    payload: CreateAssetRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AssetOut:
    asset = service.create_asset(
        db,
        principal=principal,
        asset_type=payload.type,
        hostname=payload.hostname,
        scheme=payload.scheme,
        name=payload.name,
        notes=payload.notes,
        context=_context(request, settings),
    )
    return _asset_out(asset)


@router.get(
    "/{asset_id}",
    response_model=AssetOut,
    **protected(Action.ASSET_READ, summary="Read one asset"),
)
def read_asset(
    asset_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> AssetOut:
    return _asset_out(service.get_asset(db, organization_id=principal.organization.id, asset_id=asset_id))


@router.patch(
    "/{asset_id}",
    response_model=AssetOut,
    **protected(
        Action.ASSET_UPDATE,
        summary="Update an asset",
        description=(
            "Changes the name, type, notes, hostname, or scheme. Changing the hostname or the scheme "
            "cancels the asset's pending challenges and resets it to pending verification."
        ),
        csrf=True,
    ),
)
def update_asset(
    asset_id: uuid.UUID,
    payload: UpdateAssetRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> AssetOut:
    asset = service.update_asset(
        db,
        principal=principal,
        asset_id=asset_id,
        payload=payload,
        context=_context(request, settings),
    )
    return _asset_out(asset)


@router.delete(
    "/{asset_id}",
    response_model=MessageOut,
    **protected(
        Action.ASSET_DELETE,
        summary="Delete an asset",
        description=(
            "Soft delete: the asset is no longer returned by the API and its pending challenges are "
            "cancelled. Its PDF reports are deleted with the files stored for them. Its audit records are "
            "kept for the retention period."
        ),
        csrf=True,
    ),
)
def delete_asset(
    asset_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    storage: ReportStorage = Depends(get_report_storage),
) -> MessageOut:
    service.delete_asset(
        db, principal=principal, asset_id=asset_id, context=_context(request, settings), storage=storage
    )
    return MessageOut(message=DELETED_MESSAGE)


@router.post(
    "/{asset_id}/verify/challenge",
    response_model=ChallengeOut,
    **protected(
        Action.ASSET_VERIFY,
        summary="Issue an ownership challenge",
        description=(
            "Returns a challenge for the DNS TXT or the HTTP file method. The value is shown once and "
            "only its SHA-256 is stored. A new challenge replaces the asset's previous pending one. "
            "Issuing and verifying share a rate limit per organization."
        ),
        csrf=True,
        status_code=201,
    ),
)
def issue_challenge(
    asset_id: uuid.UUID,
    payload: IssueChallengeRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> ChallengeOut:
    _limit_verification(limiter, settings, principal)
    issued = verification.issue_challenge(
        db,
        settings,
        principal=principal,
        asset_id=asset_id,
        method=payload.method,
        context=_context(request, settings),
    )
    row, asset = issued.verification, issued.asset
    return ChallengeOut(
        id=row.id,
        asset_id=row.asset_id,
        method=row.method,  # type: ignore[arg-type]
        status=row.status,  # type: ignore[arg-type]
        record_name=record_name(asset.hostname) if row.method == "dns_txt" else None,
        file_url=file_url(asset.hostname) if row.method == "http_file" else None,
        value=challenge_value(issued.token),
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        instructions=verification.INSTRUCTIONS[row.method],
    )


@router.post(
    "/{asset_id}/verify",
    response_model=VerificationAttemptOut,
    **protected(
        Action.ASSET_VERIFY,
        summary="Attempt an ownership verification",
        description=(
            "Reads the TXT record or the file for the challenge and compares it with the stored hash. "
            "A failed attempt keeps the challenge usable and counts toward its attempt limit; "
            "an expired, replaced, used, or failed challenge is refused. Issuing and verifying share "
            "a rate limit per organization."
        ),
        csrf=True,
    ),
)
def verify_asset(
    asset_id: uuid.UUID,
    payload: VerifyAssetRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
    resolver: TxtResolver = Depends(get_txt_resolver),
    fetcher: FileFetcher = Depends(get_file_fetcher),
) -> VerificationAttemptOut:
    _limit_verification(limiter, settings, principal)
    result = verification.attempt_verification(
        db,
        settings,
        principal=principal,
        asset_id=asset_id,
        verification_id=payload.verification_id,
        resolver=resolver,
        fetcher=fetcher,
        context=_context(request, settings),
    )
    if result.outcome == "verified":
        return VerificationAttemptOut(
            outcome="verified",
            asset=_asset_out(result.asset),
            verification=_verification_out(result.verification, result.asset, settings),
        )
    details = {
        "reason": result.reason,
        "attempts": result.verification.attempt_count,
        "attempts_remaining": result.attempts_remaining,
    }
    if result.outcome == "failed":
        raise verification.VerificationFailed(verification.FAILURE_MESSAGES[str(result.reason)], details=details)
    raise verification.VerificationUnavailable(verification.STATE_MESSAGES[str(result.reason)], details=details)


@router.get(
    "/{asset_id}/verifications",
    response_model=Page[VerificationOut],
    **protected(Action.VERIFICATION_READ, summary="List an asset's verification challenges"),
)
def list_verifications(
    asset_id: uuid.UUID,
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Page[VerificationOut]:
    """The challenge history. The value and its hash are never returned."""
    asset = service.get_asset(db, organization_id=principal.organization.id, asset_id=asset_id)
    rows, total = verification.list_verifications(
        db, organization_id=principal.organization.id, asset_id=asset.id, params=params
    )
    return Page[VerificationOut](
        items=[_verification_out(row, asset, settings) for row in rows],
        total=total,
        limit=params.limit,
        offset=params.offset,
    )


__all__ = ["VerificationMethod", "router"]
