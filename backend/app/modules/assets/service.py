"""Assets: create, list, read, update, and soft delete (plan Sections 5.3 and 5.5).

Every function takes the request's database session and commits exactly once,
at the end, so a change and its audit row are written together.

The tenant context is already set when these functions run: the caller is
authenticated, and `get_current_principal` binds the session to the caller's
organization. Every query also names the organization, so an asset of another
organization is never found, whatever the caller's role.
"""

from __future__ import annotations

import uuid

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.constants import ATTESTATION_VERSION
from app.core.errors import ConflictError, NotFoundError, ServiceUnavailableError
from app.core.pagination import PageParams
from app.db.helpers import rowcount, violates_constraint
from app.modules.ai.models import AiAnalysis
from app.modules.assets.models import Asset, AssetVerification
from app.modules.assets.schemas import UpdateAssetRequest
from app.modules.audit.service import record
from app.modules.auth.service import PrincipalLike, RequestContext, utcnow
from app.modules.monitoring.models import AssetMonitor
from app.modules.reports.deletion import delete_reports_for_asset
from app.modules.reports.storage import ReportStorage

_ORIGIN_TAKEN = "An asset with this hostname and scheme already exists."
_REPORTS_NOT_REMOVED = "The asset could not be deleted: one of its report files could not be removed. Please try again."


def create_asset(
    session: Session,
    *,
    principal: PrincipalLike,
    asset_type: str,
    hostname: str,
    scheme: str,
    name: str | None,
    notes: str | None,
    context: RequestContext,
) -> Asset:
    """Create an unverified asset and record the authorization attestation with it."""
    asset = Asset(
        id=uuid.uuid4(),
        organization_id=principal.organization.id,
        type=asset_type,
        name=name or hostname,
        hostname=hostname,
        scheme=scheme,
        notes=_notes(notes),
        attestation_user_id=principal.user.id,
        attestation_at=utcnow(),
        attestation_ip=context.ip_address,
        attestation_version=ATTESTATION_VERSION,
    )
    try:
        with session.begin_nested():
            session.add(asset)
            session.flush()
    except IntegrityError as exc:
        if not violates_constraint(exc, "uq_assets_active_origin"):
            raise
        raise ConflictError(_ORIGIN_TAKEN, details={"field": "hostname"}) from exc

    record(
        session,
        action="asset.created",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="asset",
        resource_id=asset.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={
            "hostname": hostname,
            "scheme": scheme,
            "type": asset_type,
            "attestation_version": ATTESTATION_VERSION,
        },
    )
    session.commit()
    return asset


def list_assets(
    session: Session,
    *,
    organization_id: uuid.UUID,
    params: PageParams,
    asset_type: str | None = None,
    status: str | None = None,
    search: str | None = None,
) -> tuple[list[Asset], int]:
    """One page of the organization's assets that are not deleted, newest first."""
    filters = [Asset.organization_id == organization_id, Asset.deleted_at.is_(None)]
    if asset_type is not None:
        filters.append(Asset.type == asset_type)
    if status is not None:
        filters.append(Asset.verification_status == status)
    if search is not None and search.strip():
        # The wildcards a caller types are matched literally.
        term = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{term}%"
        filters.append(or_(Asset.hostname.ilike(pattern, escape="\\"), Asset.name.ilike(pattern, escape="\\")))

    total = int(session.scalar(select(func.count()).select_from(Asset).where(*filters)) or 0)
    statement = select(Asset).where(*filters).order_by(Asset.created_at.desc(), Asset.id.desc()).limit(params.limit)
    return list(session.scalars(statement.offset(params.offset))), total


def get_asset(session: Session, *, organization_id: uuid.UUID, asset_id: uuid.UUID) -> Asset:
    """The caller's asset, or `NotFoundError`. A deleted asset is not found."""
    asset = session.scalar(
        select(Asset).where(
            Asset.id == asset_id,
            Asset.organization_id == organization_id,
            Asset.deleted_at.is_(None),
        )
    )
    if asset is None:
        raise NotFoundError("Asset not found.")
    return asset


def update_asset(
    session: Session,
    *,
    principal: PrincipalLike,
    asset_id: uuid.UUID,
    payload: UpdateAssetRequest,
    context: RequestContext,
) -> Asset:
    """Apply the fields the caller provided. A change of target resets verification."""
    asset = get_asset(session, organization_id=principal.organization.id, asset_id=asset_id)
    previous: dict[str, str | None] = {}
    new: dict[str, str | None] = {}
    for field in ("name", "type", "hostname", "scheme"):
        if field in payload.model_fields_set:
            value = getattr(payload, field)
            if value != getattr(asset, field):
                previous[field] = getattr(asset, field)
                new[field] = value
                setattr(asset, field, value)
    if "notes" in payload.model_fields_set:
        notes = _notes(payload.notes)
        if notes != asset.notes:
            previous["notes"] = asset.notes
            new["notes"] = notes
            asset.notes = notes
    if not new:
        return asset

    target_changed = "hostname" in new or "scheme" in new
    cancelled = 0
    if target_changed:
        # The old verification no longer authorizes anything for the new target.
        cancelled = cancel_pending_challenges(session, asset_id=asset.id)
        asset.verification_status = "pending_verification"
        asset.verification_method = None
        asset.verified_at = None
        asset.verification_id = None

    try:
        with session.begin_nested():
            session.flush()
    except IntegrityError as exc:
        if not violates_constraint(exc, "uq_assets_active_origin"):
            raise
        raise ConflictError(_ORIGIN_TAKEN, details={"field": "hostname"}) from exc

    record(
        session,
        action="asset.updated",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="asset",
        resource_id=asset.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={
            "fields": sorted(new),
            "previous": previous,
            "new": new,
            "verification_reset": target_changed,
            "challenges_cancelled": cancelled,
        },
    )
    session.commit()
    return asset


def delete_asset(
    session: Session,
    *,
    principal: PrincipalLike,
    asset_id: uuid.UUID,
    context: RequestContext,
    storage: ReportStorage,
) -> None:
    """Soft delete the asset, and delete its reports with the files they name.

    The asset disappears from the product and its pending challenges are
    cancelled. Its PDF reports do not stay: their files are removed first and
    their rows are deleted in the same transaction (plan Section 5.3, "Report
    storage, download authorization, and retention"). Only the reports of this
    asset and of the caller's organization are touched.

    A file that cannot be removed leaves everything as it was: the transaction
    is rolled back, the asset is not deleted, and the caller is told to try
    again.
    """
    asset = get_asset(session, organization_id=principal.organization.id, asset_id=asset_id)
    asset.deleted_at = utcnow()
    cancelled = cancel_pending_challenges(session, asset_id=asset.id)
    session.execute(delete(AssetMonitor).where(AssetMonitor.asset_id == asset.id))
    session.execute(delete(AiAnalysis).where(AiAnalysis.asset_id == asset.id))
    try:
        removed = delete_reports_for_asset(
            session,
            organization_id=principal.organization.id,
            asset_id=asset.id,
            storage=storage,
        )
    except OSError as exc:
        session.rollback()
        raise ServiceUnavailableError(_REPORTS_NOT_REMOVED) from exc
    record(
        session,
        action="asset.deleted",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="asset",
        resource_id=asset.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={
            "hostname": asset.hostname,
            "scheme": asset.scheme,
            "challenges_cancelled": cancelled,
            "reports_deleted": removed.rows,
            "report_files_deleted": removed.files,
        },
    )
    session.commit()


def cancel_pending_challenges(session: Session, *, asset_id: uuid.UUID) -> int:
    """Cancel every challenge still pending for an asset; returns how many were cancelled."""
    return rowcount(
        session.execute(
            update(AssetVerification)
            .where(AssetVerification.asset_id == asset_id, AssetVerification.status == "pending")
            .values(status="cancelled")
            .execution_options(synchronize_session=False)
        )
    )


def _notes(notes: str | None) -> str | None:
    if notes is None:
        return None
    return notes.strip() or None


__all__ = [
    "cancel_pending_challenges",
    "create_asset",
    "delete_asset",
    "get_asset",
    "list_assets",
    "update_asset",
]
