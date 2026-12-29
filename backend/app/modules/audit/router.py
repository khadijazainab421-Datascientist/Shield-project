"""The audit-log route. The log is append-only, so there is one route and it reads."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import AwareDatetime
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import get_app_settings, get_limiter
from app.core.pagination import Page, PageParams
from app.core.permissions import Action, protected
from app.core.rate_limit import RateLimiter, enforce
from app.db.session import get_db
from app.modules.audit import reader
from app.modules.audit.models import AuditLog
from app.modules.audit.schemas import AuditLogOut
from app.modules.auth.dependencies import Principal, get_current_principal

router = APIRouter(prefix="/api/v1/audit-logs", tags=["audit"])

BUCKET = "audit.read.member"
WINDOW_SECONDS = 3600


def limit_reads(
    principal: Principal = Depends(get_current_principal),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> None:
    enforce(
        limiter,
        bucket=BUCKET,
        identifier=f"{principal.organization.id}:{principal.user.id}",
        limit=settings.AUDIT_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR,
        window_seconds=WINDOW_SECONDS,
    )


def _audit_log_out(row: AuditLog) -> AuditLogOut:
    return AuditLogOut(
        id=row.id,
        action=row.action,
        actor_user_id=row.actor_user_id,
        actor_role=row.actor_role,
        resource_type=row.resource_type,
        resource_id=row.resource_id,
        ip_address=row.ip_address,
        user_agent=row.user_agent,
        metadata=row.meta,
        source=row.source,
        created_at=row.created_at,
    )


@router.get(
    "",
    response_model=Page[AuditLogOut],
    **protected(
        Action.AUDIT_READ,
        summary="List the organization's audit log",
        description=(
            "The audit entries of the caller's organization, newest first. Entries are append-only: "
            "no route changes or removes one, and they are kept for the retention period. System-level "
            "entries, such as a failed sign-in for an unknown address, belong to no organization and are "
            "not listed."
        ),
    ),
)
def list_audit_logs(
    params: PageParams = Depends(),
    action: str | None = Query(default=None, max_length=80, description="Filter by action, such as `auth.login`."),
    actor_user_id: uuid.UUID | None = Query(default=None, description="Only entries of this user."),
    resource_type: str | None = Query(default=None, max_length=60, description="Filter by resource type."),
    resource_id: uuid.UUID | None = Query(default=None, description="Only entries about this resource."),
    created_from: AwareDatetime | None = Query(default=None, description="Only entries at or after this time."),
    created_to: AwareDatetime | None = Query(default=None, description="Only entries before this time."),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> Page[AuditLogOut]:
    rows, total = reader.list_audit_logs(
        db,
        organization_id=principal.organization.id,
        params=params,
        action=action,
        actor_user_id=actor_user_id,
        resource_type=resource_type,
        resource_id=resource_id,
        created_from=created_from,
        created_to=created_to,
    )
    return Page[AuditLogOut](
        items=[_audit_log_out(row) for row in rows], total=total, limit=params.limit, offset=params.offset
    )
