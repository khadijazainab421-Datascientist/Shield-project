"""Reading the audit log. Only reads: rows are written by `app.modules.audit.service.record`."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.pagination import PageParams
from app.modules.audit.models import AuditLog


def list_audit_logs(
    session: Session,
    *,
    organization_id: uuid.UUID,
    params: PageParams,
    action: str | None = None,
    actor_user_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
) -> tuple[list[AuditLog], int]:
    """One page of the organization's audit log, newest first, and how many entries match.

    The organization is named here and by row-level security. A system-level
    entry has no organization, so it matches no tenant.
    """
    filters = [AuditLog.organization_id == organization_id]
    if action is not None:
        filters.append(AuditLog.action == action)
    if actor_user_id is not None:
        filters.append(AuditLog.actor_user_id == actor_user_id)
    if resource_type is not None:
        filters.append(AuditLog.resource_type == resource_type)
    if resource_id is not None:
        filters.append(AuditLog.resource_id == resource_id)
    if created_from is not None:
        filters.append(AuditLog.created_at >= created_from)
    if created_to is not None:
        filters.append(AuditLog.created_at < created_to)
    total = int(session.scalar(select(func.count()).select_from(AuditLog).where(*filters)) or 0)
    statement = (
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.created_at.desc(), AuditLog.id)
        .limit(params.limit)
        .offset(params.offset)
    )
    return list(session.scalars(statement).all()), total
