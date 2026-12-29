"""The caller's own notifications: list, mark one read, mark all read.

A notification belongs to one user of one organization. Row-level security
hides the rows of other organizations; it cannot tell two members of the same
organization apart, so every query here names the user as well. Another
member's notification is not found, like one that does not exist.

Rows are written where the event happens (the workers and the verification
service). Nothing here creates or deletes one.
"""

from __future__ import annotations

import uuid

from sqlalchemy import ColumnElement, func, select, update
from sqlalchemy.orm import Session

from app.core.errors import NotFoundError
from app.core.pagination import PageParams
from app.db.helpers import rowcount
from app.modules.auth.service import PrincipalLike, utcnow
from app.modules.notifications.models import Notification


def _own(principal: PrincipalLike) -> list[ColumnElement[bool]]:
    return [
        Notification.organization_id == principal.organization.id,
        Notification.user_id == principal.user.id,
    ]


def unread_count(session: Session, *, principal: PrincipalLike) -> int:
    statement = select(func.count()).select_from(Notification).where(*_own(principal), Notification.read_at.is_(None))
    return int(session.scalar(statement) or 0)


def list_notifications(
    session: Session, *, principal: PrincipalLike, params: PageParams, unread: bool | None = None
) -> tuple[list[Notification], int]:
    """One page of the caller's notifications, newest first, and how many match."""
    filters = _own(principal)
    if unread is not None:
        filters.append(Notification.read_at.is_(None) if unread else Notification.read_at.is_not(None))
    total = int(session.scalar(select(func.count()).select_from(Notification).where(*filters)) or 0)
    statement = (
        select(Notification)
        .where(*filters)
        .order_by(Notification.created_at.desc(), Notification.id)
        .limit(params.limit)
        .offset(params.offset)
    )
    return list(session.scalars(statement).all()), total


def mark_read(session: Session, *, principal: PrincipalLike, notification_id: uuid.UUID) -> Notification:
    """Mark one notification as read. A notification that was already read keeps its first `read_at`."""
    own = [*_own(principal), Notification.id == notification_id]
    session.execute(
        update(Notification)
        .where(*own, Notification.read_at.is_(None))
        .values(read_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    notification = session.scalar(select(Notification).where(*own))
    if notification is None:
        raise NotFoundError("Notification not found.")
    session.commit()
    return notification


def mark_all_read(session: Session, *, principal: PrincipalLike) -> int:
    """Mark every unread notification of the caller as read; returns how many changed."""
    updated = rowcount(
        session.execute(
            update(Notification)
            .where(*_own(principal), Notification.read_at.is_(None))
            .values(read_at=utcnow())
            .execution_options(synchronize_session=False)
        )
    )
    session.commit()
    return updated
