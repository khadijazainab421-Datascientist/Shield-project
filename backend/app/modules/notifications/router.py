"""Notification routes: the feed behind the top-bar bell.

Personal, like the profile and the session list: every route reads or changes
the caller's own notifications only, and no route takes a user or an
organization id. Reading is part of the `notification.update` action
(see `app.core.permissions`).
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import get_app_settings, get_limiter
from app.core.pagination import PageParams
from app.core.permissions import Action, protected
from app.core.rate_limit import RateLimiter, enforce
from app.db.session import get_db
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.notifications import service
from app.modules.notifications.models import Notification
from app.modules.notifications.schemas import NotificationOut, NotificationPage, NotificationsReadOut

router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"])

BUCKET = "notifications.member"
WINDOW_SECONDS = 3600


def limit_requests(
    principal: Principal = Depends(get_current_principal),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> None:
    """One allowance per member for the three routes. The feed is personal, so there is no shared one."""
    enforce(
        limiter,
        bucket=BUCKET,
        identifier=f"{principal.organization.id}:{principal.user.id}",
        limit=settings.NOTIFICATIONS_RATE_LIMIT_PER_MEMBER_PER_HOUR,
        window_seconds=WINDOW_SECONDS,
    )


def _notification_out(row: Notification) -> NotificationOut:
    return NotificationOut(
        id=row.id,
        type=row.type,
        title=row.title,
        body=row.body,
        payload=row.payload,
        read_at=row.read_at,
        created_at=row.created_at,
    )


@router.get(
    "",
    response_model=NotificationPage,
    **protected(
        Action.NOTIFICATION_UPDATE,
        summary="List the caller's notifications",
        description=(
            "The caller's own notifications, newest first. `unread_count` counts every unread "
            "notification of the caller, whatever the filter and the page."
        ),
    ),
)
def list_notifications(
    params: PageParams = Depends(),
    unread: bool | None = Query(default=None, description="Only unread (or only read) notifications."),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_requests),
) -> NotificationPage:
    rows, total = service.list_notifications(db, principal=principal, params=params, unread=unread)
    return NotificationPage(
        items=[_notification_out(row) for row in rows],
        total=total,
        limit=params.limit,
        offset=params.offset,
        unread_count=service.unread_count(db, principal=principal),
    )


@router.post(
    "/read-all",
    response_model=NotificationsReadOut,
    **protected(Action.NOTIFICATION_UPDATE, summary="Mark all of the caller's notifications as read", csrf=True),
)
def read_all(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_requests),
) -> NotificationsReadOut:
    updated = service.mark_all_read(db, principal=principal)
    return NotificationsReadOut(updated=updated, unread_count=service.unread_count(db, principal=principal))


@router.post(
    "/{notification_id}/read",
    response_model=NotificationOut,
    **protected(
        Action.NOTIFICATION_UPDATE,
        summary="Mark one notification as read",
        description="Repeating the request changes nothing. Another member's notification is not found.",
        csrf=True,
    ),
)
def read_one(
    notification_id: uuid.UUID,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_requests),
) -> NotificationOut:
    return _notification_out(service.mark_read(db, principal=principal, notification_id=notification_id))
