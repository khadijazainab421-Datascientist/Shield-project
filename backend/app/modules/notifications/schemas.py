"""Response models for the notifications API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.core.pagination import Page


class NotificationOut(BaseModel):
    id: uuid.UUID
    type: str
    title: str
    body: str | None
    payload: dict[str, Any] = Field(description="Identifiers of what the notification is about, such as `scan_id`.")
    read_at: datetime | None
    created_at: datetime


class NotificationPage(Page[NotificationOut]):
    """One page of the feed, with the count the bell shows whatever the filter is."""

    unread_count: int


class NotificationsReadOut(BaseModel):
    updated: int = Field(description="How many notifications this request marked as read.")
    unread_count: int
