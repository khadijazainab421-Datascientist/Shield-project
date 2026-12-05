"""Request and response models for the scans API (WP5-B).

A scan is the record of one assessment of an approved scope. The detail view
carries the per-group progress the frontend polls; the list view does not.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.core.schemas import StrictModel

ScanStatus = Literal["queued", "running", "completed", "failed", "cancelled"]
ScanJobStatus = Literal["queued", "running", "completed", "failed", "skipped", "not_assessed"]
CheckGroup = Literal["https", "tls", "headers", "cookies", "content", "metadata", "dns"]
ScopeRole = Literal["primary", "additional"]


class CreateScanRequest(StrictModel):
    """The asset to assess and, optionally, further assets of the same organization."""

    asset_id: uuid.UUID
    additional_asset_ids: list[uuid.UUID] = Field(default_factory=list)


class ScanScopeOut(BaseModel):
    asset_id: uuid.UUID
    hostname: str
    role: ScopeRole


class ScanJobOut(BaseModel):
    id: uuid.UUID
    hostname: str
    check_group: CheckGroup
    status: ScanJobStatus
    attempt: int
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    error: str | None


class ScanProgress(BaseModel):
    """How many check groups are in each state."""

    total: int
    queued: int
    running: int
    completed: int
    failed: int
    skipped: int
    not_assessed: int


class ScanOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    asset_id: uuid.UUID
    requested_by_user_id: uuid.UUID | None
    status: ScanStatus
    # Set while a running scan has been asked to stop; the worker notices it
    # between check groups and ends the scan as cancelled.
    cancel_requested_at: datetime | None
    configuration: dict[str, Any]
    summary: dict[str, Any] | None
    observations: list[Any]
    error: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ScanDetailOut(ScanOut):
    scope: list[ScanScopeOut]
    jobs: list[ScanJobOut]
    progress: ScanProgress


__all__ = [
    "CheckGroup",
    "CreateScanRequest",
    "ScanDetailOut",
    "ScanJobOut",
    "ScanJobStatus",
    "ScanOut",
    "ScanProgress",
    "ScanScopeOut",
    "ScanStatus",
    "ScopeRole",
]
