"""Request and response models for the reports API (WP9).

The response model has no storage key: where a file is stored is an internal
detail, and a key is never built from a request. `error` is the
machine-readable reason of a failed or missing report, never a stack trace.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.core.schemas import StrictModel

ReportStatus = Literal["queued", "generating", "ready", "failed", "missing"]

# The same values as the literal, for code that iterates over them in order.
REPORT_STATUS_VALUES: tuple[ReportStatus, ...] = ("queued", "generating", "ready", "failed", "missing")


class CreateReportRequest(StrictModel):
    """The completed assessment a PDF report is requested for."""

    scan_id: uuid.UUID


class ReportOut(BaseModel):
    """One report row. The storage key is deliberately absent."""

    id: uuid.UUID
    organization_id: uuid.UUID
    scan_id: uuid.UUID
    asset_id: uuid.UUID
    requested_by_user_id: uuid.UUID | None
    type: Literal["assessment"]
    status: ReportStatus
    size_bytes: int | None
    sha256: str | None
    generator: str
    error: str | None
    retention_until: datetime | None
    generated_at: datetime | None
    created_at: datetime
    updated_at: datetime


__all__ = ["REPORT_STATUS_VALUES", "CreateReportRequest", "ReportOut", "ReportStatus"]
