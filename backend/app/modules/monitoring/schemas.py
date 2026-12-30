"""Request and response models for the monitoring API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.core.schemas import StrictModel

MonitorFrequency = Literal["daily", "weekly", "monthly"]
MonitorOutcome = Literal["queued", "already_active", "asset_not_verified"]


class SetMonitorRequest(StrictModel):
    frequency: MonitorFrequency


class MonitorAssessmentOut(BaseModel):
    """What one completed assessment stored, and how it differs from the one before it."""

    scan_id: uuid.UUID
    finished_at: datetime | None
    posture_score: int | None
    findings: int | None
    new: int | None
    returned: int | None = Field(description="Findings that an earlier assessment had stopped detecting.")
    no_longer_detected: int | None = Field(
        description="`returned` and this count are null for an assessment stored before they were recorded."
    )


class MonitorOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str
    hostname: str
    asset_verified: bool = Field(description="A schedule of an asset that is not verified starts nothing.")
    frequency: MonitorFrequency
    next_run_at: datetime
    last_run_at: datetime | None
    last_outcome: MonitorOutcome | None
    latest: MonitorAssessmentOut | None = Field(description="The latest completed assessment, scheduled or not.")
    previous: MonitorAssessmentOut | None
    created_at: datetime
    updated_at: datetime
