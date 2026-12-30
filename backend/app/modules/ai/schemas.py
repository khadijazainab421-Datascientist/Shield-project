"""Request and response models of the AI analyst API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.core.schemas import StrictModel

AnalysisStatus = Literal["queued", "running", "ready", "failed"]


class CreateAnalysisRequest(StrictModel):
    """The completed assessment whose open findings are explained."""

    scan_id: uuid.UUID


class AiStatusOut(BaseModel):
    """Whether the operator has connected an AI service."""

    available: bool


class AnalysisItem(BaseModel):
    """One finding. The first four values are copied from it; the rest is the model's text."""

    finding_id: uuid.UUID
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    hostname: str
    explanation: str
    impact: str
    steps: list[str]


class AnalysisResult(BaseModel):
    """The findings in the order they should be fixed. `findings_total` counts those left out as well."""

    summary: str
    findings_total: int
    findings: list[AnalysisItem]


class AnalysisSummaryOut(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    asset_id: uuid.UUID
    hostname: str
    status: AnalysisStatus
    error: str | None
    model: str | None
    created_at: datetime
    completed_at: datetime | None


class AnalysisOut(AnalysisSummaryOut):
    result: AnalysisResult | None
