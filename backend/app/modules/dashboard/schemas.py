"""Response models for the dashboard API (WP8).

Every model is a response model: the dashboard has no request body, and the
only query parameter is `range`. The enumerations repeat the constants as
literals, like `app.modules.findings.schemas`, because that is what the type
checker and OpenAPI can read; `tests/dashboard/test_summary_api.py` ties them
back to `app.core.constants`.

An activity item has no note field and no actor field at all (decision D6), so
neither a triage note nor an actor name or id can reach the page. No model
carries evidence or audit content.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.modules.findings.schemas import Severity, TriageStatus

Range = Literal["7d", "30d", "90d", "all"]
ScanStatus = Literal["queued", "running", "completed", "failed", "cancelled"]
AssetVerificationStatus = Literal["verified", "pending_verification", "revoked"]
BucketSize = Literal["day", "week"]
ActivityKind = Literal[
    "assessment_requested",
    "assessment_started",
    "assessment_completed",
    "assessment_failed",
    "assessment_cancelled",
    "finding_triaged",
    "finding_evidence_changed",
]

# The same values as the literals, for code that iterates over them in order.
RANGE_VALUES: tuple[Range, ...] = ("7d", "30d", "90d", "all")
SCAN_STATUS_VALUES: tuple[ScanStatus, ...] = ("queued", "running", "completed", "failed", "cancelled")
ASSET_VERIFICATION_VALUES: tuple[AssetVerificationStatus, ...] = ("verified", "pending_verification", "revoked")
SEVERITY_VALUES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")

DEFAULT_RANGE: Range = "30d"


class AssetCounts(BaseModel):
    """The organization's assets that are not soft-deleted, by verification status."""

    total: int
    verified: int
    pending_verification: int
    revoked: int


class AssessmentCounts(BaseModel):
    """The organization's assessments.

    `total` and `by_status` are current-state numbers and ignore the range;
    `in_range` counts the assessments created inside it. `by_status` is always
    present and zero-filled, so the page can decide whether to poll (D14).
    """

    total: int
    in_range: int
    by_status: dict[ScanStatus, int]


class FindingOverview(BaseModel):
    """The organization's current finding numbers.

    `confirmed` is the count of decision D4 and nothing else. `critical_risks`
    and `open_risk_total` come from `finding_counts()`; the score is its
    provisional score and `formula` is the published string.
    """

    confirmed: int
    critical_risks: int
    open_risk_total: int
    posture_score: int
    provisional: bool
    formula: str


class ActivityItem(BaseModel):
    """One assessment or one finding event, at its latest state (decision D6).

    The assessment fields (`scan_id`) are `null` for a finding event and the
    finding fields are `null` for an assessment. There is no note and no actor.
    """

    kind: ActivityKind
    at: datetime
    scan_id: uuid.UUID | None
    asset_id: uuid.UUID
    asset_hostname: str
    asset_deleted: bool
    finding_id: uuid.UUID | None
    finding_title: str | None
    severity: Severity | None
    previous_status: TriageStatus | None
    new_status: TriageStatus | None


class DashboardSummaryOut(BaseModel):
    """`GET /dashboard/summary`: the cards and the recent activity."""

    range: Range
    # `from` is a Python keyword: the field is `from_` and is serialized under
    # the name `from`.
    from_: datetime = Field(serialization_alias="from")
    to: datetime
    generated_at: datetime
    has_assessments: bool
    assets: AssetCounts
    assessments: AssessmentCounts
    findings: FindingOverview
    recent_activity: list[ActivityItem]


class CurrentPosture(BaseModel):
    """The current provisional score of `finding_counts()`, with its formula."""

    score: int
    provisional: bool
    formula: str


class PosturePoint(BaseModel):
    """The score stored with one completed assessment; it is never recalculated."""

    scan_id: uuid.UUID
    finished_at: datetime
    asset_id: uuid.UUID
    asset_hostname: str
    asset_deleted: bool
    score: int


class PostureTrend(BaseModel):
    """The per-assessment points, oldest first, and the current score beside them."""

    current: CurrentPosture
    points: list[PosturePoint]
    truncated: bool


class AssessmentBucket(BaseModel):
    """One day or one week (Monday to Sunday, UTC) of assessments, by current status.

    `start` is the first day of the bucket and `end` the first day of the next
    one, so the span is exactly one bucket. Assessments are counted by
    `created_at`.
    """

    start: date
    end: date
    queued: int
    running: int
    completed: int
    failed: int
    cancelled: int


class AssessmentHistory(BaseModel):
    """Every bucket of the range, zero-filled, ordered by `start`."""

    bucket: BucketSize
    buckets: list[AssessmentBucket]
    truncated: bool


class DashboardTrendsOut(BaseModel):
    """`GET /dashboard/trends`: the posture trend and the assessment history."""

    range: Range
    from_: datetime = Field(serialization_alias="from")
    to: datetime
    posture: PostureTrend
    assessments: AssessmentHistory


class SeverityRow(BaseModel):
    """One severity of the open risk: its count and its share of the total.

    `share` is a percentage rounded to one decimal; it is `0.0` when the total
    is zero. The API computes it, so the page computes no statistic (D12).
    """

    severity: Severity
    count: int
    share: float


class SeverityDistributionOut(BaseModel):
    """`GET /dashboard/severity-distribution`: the open risk of `finding_counts()`."""

    total: int
    rows: list[SeverityRow]
    provisional: bool


__all__ = [
    "ASSET_VERIFICATION_VALUES",
    "DEFAULT_RANGE",
    "RANGE_VALUES",
    "SCAN_STATUS_VALUES",
    "SEVERITY_VALUES",
    "ActivityItem",
    "ActivityKind",
    "AssessmentBucket",
    "AssessmentCounts",
    "AssessmentHistory",
    "AssetCounts",
    "AssetVerificationStatus",
    "BucketSize",
    "CurrentPosture",
    "DashboardSummaryOut",
    "DashboardTrendsOut",
    "FindingOverview",
    "PosturePoint",
    "PostureTrend",
    "Range",
    "ScanStatus",
    "SeverityDistributionOut",
    "SeverityRow",
]
