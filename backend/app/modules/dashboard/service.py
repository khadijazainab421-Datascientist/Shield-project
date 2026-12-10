"""Dashboard analytics: organization-level aggregates over real rows (WP8).

Every function takes the request's database session. The tenant context is
already set when these functions run: the caller is authenticated, and
`get_current_principal` binds the session to the caller's organization. Every
query also names the organization, and row-level security covers `scans`,
`assets`, `findings`, and `finding_events`, so nothing of another organization
can reach a response.

Nothing here writes a row and nothing here recalculates a stored score: the
current counts and the current score come from
`findings.service.finding_counts()`, and a posture point is the score the
worker stored with a completed assessment.

The time range is resolved once per request from the `now` the router passes,
so the functions are deterministic in tests. For `all`, the window starts at
the creation time of the organization's oldest assessment, or 30 days before
`now` when the organization has none.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import Integer, cast, func, select
from sqlalchemy.orm import Session

from app.modules.assets.models import Asset
from app.modules.dashboard.schemas import (
    ASSET_VERIFICATION_VALUES,
    SCAN_STATUS_VALUES,
    SEVERITY_VALUES,
    ActivityItem,
    ActivityKind,
    AssessmentBucket,
    AssessmentCounts,
    AssessmentHistory,
    AssetCounts,
    BucketSize,
    CurrentPosture,
    DashboardSummaryOut,
    DashboardTrendsOut,
    FindingOverview,
    PosturePoint,
    PostureTrend,
    Range,
    SeverityDistributionOut,
    SeverityRow,
)
from app.modules.findings.models import Finding, FindingEvent
from app.modules.findings.service import TRIAGE_EVENT, finding_counts
from app.modules.scans.models import Scan

# The event type the assessment worker writes when a false positive's evidence
# changed (`app.modules.scans.persistence`); the triage event is `TRIAGE_EVENT`.
EVIDENCE_EVENT = "evidence_changed"

# The length of each fixed range. `all` has no length of its own.
RANGE_DAYS: dict[str, int] = {"7d": 7, "30d": 30, "90d": 90}
# The window of `all` for an organization without an assessment.
FALLBACK_RANGE_DAYS = 30

MAX_ACTIVITY_ITEMS = 10
MAX_POSTURE_POINTS = 500
MAX_HISTORY_BUCKETS = 260

# The triage statuses that are still open risk; D4 counts confirmed findings
# among these two only.
OPEN_TRIAGE_STATUSES = ("open", "in_progress")

_ASSESSMENT_KINDS: dict[str, ActivityKind] = {
    "queued": "assessment_requested",
    "running": "assessment_started",
    "completed": "assessment_completed",
    "failed": "assessment_failed",
    "cancelled": "assessment_cancelled",
}
_FINDING_EVENT_KINDS: dict[str, ActivityKind] = {
    TRIAGE_EVENT: "finding_triaged",
    EVIDENCE_EVENT: "finding_evidence_changed",
}


def resolve_window(
    session: Session, *, organization_id: uuid.UUID, range_value: Range, now: datetime
) -> tuple[datetime, datetime]:
    """The UTC boundaries of the range: `(from, to)`, where `to` is `now`."""
    to = now.astimezone(UTC)
    if range_value == "all":
        oldest = session.scalar(select(func.min(Scan.created_at)).where(Scan.organization_id == organization_id))
        start = oldest.astimezone(UTC) if oldest is not None else to - timedelta(days=FALLBACK_RANGE_DAYS)
        return start, to
    return to - timedelta(days=RANGE_DAYS[range_value]), to


def confirmed_finding_count(session: Session, *, organization_id: uuid.UUID) -> int:
    """The "confirmed findings" count of decision D4.

    One number: the findings detected in the latest assessment of their asset,
    with `evidence_status = evidence_confirmed`, whose triage status is `open`
    or `in_progress`. The findings of a soft-deleted asset stay in the count,
    as WP6 decision P3 provides.

    The plan placed this helper in the findings service; the approved file
    scope of WP8 leaves `app/modules/findings/` untouched, so the dashboard
    owns the query. It reads the findings table and writes nothing.
    """
    return int(
        session.scalar(
            select(func.count())
            .select_from(Finding)
            .where(
                Finding.organization_id == organization_id,
                Finding.detected_in_latest.is_(True),
                Finding.evidence_status == "evidence_confirmed",
                Finding.triage_status.in_(OPEN_TRIAGE_STATUSES),
            )
        )
        or 0
    )


def _asset_counts(session: Session, *, organization_id: uuid.UUID) -> AssetCounts:
    """The assets that are not soft-deleted, by verification status."""
    counts = dict.fromkeys(ASSET_VERIFICATION_VALUES, 0)
    for status, count in session.execute(
        select(Asset.verification_status, func.count())
        .where(Asset.organization_id == organization_id, Asset.deleted_at.is_(None))
        .group_by(Asset.verification_status)
    ):
        if status in counts:  # the check constraint allows no other value
            counts[status] = int(count)
    return AssetCounts(
        total=sum(counts.values()),
        verified=counts["verified"],
        pending_verification=counts["pending_verification"],
        revoked=counts["revoked"],
    )


def _assessment_counts(
    session: Session, *, organization_id: uuid.UUID, start: datetime, to: datetime
) -> AssessmentCounts:
    """The assessment counts: all time by status, and the number created in the range."""
    by_status = dict.fromkeys(SCAN_STATUS_VALUES, 0)
    for status, count in session.execute(
        select(Scan.status, func.count()).where(Scan.organization_id == organization_id).group_by(Scan.status)
    ):
        if status in by_status:  # the check constraint allows no other value
            by_status[status] = int(count)
    in_range = int(
        session.scalar(
            select(func.count())
            .select_from(Scan)
            .where(
                Scan.organization_id == organization_id,
                Scan.created_at >= start,
                Scan.created_at <= to,
            )
        )
        or 0
    )
    return AssessmentCounts(total=sum(by_status.values()), in_range=in_range, by_status=by_status)


def _assessment_activity(session: Session, *, organization_id: uuid.UUID) -> list[ActivityItem]:
    """The ten assessments with the latest state change, newest first.

    An assessment appears once, at its latest state: at `finished_at` with its
    final status, otherwise at `started_at`, otherwise at `created_at`.
    """
    happened_at = func.coalesce(Scan.finished_at, Scan.started_at, Scan.created_at)
    rows = session.execute(
        select(Scan.id, Scan.status, happened_at, Scan.asset_id, Asset.hostname, Asset.deleted_at)
        .join(Asset, Asset.id == Scan.asset_id)
        .where(Scan.organization_id == organization_id, Asset.organization_id == organization_id)
        .order_by(happened_at.desc(), Scan.id)
        .limit(MAX_ACTIVITY_ITEMS)
    ).all()
    return [
        ActivityItem(
            kind=_ASSESSMENT_KINDS[status],
            at=at,
            scan_id=scan_id,
            asset_id=asset_id,
            asset_hostname=hostname,
            asset_deleted=deleted_at is not None,
            finding_id=None,
            finding_title=None,
            severity=None,
            previous_status=None,
            new_status=None,
        )
        for scan_id, status, at, asset_id, hostname, deleted_at in rows
    ]


def _finding_activity(session: Session, *, organization_id: uuid.UUID) -> list[ActivityItem]:
    """The ten finding events with the latest `created_at`, newest first.

    Only the two event types the application writes are read. The event's note
    and actor are not selected at all (decision D6).
    """
    rows = session.execute(
        select(
            FindingEvent.event_type,
            FindingEvent.previous_status,
            FindingEvent.new_status,
            FindingEvent.created_at,
            Finding.id,
            Finding.title,
            Finding.severity,
            Finding.asset_id,
            Asset.hostname,
            Asset.deleted_at,
        )
        .join(Finding, Finding.id == FindingEvent.finding_id)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(
            FindingEvent.organization_id == organization_id,
            Finding.organization_id == organization_id,
            Asset.organization_id == organization_id,
            FindingEvent.event_type.in_(tuple(_FINDING_EVENT_KINDS)),
        )
        .order_by(FindingEvent.created_at.desc(), FindingEvent.id)
        .limit(MAX_ACTIVITY_ITEMS)
    ).all()
    return [
        ActivityItem(
            kind=_FINDING_EVENT_KINDS[event_type],
            at=at,
            scan_id=None,
            asset_id=asset_id,
            asset_hostname=hostname,
            asset_deleted=deleted_at is not None,
            finding_id=finding_id,
            finding_title=title,
            severity=severity,  # type: ignore[arg-type]
            previous_status=previous_status,  # type: ignore[arg-type]
            new_status=new_status,  # type: ignore[arg-type]
        )
        for (
            event_type,
            previous_status,
            new_status,
            at,
            finding_id,
            title,
            severity,
            asset_id,
            hostname,
            deleted_at,
        ) in rows
    ]


def _recent_activity(session: Session, *, organization_id: uuid.UUID) -> list[ActivityItem]:
    """The ten newest items of the two sources, merged.

    Newest first by `at`. Two items with the same timestamp are ordered by
    kind and identifier, so the list is the same on every request.
    """
    items = _assessment_activity(session, organization_id=organization_id)
    items.extend(_finding_activity(session, organization_id=organization_id))
    items.sort(key=lambda item: (item.at, item.kind, item.scan_id or item.finding_id), reverse=True)
    return items[:MAX_ACTIVITY_ITEMS]


def summary(session: Session, *, organization_id: uuid.UUID, range_value: Range, now: datetime) -> DashboardSummaryOut:
    """The cards of the overview page and the recent activity."""
    start, to = resolve_window(session, organization_id=organization_id, range_value=range_value, now=now)
    counts = finding_counts(session, organization_id=organization_id)
    assessments = _assessment_counts(session, organization_id=organization_id, start=start, to=to)
    open_risk = counts.open_risk.model_dump()
    return DashboardSummaryOut(
        range=range_value,
        from_=start,
        to=to,
        generated_at=to,
        has_assessments=assessments.total > 0,
        assets=_asset_counts(session, organization_id=organization_id),
        assessments=assessments,
        findings=FindingOverview(
            confirmed=confirmed_finding_count(session, organization_id=organization_id),
            critical_risks=open_risk["critical"],
            open_risk_total=sum(open_risk[severity] for severity in SEVERITY_VALUES),
            posture_score=counts.posture_score,
            provisional=counts.provisional,
            formula=counts.formula,
        ),
        recent_activity=_recent_activity(session, organization_id=organization_id),
    )


def _posture_points(
    session: Session, *, organization_id: uuid.UUID, start: datetime, to: datetime
) -> tuple[list[PosturePoint], bool]:
    """The stored scores of the completed assessments in the range, oldest first.

    At most `MAX_POSTURE_POINTS` points are returned, the most recent ones;
    `truncated` is `True` when more exist. A completed assessment without a
    numeric `summary.posture_score` is not a point.
    """
    score = cast(Scan.summary["posture_score"].astext, Integer)
    rows = session.execute(
        select(Scan.id, Scan.finished_at, Scan.asset_id, Asset.hostname, Asset.deleted_at, score)
        .join(Asset, Asset.id == Scan.asset_id)
        .where(
            Scan.organization_id == organization_id,
            Asset.organization_id == organization_id,
            Scan.status == "completed",
            Scan.finished_at.is_not(None),
            Scan.finished_at >= start,
            Scan.finished_at <= to,
            func.jsonb_typeof(Scan.summary["posture_score"]) == "number",
        )
        .order_by(Scan.finished_at.desc(), Scan.id.desc())
        .limit(MAX_POSTURE_POINTS + 1)
    ).all()
    truncated = len(rows) > MAX_POSTURE_POINTS
    points: list[PosturePoint] = []
    for scan_id, finished_at, asset_id, hostname, deleted_at, stored_score in reversed(rows[:MAX_POSTURE_POINTS]):
        if finished_at is None:  # pragma: no cover - the query excludes it; the guard keeps the type exact
            continue
        points.append(
            PosturePoint(
                scan_id=scan_id,
                finished_at=finished_at,
                asset_id=asset_id,
                asset_hostname=hostname,
                asset_deleted=deleted_at is not None,
                score=stored_score,
            )
        )
    return points, truncated


def _bucket_start(value: datetime, bucket: BucketSize) -> datetime:
    """The start of the day (or of the Monday-to-Sunday week) that contains `value`, in UTC."""
    midnight = value.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    if bucket == "week":
        return midnight - timedelta(days=midnight.weekday())
    return midnight


def _assessment_history(
    session: Session, *, organization_id: uuid.UUID, start: datetime, to: datetime, bucket: BucketSize
) -> AssessmentHistory:
    """Every bucket of the range, zero-filled; the most recent `MAX_HISTORY_BUCKETS` when there are more.

    An assessment is counted in the bucket of its `created_at`, by its current
    status. `truncated` is `True` when the range has more buckets than the cap.
    """
    step = timedelta(days=1 if bucket == "day" else 7)
    first = _bucket_start(start, bucket)
    last = _bucket_start(to, bucket)
    span = (last - first) // step + 1
    truncated = span > MAX_HISTORY_BUCKETS
    if truncated:
        first = last - step * (MAX_HISTORY_BUCKETS - 1)
        span = MAX_HISTORY_BUCKETS
    starts = [first + step * index for index in range(span)]

    # `date_trunc` with an explicit time zone keeps the buckets UTC whatever the
    # session's time zone is.
    bucket_start = func.date_trunc(bucket, Scan.created_at, "UTC")
    counts: dict[datetime, dict[str, int]] = {value: dict.fromkeys(SCAN_STATUS_VALUES, 0) for value in starts}
    for value, status, count in session.execute(
        select(bucket_start, Scan.status, func.count())
        .where(
            Scan.organization_id == organization_id,
            Scan.created_at >= max(start, starts[0]),
            Scan.created_at <= to,
        )
        .group_by(bucket_start, Scan.status)
    ):
        row = counts.get(value.astimezone(UTC))
        if row is not None and status in row:  # the check constraint allows no other value
            row[status] = int(count)

    return AssessmentHistory(
        bucket=bucket,
        buckets=[
            AssessmentBucket(
                start=value.date(),
                end=(value + step).date(),
                queued=counts[value]["queued"],
                running=counts[value]["running"],
                completed=counts[value]["completed"],
                failed=counts[value]["failed"],
                cancelled=counts[value]["cancelled"],
            )
            for value in starts
        ],
        truncated=truncated,
    )


def trends(session: Session, *, organization_id: uuid.UUID, range_value: Range, now: datetime) -> DashboardTrendsOut:
    """The posture trend and the assessment history of the range."""
    start, to = resolve_window(session, organization_id=organization_id, range_value=range_value, now=now)
    counts = finding_counts(session, organization_id=organization_id)
    points, truncated = _posture_points(session, organization_id=organization_id, start=start, to=to)
    return DashboardTrendsOut(
        range=range_value,
        from_=start,
        to=to,
        posture=PostureTrend(
            current=CurrentPosture(score=counts.posture_score, provisional=counts.provisional, formula=counts.formula),
            points=points,
            truncated=truncated,
        ),
        # A week is the unit of a trend over more than a week; seven days are read by day.
        assessments=_assessment_history(
            session,
            organization_id=organization_id,
            start=start,
            to=to,
            bucket="day" if range_value == "7d" else "week",
        ),
    )


def severity_distribution(session: Session, *, organization_id: uuid.UUID) -> SeverityDistributionOut:
    """The open risk of `finding_counts()` by severity, with each share of the total.

    Five rows are always present, in the order of `SEVERITIES`. The shares are
    percentages rounded to one decimal and are `0.0` when the total is zero.
    """
    counts = finding_counts(session, organization_id=organization_id)
    open_risk = counts.open_risk.model_dump()
    total = sum(open_risk[severity] for severity in SEVERITY_VALUES)
    return SeverityDistributionOut(
        total=total,
        rows=[
            SeverityRow(
                severity=severity,
                count=open_risk[severity],
                share=round(100 * open_risk[severity] / total, 1) if total else 0.0,
            )
            for severity in SEVERITY_VALUES
        ],
        provisional=counts.provisional,
    )


__all__ = [
    "EVIDENCE_EVENT",
    "FALLBACK_RANGE_DAYS",
    "MAX_ACTIVITY_ITEMS",
    "MAX_HISTORY_BUCKETS",
    "MAX_POSTURE_POINTS",
    "RANGE_DAYS",
    "confirmed_finding_count",
    "resolve_window",
    "severity_distribution",
    "summary",
    "trends",
]
