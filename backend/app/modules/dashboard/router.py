"""Dashboard routes (WP8).

Every route is scoped to the caller's organization: it takes no organization
id and no resource id, so there is nothing to look up and nothing of another
organization can be distinguished from something that does not exist. The
routes are `GET` and need no CSRF header. Reads write no audit row.

The range is resolved once per request with `datetime.now(UTC)`, so the
service functions are deterministic in tests.

Every route counts one read in the caller's own allowance and one in the
organization's ceiling (decision D8). The WP6 findings limits are not touched:
the dashboard's table reads `GET /findings`, which has its own allowance.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import get_app_settings, get_limiter
from app.core.permissions import Action, protected
from app.core.rate_limit import RateLimiter, enforce
from app.db.session import get_db
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.dashboard import service
from app.modules.dashboard.schemas import (
    DEFAULT_RANGE,
    DashboardSummaryOut,
    DashboardTrendsOut,
    Range,
    SeverityDistributionOut,
)

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])

# One allowance per member for every read route of the package, and one for the
# organization as a whole. Both limits are settings.
READ_BUCKET = "dashboard.read"
READ_MEMBER_BUCKET = "dashboard.read.member"
WINDOW_SECONDS = 3600

_RANGE_DESCRIPTION = "The time range: `7d`, `30d` (default), `90d`, or `all`. Boundaries are UTC."


def limit_reads(
    principal: Principal = Depends(get_current_principal),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> None:
    """Count one read of the caller and of the caller's organization.

    A dependency, so that it runs after the route's action check and before the
    request's own parameters are validated: every request that passes
    authentication and authorization counts once in each allowance, whatever its
    parameters and whatever it finds. An unauthenticated request is refused
    before this dependency and is not counted.

    The member's own allowance is checked first, so a member who is over it
    does not use any of the organization's allowance. The organization limit is
    the ceiling for all members together, so one member can never lock the
    others out. The bucket in the `429` tells which of the two refused.
    """
    enforce(
        limiter,
        bucket=READ_MEMBER_BUCKET,
        identifier=f"{principal.organization.id}:{principal.user.id}",
        limit=settings.DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR,
        window_seconds=WINDOW_SECONDS,
    )
    enforce(
        limiter,
        bucket=READ_BUCKET,
        identifier=str(principal.organization.id),
        limit=settings.DASHBOARD_READ_RATE_LIMIT_PER_HOUR,
        window_seconds=WINDOW_SECONDS,
    )


@router.get(
    "/summary",
    response_model=DashboardSummaryOut,
    **protected(
        Action.DASHBOARD_READ,
        summary="Read the organization's dashboard summary",
        description=(
            "The numbers of the overview page for the caller's organization: assets by verification status, "
            "assessments by status, confirmed findings, critical risks, the open risk, the current provisional "
            "posture score with its formula, and the ten most recent assessment and finding events. The range "
            "applies to the number of assessments created inside it; every other number is the current state. "
            "An organization without an assessment gets zeros and an empty activity list. No response contains "
            "evidence, a triage note, an actor, or audit content."
        ),
    ),
)
def read_summary(
    range_value: Range = Query(default=DEFAULT_RANGE, alias="range", description=_RANGE_DESCRIPTION),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> DashboardSummaryOut:
    return service.summary(
        db, organization_id=principal.organization.id, range_value=range_value, now=datetime.now(UTC)
    )


@router.get(
    "/trends",
    response_model=DashboardTrendsOut,
    **protected(
        Action.DASHBOARD_READ,
        summary="Read the organization's posture trend and assessment history",
        description=(
            "The posture trend of the range: one point per completed assessment, with the score stored with "
            "that assessment, which is never recalculated, and the current provisional score beside it. The "
            "assessment history: one bucket per day (`7d`) or per Monday-to-Sunday week, by creation time and "
            "current status, zero-filled. The points are oldest first and the buckets are ordered by start. "
            "At most 500 points and 260 buckets are returned, the most recent ones, and `truncated` says "
            "whether more exist."
        ),
    ),
)
def read_trends(
    range_value: Range = Query(default=DEFAULT_RANGE, alias="range", description=_RANGE_DESCRIPTION),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> DashboardTrendsOut:
    return service.trends(db, organization_id=principal.organization.id, range_value=range_value, now=datetime.now(UTC))


@router.get(
    "/severity-distribution",
    response_model=SeverityDistributionOut,
    **protected(
        Action.DASHBOARD_READ,
        summary="Read the organization's open risk by severity",
        description=(
            "The open risk of the organization's current counts: the findings detected in the latest "
            "assessment of their asset whose triage status is `open` or `in_progress`, by severity. Five rows "
            "are always present, each with its share of the total as a percentage rounded to one decimal. "
            "This is a current-state number and takes no parameter."
        ),
    ),
)
def read_severity_distribution(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    _: None = Depends(limit_reads),
) -> SeverityDistributionOut:
    return service.severity_distribution(db, organization_id=principal.organization.id)


__all__ = ["READ_BUCKET", "READ_MEMBER_BUCKET", "WINDOW_SECONDS", "limit_reads", "router"]
