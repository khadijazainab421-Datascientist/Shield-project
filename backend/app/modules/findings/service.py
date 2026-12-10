"""Findings: read, history, and current counts (WP6).

Every function takes the request's database session. The tenant context is
already set when these functions run: the caller is authenticated, and
`get_current_principal` binds the session to the caller's organization. Every
query also names the organization, so a finding of another organization is
never found, whatever the caller's role.

The findings of an asset that was soft-deleted stay readable: the join to
`assets` does not filter on `deleted_at`, and `asset_deleted` tells the
interface that the asset is gone. `GET /assets/{id}/components` keeps using
`assets.service.get_asset`, which does not find a deleted asset.

Nothing here writes a finding row: findings are written by the assessment
worker (`app.modules.scans.persistence`). The only write is triage, which is
one transaction that updates the finding, appends one `finding_events` row,
and appends one audit row; a request that changes nothing writes nothing.
"""

from __future__ import annotations

import uuid
from typing import NamedTuple

from sqlalchemy import Select, case, func, select
from sqlalchemy.orm import Session

from app.core.constants import SEVERITIES, TRIAGE_STATUSES
from app.core.errors import NotFoundError, ValidationError
from app.core.pagination import PageParams
from app.modules.assets.models import Asset, AssetComponent
from app.modules.assets.service import get_asset
from app.modules.audit.service import record
from app.modules.auth.service import PrincipalLike, RequestContext, utcnow
from app.modules.findings.models import Finding, FindingEvent
from app.modules.findings.schemas import TRIAGE_STATUS_VALUES, FindingCountsOut, SeverityCounts, normalize_triage
from app.modules.scans.service import get_scan
from app.scanner.posture import FORMULA, posture_score

_NOT_FOUND = "Finding not found."
TRIAGE_EVENT = "triage_changed"
TRIAGE_ACTION = "finding.triaged"

# The order of `GET /scans/{id}/findings`: the most severe first.
_SEVERITY_RANK = {severity: rank for rank, severity in enumerate(SEVERITIES)}


class FindingRow(NamedTuple):
    """One finding with the asset it belongs to."""

    finding: Finding
    asset: Asset

    @property
    def asset_hostname(self) -> str:
        return self.asset.hostname

    @property
    def asset_deleted(self) -> bool:
        return self.asset.deleted_at is not None


def _statement(organization_id: uuid.UUID) -> Select[Finding, Asset]:
    """Every finding of the organization with its asset, deleted or not."""
    return (
        select(Finding, Asset)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.organization_id == organization_id, Asset.organization_id == organization_id)
    )


def list_findings(
    session: Session,
    *,
    organization_id: uuid.UUID,
    params: PageParams,
    severity: str | None = None,
    triage_status: str | None = None,
    asset_id: uuid.UUID | None = None,
    detected_in_latest: bool | None = None,
    rule_id: str | None = None,
) -> tuple[list[FindingRow], int]:
    """One page of the organization's findings, most recently seen first.

    A filter that names an asset of another organization matches nothing and
    is not an error.
    """
    filters = [Finding.organization_id == organization_id]
    if severity is not None:
        filters.append(Finding.severity == severity)
    if triage_status is not None:
        filters.append(Finding.triage_status == triage_status)
    if asset_id is not None:
        filters.append(Finding.asset_id == asset_id)
    if detected_in_latest is not None:
        filters.append(Finding.detected_in_latest.is_(detected_in_latest))
    if rule_id is not None:
        filters.append(Finding.rule_id == rule_id)

    total = int(session.scalar(select(func.count()).select_from(Finding).where(*filters)) or 0)
    statement = (
        _statement(organization_id)
        .where(*filters)
        .order_by(Finding.last_seen_at.desc(), Finding.id)
        .limit(params.limit)
        .offset(params.offset)
    )
    rows = session.execute(statement).all()
    return [FindingRow(finding, asset) for finding, asset in rows], total


def get_finding(session: Session, *, organization_id: uuid.UUID, finding_id: uuid.UUID) -> FindingRow:
    """The caller's finding, or `NotFoundError`."""
    row = session.execute(_statement(organization_id).where(Finding.id == finding_id)).one_or_none()
    if row is None:
        raise NotFoundError(_NOT_FOUND)
    finding, asset = row
    return FindingRow(finding, asset)


def list_finding_events(
    session: Session,
    *,
    organization_id: uuid.UUID,
    finding_id: uuid.UUID,
    params: PageParams,
) -> tuple[list[FindingEvent], int]:
    """One page of a finding's history, newest first."""
    get_finding(session, organization_id=organization_id, finding_id=finding_id)  # 404 for another organization
    filters = [FindingEvent.organization_id == organization_id, FindingEvent.finding_id == finding_id]
    total = int(session.scalar(select(func.count()).select_from(FindingEvent).where(*filters)) or 0)
    statement = (
        select(FindingEvent)
        .where(*filters)
        .order_by(FindingEvent.created_at.desc(), FindingEvent.id)
        .limit(params.limit)
        .offset(params.offset)
    )
    return list(session.scalars(statement)), total


def finding_counts(
    session: Session,
    *,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID | None = None,
) -> FindingCountsOut:
    """The organization's current counts, optionally narrowed to one of its assets.

    `by_triage_status` counts the findings detected in the latest assessment
    of their asset; `open_risk` is the `open` and `in_progress` rows of that
    table, and the current provisional score is computed from it. An asset of
    another organization narrows nothing and is not an error.
    """
    filters = [Finding.organization_id == organization_id]
    if asset_id is not None:
        filters.append(Finding.asset_id == asset_id)

    by_triage: dict[str, dict[str, int]] = {status: dict.fromkeys(SEVERITIES, 0) for status in TRIAGE_STATUSES}
    for status, severity, count in session.execute(
        select(Finding.triage_status, Finding.severity, func.count())
        .where(*filters, Finding.detected_in_latest.is_(True))
        .group_by(Finding.triage_status, Finding.severity)
    ):
        if status in by_triage and severity in by_triage[status]:  # the check constraints allow no other value
            by_triage[status][severity] = int(count)

    not_latest = dict.fromkeys(SEVERITIES, 0)
    for severity, count in session.execute(
        select(Finding.severity, func.count())
        .where(*filters, Finding.detected_in_latest.is_(False))
        .group_by(Finding.severity)
    ):
        if severity in not_latest:
            not_latest[severity] = int(count)

    from_deleted = int(
        session.scalar(
            select(func.count())
            .select_from(Finding)
            .join(Asset, Asset.id == Finding.asset_id)
            .where(*filters, Asset.deleted_at.is_not(None))
        )
        or 0
    )

    open_risk = {severity: by_triage["open"][severity] + by_triage["in_progress"][severity] for severity in SEVERITIES}
    return FindingCountsOut(
        by_triage_status={status: SeverityCounts.from_counts(by_triage[status]) for status in TRIAGE_STATUS_VALUES},
        open_risk=SeverityCounts.from_counts(open_risk),
        not_detected_in_latest=SeverityCounts.from_counts(not_latest),
        from_deleted_assets=from_deleted,
        posture_score=posture_score(open_risk),
        provisional=True,
        formula=FORMULA,
    )


def list_scan_findings(
    session: Session,
    *,
    organization_id: uuid.UUID,
    scan_id: uuid.UUID,
    params: PageParams,
) -> tuple[list[FindingRow], int]:
    """One page of the findings whose most recent observation is the scan, most severe first.

    This is not a snapshot (decision D3): a finding seen again in a later
    assessment is listed under the later assessment only, and the evidence is
    the latest observation. A scan of another organization is not found.
    """
    scan = get_scan(session, organization_id=organization_id, scan_id=scan_id)
    filters = [Finding.organization_id == organization_id, Finding.last_scan_id == scan.id]
    total = int(session.scalar(select(func.count()).select_from(Finding).where(*filters)) or 0)
    statement = (
        _statement(organization_id)
        .where(*filters)
        .order_by(case(_SEVERITY_RANK, value=Finding.severity), Finding.last_seen_at.desc(), Finding.id)
        .limit(params.limit)
        .offset(params.offset)
    )
    rows = session.execute(statement).all()
    return [FindingRow(finding, asset) for finding, asset in rows], total


def list_asset_components(
    session: Session,
    *,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    params: PageParams,
    current: bool | None = None,
) -> tuple[list[AssetComponent], int]:
    """One page of the technologies detected on an asset, by category and name.

    An asset of another organization and an asset that was deleted are not
    found, like in every other asset route.
    """
    asset = get_asset(session, organization_id=organization_id, asset_id=asset_id)
    filters = [AssetComponent.organization_id == organization_id, AssetComponent.asset_id == asset.id]
    if current is not None:
        filters.append(AssetComponent.current.is_(current))
    total = int(session.scalar(select(func.count()).select_from(AssetComponent).where(*filters)) or 0)
    statement = (
        select(AssetComponent)
        .where(*filters)
        # Byte order, whatever the database collation, so the order is the same everywhere.
        .order_by(AssetComponent.category.collate("C"), AssetComponent.name.collate("C"), AssetComponent.id)
        .limit(params.limit)
        .offset(params.offset)
    )
    return list(session.scalars(statement)), total


def triage_finding(
    session: Session,
    *,
    principal: PrincipalLike,
    finding_id: uuid.UUID,
    triage_status: str,
    triage_note: str | None,
    context: RequestContext,
) -> FindingRow:
    """Set the triage state of one finding of the caller's organization.

    The finding row is locked first, so two triage requests for the same
    finding are applied one after the other and neither overwrites the other
    unseen. When the status and the normalized note are both unchanged the
    finding is returned as it is and nothing is written.

    Otherwise one transaction updates the finding, appends exactly one
    `finding_events` row (`triage_changed`), and appends exactly one audit row
    (`finding.triaged`). The note is stored on the finding and in the event; it
    is never copied into the audit row and is never logged.
    """
    try:
        status, note = normalize_triage(triage_status, triage_note)
    except ValueError as exc:  # the request model already applies this rule
        raise ValidationError(str(exc), details={"field": "triage_note"}) from exc

    organization_id = principal.organization.id
    row = session.execute(
        _statement(organization_id).where(Finding.id == finding_id).with_for_update(of=Finding)
    ).one_or_none()
    if row is None:
        raise NotFoundError(_NOT_FOUND)
    finding, asset = row
    if finding.triage_status == status and finding.triage_note == note:
        return FindingRow(finding, asset)  # nothing changes, so nothing is written

    previous = finding.triage_status
    now = utcnow()
    finding.triage_status = status
    finding.triage_note = note
    finding.triaged_by_user_id = principal.user.id
    finding.triaged_at = now
    session.add(
        FindingEvent(
            id=uuid.uuid4(),
            organization_id=organization_id,
            finding_id=finding.id,
            actor_user_id=principal.user.id,
            event_type=TRIAGE_EVENT,
            previous_status=previous,
            new_status=status,
            note=note,
            created_at=now,
        )
    )
    record(
        session,
        action=TRIAGE_ACTION,
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="finding",
        resource_id=finding.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"previous_status": previous, "new_status": status},
    )
    session.commit()
    return FindingRow(finding, asset)


__all__ = [
    "TRIAGE_ACTION",
    "TRIAGE_EVENT",
    "FindingRow",
    "finding_counts",
    "get_finding",
    "list_asset_components",
    "list_finding_events",
    "list_findings",
    "list_scan_findings",
    "triage_finding",
]
