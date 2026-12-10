"""Shared builders for the dashboard API tests (WP8).

The rows are arranged directly in the database with the factories: the
assessment worker is not what these tests are about. A caller signs in through
the API (`sign_in`), which makes them the owner of a new organization.

The builders give every assessment explicit timestamps, because the dashboard
places an assessment at its latest state change and counts it in the bucket of
its creation time. A scan needs no scope row here: the dashboard never reads
`scan_scope`, and no route of this package looks a scan up by id.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.findings.models import Finding, FindingEvent
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan
from tests.support.factories import create_asset, create_finding, create_finding_event, now
from tests.support.http import sign_in

DASHBOARD_URL = "/api/v1/dashboard"
SUMMARY_URL = f"{DASHBOARD_URL}/summary"
TRENDS_URL = f"{DASHBOARD_URL}/trends"
SEVERITY_URL = f"{DASHBOARD_URL}/severity-distribution"

# The statuses an assessment is finished in; the others are `queued` and `running`.
TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled"})

# The keyword arguments `create_finding` itself accepts.
_FACTORY_FIELDS = frozenset({"rule_id", "severity", "evidence_status", "fingerprint", "first_scan", "evidence"})


def parse(value: str) -> datetime:
    """The datetime of an ISO 8601 string in a response (`...Z`)."""
    return datetime.fromisoformat(value)


@contextmanager
def client_with_settings(source: TestClient, settings: Settings, **overrides: Any) -> Iterator[TestClient]:
    """A client of an application built with changed settings, carrying the session of `source`."""
    with TestClient(create_app(settings.model_copy(update=overrides))) as client:
        client.cookies.update(source.cookies)
        yield client


@dataclass(frozen=True)
class Arranged:
    """A signed-in owner and the organization row the builders write to."""

    organization: Organization
    user_id: uuid.UUID
    body: dict[str, Any]


def arrange_organization(
    client: TestClient,
    admin_session: Session,
    *,
    organization_name: str = "Dashboard Org",
) -> Arranged:
    body = sign_in(client, organization_name=organization_name)
    organization = admin_session.get(Organization, uuid.UUID(body["organization"]["id"]))
    assert organization is not None
    return Arranged(organization=organization, user_id=uuid.UUID(body["user"]["id"]), body=body)


def add_asset(
    admin_session: Session,
    organization: Organization,
    *,
    hostname: str = "example.com",
    verification_status: str = "verified",
    deleted: bool = False,
) -> Asset:
    """One asset with a chosen verification status, optionally soft-deleted."""
    asset = create_asset(admin_session, organization, hostname=hostname, verified=verification_status == "verified")
    asset.verification_status = verification_status
    if deleted:
        asset.deleted_at = now()
    admin_session.commit()
    return asset


def add_scan(
    admin_session: Session,
    organization: Organization,
    asset: Asset,
    *,
    status: str = "completed",
    created_at: datetime | None = None,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    score: int | None = None,
    summary: dict[str, Any] | None = None,
) -> Scan:
    """One assessment with explicit timestamps and an optional stored score.

    A timestamp that is not given is the creation time for `started_at` of an
    assessment that has started and for `finished_at` of one that has finished,
    and is left empty otherwise. `score` stores `summary["posture_score"]`; a
    completed assessment without a score has no summary unless one is given.
    """
    created = created_at or now()
    if started_at is None and status != "queued":
        started_at = created
    if finished_at is None and status in TERMINAL_STATUSES:
        finished_at = created
    if summary is None and score is not None:
        summary = {"posture_score": score}
    scan = Scan(
        organization_id=organization.id,
        asset_id=asset.id,
        status=status,
        created_at=created,
        started_at=started_at,
        finished_at=finished_at,
        summary=summary,
    )
    admin_session.add(scan)
    admin_session.commit()
    return scan


def add_scans(
    admin_session: Session,
    organization: Organization,
    asset: Asset,
    *,
    count: int,
    created_at: datetime,
    score: int,
    step: timedelta = timedelta(minutes=1),
) -> list[Scan]:
    """`count` completed assessments with a stored score, one `step` apart, in one transaction.

    For the tests of the caps, which need more rows than a test should create
    one commit at a time.
    """
    scans = []
    for index in range(count):
        moment = created_at + step * index
        scans.append(
            Scan(
                organization_id=organization.id,
                asset_id=asset.id,
                status="completed",
                created_at=moment,
                started_at=moment,
                finished_at=moment,
                summary={"posture_score": score},
            )
        )
    admin_session.add_all(scans)
    admin_session.commit()
    return scans


def add_finding(
    admin_session: Session,
    organization: Organization,
    *,
    asset: Asset | None = None,
    scan: Scan | None = None,
    hostname: str = "example.com",
    **values: Any,
) -> Finding:
    """Create one finding with column overrides (`last_seen_at`, `triage_status`, ...) and commit."""
    if asset is None:
        asset = create_asset(admin_session, organization, hostname=hostname)
    if scan is None:
        scan = add_scan(admin_session, organization, asset)
    factory = {name: values.pop(name) for name in list(values) if name in _FACTORY_FIELDS}
    finding = create_finding(admin_session, organization, asset, scan, **factory)
    for name, value in values.items():
        setattr(finding, name, value)
    admin_session.commit()
    return finding


def add_finding_event(
    admin_session: Session,
    finding: Finding,
    *,
    event_type: str = "triage_changed",
    previous_status: str | None = "open",
    new_status: str | None = "in_progress",
    note: str | None = None,
    created_at: datetime | None = None,
    actor_user_id: uuid.UUID | None = None,
) -> FindingEvent:
    """One finding event with a chosen type, statuses, note, actor, and time."""
    event = create_finding_event(
        admin_session,
        finding,
        event_type=event_type,
        previous_status=previous_status,
        new_status=new_status,
        note=note,
    )
    if created_at is not None:
        event.created_at = created_at
    if actor_user_id is not None:
        event.actor_user_id = actor_user_id
    admin_session.commit()
    return event
