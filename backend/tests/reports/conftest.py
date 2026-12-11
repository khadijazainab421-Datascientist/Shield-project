"""Shared builders for the report tests (WP9).

The rows are arranged directly in the database with the factories: the
assessment worker is not what most of these tests are about. A caller signs in
through the API (`sign_in`), which makes them the owner of a new organization.

Every test that writes a file gets a storage root of its own (`storage`), so
that one test never finds a file another one wrote.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.modules.assets.models import Asset
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization
from app.modules.reports.models import Report
from app.modules.reports.router import get_report_dispatcher, get_report_storage
from app.modules.reports.storage import LocalReportStorage, report_key
from app.modules.scans.models import Scan, ScanJob
from tests.support.factories import (
    add_scope,
    create_asset,
    create_finding,
    create_organization,
    create_scan,
    create_scan_job,
    create_user,
    now,
    unique_slug,
)
from tests.support.http import sign_in

REPORTS_URL = "/api/v1/reports"

STORED_BYTES = b"%PDF-1.7\n% a stored report\n%%EOF\n"


def report_url(report_id: object) -> str:
    return f"{REPORTS_URL}/{report_id}"


def download_url(report_id: object) -> str:
    return f"{REPORTS_URL}/{report_id}/download"


def stored_summary(
    *,
    score: int | None = 71,
    total: int = 2,
    by_severity: dict[str, int] | None = None,
    requests: dict[str, int] | None = None,
    duration_ms: int = 4321,
    truncated_by_deadline: bool = False,
    hosts: list[dict[str, Any]] | None = None,
    rule_catalog_version: str = "1.0.0",
) -> dict[str, Any]:
    """A summary in the shape `app.modules.scans.persistence.build_summary` writes."""
    counts = by_severity if by_severity is not None else {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
    return {
        "rule_catalog_version": rule_catalog_version,
        "duration_ms": duration_ms,
        "truncated_by_deadline": truncated_by_deadline,
        "requests": requests if requests is not None else {"http": 4, "tls": 6, "dns": 3},
        "hosts": hosts if hosts is not None else [],
        "findings": {"total": total, "new": total, "updated": 0, "reopened": 0, "by_severity": counts},
        "components": 1,
        "posture_score": score,
    }


class RecordingReportDispatcher:
    """Stands in for the broker: records what the API published, and can refuse."""

    def __init__(self) -> None:
        self.calls: list[tuple[uuid.UUID, uuid.UUID]] = []
        self.fail = False

    def __call__(self, report_id: uuid.UUID, organization_id: uuid.UUID) -> object:
        self.calls.append((report_id, organization_id))
        if self.fail:
            raise RuntimeError("the broker is unreachable")
        return f"task-{len(self.calls)}"


def use_report_dispatcher(app: FastAPI, dispatcher: RecordingReportDispatcher) -> None:
    app.dependency_overrides[get_report_dispatcher] = lambda: dispatcher


@pytest.fixture()
def dispatcher() -> RecordingReportDispatcher:
    return RecordingReportDispatcher()


@pytest.fixture()
def storage(tmp_path: Any) -> LocalReportStorage:
    """Private storage in a directory of this test alone."""
    return LocalReportStorage(tmp_path / "reports")


@pytest.fixture()
def reports_api(api: TestClient, dispatcher: RecordingReportDispatcher, storage: LocalReportStorage) -> TestClient:
    """The real application with the broker and the storage replaced, and rate limiting off."""
    use_report_dispatcher(api.app, dispatcher)
    api.app.dependency_overrides[get_report_storage] = lambda: storage  # type: ignore[attr-defined]
    return api


@pytest.fixture()
def limited_reports_api(
    limited_api: TestClient, dispatcher: RecordingReportDispatcher, storage: LocalReportStorage
) -> TestClient:
    """The same application with the real rate limiter."""
    use_report_dispatcher(limited_api.app, dispatcher)
    limited_api.app.dependency_overrides[get_report_storage] = lambda: storage  # type: ignore[attr-defined]
    return limited_api


@pytest.fixture()
def report_tasks() -> Any:
    """The `app.worker.report_tasks` module.

    Imported here, not by the test modules: loading it reads the settings that
    the test services export when the session starts.
    """
    from app.worker import report_tasks

    return report_tasks


@dataclass(frozen=True)
class Arranged:
    """An organization, the user who owns its reports, and the sign-in body when there is one."""

    organization: Organization
    user_id: uuid.UUID
    body: dict[str, Any]


def arrange_organization(
    client: TestClient,
    admin_session: Session,
    *,
    organization_name: str = "Report Org",
) -> Arranged:
    body = sign_in(client, organization_name=organization_name)
    organization = admin_session.get(Organization, uuid.UUID(body["organization"]["id"]))
    assert organization is not None
    return Arranged(organization=organization, user_id=uuid.UUID(body["user"]["id"]), body=body)


def arrange_rows(admin_session: Session, *, name: str = "Report Org") -> Arranged:
    """An organization with an owner who never signs in (for the worker tests)."""
    organization = create_organization(admin_session, name=name, slug=unique_slug("report"))
    user = create_user(admin_session, full_name="Report Owner")
    admin_session.commit()
    return Arranged(organization=organization, user_id=user.id, body={})


def add_asset(admin_session: Session, organization: Organization, *, hostname: str = "example.com") -> Asset:
    asset = create_asset(admin_session, organization, hostname=hostname)
    admin_session.commit()
    return asset


def add_scan(
    admin_session: Session,
    organization: Organization,
    asset: Asset,
    *,
    status: str = "completed",
    summary: dict[str, Any] | None = None,
    requested_by: uuid.UUID | None = None,
    observations: list[Any] | None = None,
    scope: bool = True,
) -> Scan:
    """One assessment; by default completed, with its approved scope and a stored summary."""
    scan = create_scan(admin_session, organization, asset, status=status)
    if requested_by is not None:
        scan.requested_by_user_id = requested_by
    if summary is not None:
        scan.summary = summary
    if observations is not None:
        scan.observations = observations
    if scope:
        add_scope(admin_session, scan, asset)
    admin_session.commit()
    return scan


def add_job(admin_session: Session, scan: Scan, *, hostname: str, group: str, status: str = "completed") -> ScanJob:
    job = create_scan_job(admin_session, scan, hostname=hostname, check_group=group, status=status)
    admin_session.commit()
    return job


def add_finding(
    admin_session: Session,
    organization: Organization,
    asset: Asset,
    scan: Scan,
    *,
    rule_id: str = "HTTP-003",
    severity: str = "medium",
    evidence: dict[str, Any] | None = None,
    **columns: Any,
) -> Finding:
    """One finding whose most recent observation is `scan`, with column overrides."""
    finding = create_finding(
        admin_session, organization, asset, scan, rule_id=rule_id, severity=severity, evidence=evidence
    )
    for name, value in columns.items():
        setattr(finding, name, value)
    admin_session.commit()
    return finding


def add_report(
    admin_session: Session,
    organization: Organization,
    scan: Scan,
    *,
    status: str = "queued",
    requested_by: uuid.UUID | None = None,
    **columns: Any,
) -> Report:
    """A report row as the API creates it: no file, no size, no checksum."""
    report = Report(
        organization_id=organization.id,
        scan_id=scan.id,
        asset_id=scan.asset_id,
        requested_by_user_id=requested_by,
        type="assessment",
        status=status,
    )
    for name, value in columns.items():
        setattr(report, name, value)
    admin_session.add(report)
    admin_session.commit()
    return report


def store_report_file(storage: LocalReportStorage, report: Report, data: bytes = STORED_BYTES) -> str:
    """Write `data` under the report's key and make the row match it. Returns the key."""
    key = report_key(report.organization_id, report.id)
    storage.put(key, data)
    report.storage_key = key
    report.size_bytes = len(data)
    report.sha256 = hashlib.sha256(data).hexdigest()
    report.generated_at = now()
    return key


def add_ready_report(
    admin_session: Session,
    storage: LocalReportStorage,
    organization: Organization,
    scan: Scan,
    *,
    data: bytes = STORED_BYTES,
) -> Report:
    """A ready report whose file is in storage and whose size and checksum match it."""
    report = add_report(admin_session, organization, scan, status="ready")
    store_report_file(storage, report, data)
    admin_session.commit()
    return report


def age_report(admin_session: Session, report: Report, *, seconds: int) -> None:
    """Make the report look older than it is, for the stale-report paths."""
    stamp = now() - timedelta(seconds=seconds)
    report.created_at = stamp
    report.updated_at = stamp
    admin_session.commit()


def report_row(admin_session: Session, report_id: object) -> Report:
    admin_session.expire_all()
    row = admin_session.get(Report, report_id)
    assert row is not None
    return row


def report_audit_actions(admin_session: Session, report_id: object) -> list[str]:
    from sqlalchemy import select

    from app.modules.audit.models import AuditLog

    admin_session.expire_all()
    return sorted(admin_session.scalars(select(AuditLog.action).where(AuditLog.resource_id == report_id)))


def report_notifications(admin_session: Session, report_id: object) -> list[Any]:
    from sqlalchemy import select

    from app.modules.notifications.models import Notification

    admin_session.expire_all()
    return list(
        admin_session.scalars(select(Notification).where(Notification.payload["report_id"].astext == str(report_id)))
    )


def parse(value: str) -> datetime:
    """The datetime of an ISO 8601 string in a response (`...Z`)."""
    return datetime.fromisoformat(value)
