"""`python -m app.cli retention run`: old assessments, expired challenges, and old audit rows (criterion 14)."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app import cli
from app.core.config import Settings
from app.db.session import session_scope
from app.modules.assets.models import Asset, AssetComponent, AssetVerification
from app.modules.audit.models import AuditLog
from app.modules.findings.models import Finding, FindingEvent
from app.modules.organizations.models import Organization
from app.modules.reports.models import Report
from app.modules.reports.storage import LocalReportStorage
from app.modules.scans.models import Scan, ScanJob, ScanScope
from app.modules.scans.retention import RETENTION_ACTION, RetentionResult, run_retention
from tests.support.factories import (
    add_scope,
    create_asset,
    create_asset_component,
    create_asset_verification,
    create_audit_log,
    create_finding,
    create_finding_event,
    create_organization,
    create_report,
    create_scan,
    create_scan_job,
    now,
)

pytestmark = pytest.mark.integration

MONTHS = 12
OLD = timedelta(days=400)
RECENT = timedelta(days=300)
SCAN_MODELS = (Report, FindingEvent, Finding, AssetComponent, ScanJob, ScanScope, Scan)


@pytest.fixture()
def storage(tmp_path: Path) -> LocalReportStorage:
    return LocalReportStorage(tmp_path / "reports")


def _age(scan: Scan, age: timedelta) -> None:
    scan.created_at = now() - age
    scan.started_at = now() - age
    if scan.finished_at is not None:
        scan.finished_at = now() - age


def _assessment(
    session: Session,
    organization: Organization,
    asset: Asset,
    storage: LocalReportStorage,
    age: timedelta,
    component: str = "nginx",
) -> tuple[Scan, Report]:
    """An assessment that ended `age` ago, with one row in every table that belongs to it."""
    scan = create_scan(session, organization, asset)
    _age(scan, age)
    add_scope(session, scan, asset)
    create_scan_job(session, scan)
    create_asset_component(session, organization, asset, scan, name=component)
    create_finding_event(session, create_finding(session, organization, asset, scan, fingerprint=uuid.uuid4().hex))
    report = create_report(session, organization, asset, scan)
    assert report.storage_key is not None
    storage.put(report.storage_key, b"%PDF-")
    return scan, report


def _run(storage: LocalReportStorage, **options: Any) -> dict[str, RetentionResult]:
    with session_scope() as session:
        return {result.slug: result for result in run_retention(session, months=MONTHS, storage=storage, **options)}


def _count(session: Session, model: type, organization: Organization) -> int:
    statement = select(func.count()).select_from(model).where(model.organization_id == organization.id)  # type: ignore[attr-defined]
    return int(session.scalar(statement) or 0)


def _stored(storage: LocalReportStorage, report: Report) -> bool:
    assert report.storage_key is not None
    return storage.exists(report.storage_key)


def test_only_assessments_past_the_period_are_removed(admin_session: Session, storage: LocalReportStorage) -> None:
    first, second = create_organization(admin_session), create_organization(admin_session)
    kept = []
    for organization in (first, second):
        asset = create_asset(admin_session, organization)
        _assessment(admin_session, organization, asset, storage, OLD)
        kept.append(_assessment(admin_session, organization, asset, storage, RECENT, component="php"))
    admin_session.commit()

    results = _run(storage)

    admin_session.expire_all()
    one_each = {model.__tablename__: 1 for model in SCAN_MODELS}
    for organization, (scan, report) in zip((first, second), kept, strict=True):
        assert dict(results[organization.slug].removed) == one_each
        assert {model.__tablename__: _count(admin_session, model, organization) for model in SCAN_MODELS} == one_each
        assert admin_session.scalar(select(Scan.id).where(Scan.organization_id == organization.id)) == scan.id
        assert _stored(storage, report)
        assert _count(admin_session, Asset, organization) == 1
        row = admin_session.scalars(select(AuditLog).where(AuditLog.organization_id == organization.id)).one()
        assert (row.action, row.source, row.organization_slug) == (RETENTION_ACTION, "retention", organization.slug)
        assert row.meta["removed"] == one_each
        assert row.meta["retention_months"] == MONTHS
        assert timedelta(days=364) < now() - datetime.fromisoformat(row.meta["cutoff"]) < timedelta(days=367)
    assert len(list(storage.root.rglob("*.pdf"))) == 2


def test_an_assessment_that_has_not_ended_is_never_removed(admin_session: Session, storage: LocalReportStorage) -> None:
    organization = create_organization(admin_session)
    asset = create_asset(admin_session, organization)
    for status in ("queued", "running", "failed", "cancelled"):
        _age(create_scan(admin_session, organization, asset, status=status), OLD)
    admin_session.commit()

    assert _run(storage)[organization.slug].removed["scans"] == 2
    left = admin_session.scalars(select(Scan.status).where(Scan.organization_id == organization.id)).all()
    assert sorted(left) == ["queued", "running"]


def test_a_finding_seen_again_keeps_its_history(admin_session: Session, storage: LocalReportStorage) -> None:
    organization = create_organization(admin_session)
    asset = create_asset(admin_session, organization)
    old = create_scan(admin_session, organization, asset)
    _age(old, OLD)
    recent = create_scan(admin_session, organization, asset)
    finding = create_finding(admin_session, organization, asset, recent, first_scan=old)
    create_finding_event(admin_session, finding)
    admin_session.commit()

    removed = _run(storage)[organization.slug].removed
    assert (removed["scans"], removed["findings"], removed["finding_events"]) == (1, 0, 0)
    assert _count(admin_session, Finding, organization) == _count(admin_session, FindingEvent, organization) == 1


def test_the_work_is_batched_and_a_second_run_changes_nothing(
    admin_session: Session, storage: LocalReportStorage
) -> None:
    organization = create_organization(admin_session)
    asset = create_asset(admin_session, organization)
    for index in range(3):
        _assessment(admin_session, organization, asset, storage, OLD, component=f"component-{index}")
    admin_session.commit()

    assert _run(storage, batch_size=2)[organization.slug].removed["scans"] == 3
    entries = admin_session.scalars(select(AuditLog).where(AuditLog.action == RETENTION_ACTION)).all()
    assert sorted(entry.meta["removed"]["scans"] for entry in entries) == [1, 2]

    assert not _run(storage)[organization.slug].removed
    assert _count(admin_session, AuditLog, organization) == 2


def test_a_file_that_cannot_be_removed_keeps_its_rows_and_stops_only_that_organization(
    admin_session: Session, storage: LocalReportStorage, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken, healthy = create_organization(admin_session), create_organization(admin_session)
    for organization in (broken, healthy):
        _assessment(admin_session, organization, create_asset(admin_session, organization), storage, OLD)
    admin_session.commit()
    real_delete = storage.delete

    def refuse(key: str) -> bool:
        if key.startswith(str(broken.id)):
            raise PermissionError(key)
        return real_delete(key)

    monkeypatch.setattr(storage, "delete", refuse)
    results = _run(storage)
    assert results[broken.slug].failed and not results[broken.slug].removed
    assert not results[healthy.slug].failed and results[healthy.slug].removed["scans"] == 1
    assert all(_count(admin_session, model, broken) == 1 for model in SCAN_MODELS)
    assert _count(admin_session, AuditLog, broken) == 0

    monkeypatch.undo()
    assert _run(storage)[broken.slug].removed["reports"] == 1
    assert not list(storage.root.rglob("*.pdf"))


def _run_while_locked(admin_session: Session, storage: LocalReportStorage, finish: Callable[[], None]) -> Any:
    """Start a run while `admin_session` holds a row lock, then let `finish` end that transaction."""
    outcome: list[dict[str, RetentionResult]] = []
    thread = threading.Thread(target=lambda: outcome.append(_run(storage)))
    thread.start()
    thread.join(timeout=0.7)
    assert thread.is_alive()  # it waits for the lock
    finish()
    thread.join(timeout=20)
    assert outcome
    return outcome[0]


def test_a_finding_a_worker_is_refreshing_is_kept(admin_session: Session, storage: LocalReportStorage) -> None:
    organization = create_organization(admin_session)
    asset = create_asset(admin_session, organization)
    old = create_scan(admin_session, organization, asset)
    _age(old, OLD)
    recent = create_scan(admin_session, organization, asset, status="running")
    finding = create_finding(admin_session, organization, asset, old)
    admin_session.commit()

    admin_session.execute(update(Finding).where(Finding.id == finding.id).values(last_scan_id=recent.id))
    results = _run_while_locked(admin_session, storage, admin_session.commit)
    assert (results[organization.slug].removed["scans"], results[organization.slug].removed["findings"]) == (1, 0)
    assert _count(admin_session, Finding, organization) == 1


def test_the_file_of_a_report_that_finishes_meanwhile_is_removed(
    admin_session: Session, storage: LocalReportStorage
) -> None:
    organization = create_organization(admin_session)
    _, report = _assessment(admin_session, organization, create_asset(admin_session, organization), storage, OLD)
    key = report.storage_key
    assert key is not None
    storage.delete(key)
    report.status, report.storage_key = "queued", None
    admin_session.commit()

    # The worker names and writes the file under the row's lock, after the run has started.
    admin_session.execute(select(Report).where(Report.id == report.id).with_for_update())

    def finish() -> None:
        storage.put(key, b"%PDF-")
        report.storage_key = key
        report.status = "ready"
        admin_session.commit()

    results = _run_while_locked(admin_session, storage, finish)
    assert results[organization.slug].removed["reports"] == 1
    assert not storage.exists(key)


def test_expired_challenges_are_marked(admin_session: Session, storage: LocalReportStorage) -> None:
    organization = create_organization(admin_session)
    rows = []
    for index, (status, ttl) in enumerate((("pending", -1), ("pending", 1), ("verified", -1))):
        asset = create_asset(admin_session, organization, hostname=f"site{index}.example.com")
        row = create_asset_verification(admin_session, organization, asset, status=status)
        row.expires_at = now() + timedelta(hours=ttl)
        rows.append(row.id)
    admin_session.commit()

    assert _run(storage)[organization.slug].challenges_expired == 1
    admin_session.expire_all()
    statuses = [admin_session.get_one(AssetVerification, row_id).status for row_id in rows]
    assert statuses == ["expired", "pending", "verified"]


# ------------------------------------------------------------------ the command


def _use(monkeypatch: pytest.MonkeyPatch, settings: Settings, **changes: Any) -> None:
    configured = settings.model_copy(update=changes)
    monkeypatch.setattr(cli, "get_settings", lambda: configured)


def test_the_command_removes_both_kinds_of_records(
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    organization = create_organization(admin_session)
    _assessment(admin_session, organization, create_asset(admin_session, organization), storage, OLD)
    for days in (800, 800, 800, 700):  # the policy keeps 24 months
        create_audit_log(admin_session, organization=organization, created_at=now() - timedelta(days=days))
    admin_session.commit()
    _use(monkeypatch, settings, REPORT_STORAGE_DIR=storage.root, AUDIT_PURGE_BATCH_SIZE=2)

    assert cli.main(["retention", "run"]) == 0
    output = capsys.readouterr()
    assert f"{organization.slug} ({organization.id}): reports 1" in output.out
    assert "Audit entries older than 24 months: 3 removed" in output.out
    assert "Warning" not in output.err
    actions = list(admin_session.scalars(select(AuditLog.action).order_by(AuditLog.action)))
    assert actions == ["audit.retention_purge", "audit.retention_purge", RETENTION_ACTION, "test.action"]
    assert not list(storage.root.rglob("*.pdf"))


def test_the_command_refuses_to_run_without_the_retention_role(
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    organization = create_organization(admin_session)
    _assessment(admin_session, organization, create_asset(admin_session, organization), storage, OLD)
    create_audit_log(admin_session, organization=organization, created_at=now() - timedelta(days=800))
    admin_session.commit()

    _use(monkeypatch, settings, REPORT_STORAGE_DIR=storage.root, RETENTION_DATABASE_URL="")
    assert cli.main(["retention", "run"]) == 2
    assert _count(admin_session, Scan, organization) == 1  # nothing ran

    # The application role cannot take the retention role's place.
    _use(monkeypatch, settings, REPORT_STORAGE_DIR=storage.root, RETENTION_DATABASE_URL=settings.DATABASE_URL)
    assert cli.main(["retention", "run"]) == 1
    assert "permission denied" in capsys.readouterr().err
    old = select(func.count()).select_from(AuditLog).where(AuditLog.action == "test.action")
    assert admin_session.scalar(old) == 1


def test_the_command_reports_a_failure_and_a_policy_that_differs(
    admin_session: Session,
    settings: Settings,
    storage: LocalReportStorage,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    organization = create_organization(admin_session)
    _, report = _assessment(admin_session, organization, create_asset(admin_session, organization), storage, OLD)
    report.storage_key = "../outside.pdf"
    admin_session.commit()
    _use(monkeypatch, settings, REPORT_STORAGE_DIR=storage.root, AUDIT_RETENTION_MONTHS=36)

    assert cli.main(["retention", "run"]) == 1
    output = capsys.readouterr()
    assert "stopped by an error" in output.err
    assert "The stored policy applies" in output.err
    assert "Audit entries older than 24 months: 0 removed" in output.out  # the other half still ran
    assert _count(admin_session, Report, organization) == 1


def test_a_report_of_an_assessment_removed_meanwhile_is_not_found(
    scans_api: TestClient, admin_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.modules.reports import service
    from tests.support.http import csrf, sign_in

    body = sign_in(scans_api)
    organization = admin_session.get_one(Organization, uuid.UUID(body["organization"]["id"]))
    scan = create_scan(admin_session, organization, create_asset(admin_session, organization))
    admin_session.commit()
    read = service.get_scan

    def read_then_remove(*args: Any, **kwargs: Any) -> Scan:
        found = read(*args, **kwargs)
        admin_session.delete(admin_session.get_one(Scan, scan.id))
        admin_session.commit()
        return found

    monkeypatch.setattr(service, "get_scan", read_then_remove)
    response = scans_api.post("/api/v1/reports", json={"scan_id": str(scan.id)}, headers=csrf(scans_api))
    assert response.status_code == 404
