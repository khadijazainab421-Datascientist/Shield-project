"""The sweep that starts scheduled assessments, and what they announce."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, create_engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.assets.models import Asset
from app.modules.auth.models import User
from app.modules.monitoring.models import AssetMonitor
from app.modules.notifications.models import Notification
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan, ScanScope
from app.scanner.checks import GROUP_ORDER
from tests.support.factories import (
    add_scope,
    create_asset,
    create_membership,
    create_organization,
    create_scan,
    create_user,
    now,
)
from tests.support.worker import ScanFixture, audit_row, job_rows, scan_row, scope_is_released

pytestmark = pytest.mark.integration


class Dispatched(list[uuid.UUID]):
    def __call__(self, scan_id: uuid.UUID, organization_id: uuid.UUID, **_: Any) -> None:
        self.append(scan_id)


@pytest.fixture()
def sweep(tasks: Any, settings: Settings) -> Any:
    """Run one sweep; returns its outcomes and the assessments it published."""
    from app.worker.monitor_tasks import start_due_monitors

    def run() -> tuple[dict[str, int], Dispatched]:
        dispatched = Dispatched()
        return start_due_monitors(settings=settings, enqueue=dispatched), dispatched

    return run


def _schedule(
    session: Session,
    *,
    hostname: str = "example.com",
    frequency: str = "daily",
    due: timedelta = timedelta(minutes=-1),
    status: str = "verified",
) -> tuple[Organization, Asset, User, AssetMonitor]:
    organization, user = create_organization(session), create_user(session)
    create_membership(session, organization, user)
    asset = create_asset(session, organization, hostname=hostname)
    asset.verification_status = status
    monitor = AssetMonitor(
        organization_id=organization.id,
        asset_id=asset.id,
        created_by_user_id=user.id,
        frequency=frequency,
        next_run_at=now() + due,
    )
    session.add(monitor)
    session.commit()
    return organization, asset, user, monitor


def _notifications(session: Session) -> list[Notification]:
    session.expire_all()
    return list(session.scalars(select(Notification)))


def test_a_due_schedule_starts_one_assessment(admin_session: Session, settings: Settings, sweep: Any) -> None:
    organization, asset, user, monitor = _schedule(admin_session)
    _schedule(admin_session, hostname="later.example.com", due=timedelta(hours=1))
    due = monitor.next_run_at

    outcomes, dispatched = sweep()
    assert outcomes == {"queued": 1}
    scan = scan_row(admin_session, dispatched[0])
    assert (scan.organization_id, scan.asset_id, scan.requested_by_user_id) == (organization.id, asset.id, user.id)
    assert scan.status == "queued"
    assert scan.configuration["trigger"] == "schedule"
    assert scan.configuration["hostnames"] == ["example.com"]
    assert scan.configuration["limits"]["max_redirects"] == settings.SCAN_MAX_REDIRECTS
    scope = admin_session.scalars(select(ScanScope).where(ScanScope.scan_id == scan.id)).all()
    assert [(row.asset_id, row.role, row.hostname) for row in scope] == [(asset.id, "primary", "example.com")]
    assert sorted(job.check_group for job in job_rows(admin_session, scan.id)) == sorted(GROUP_ORDER)
    entry = audit_row(admin_session, scan.id, "scan.created")
    assert (entry.source, entry.organization_id, entry.meta["trigger"]) == ("worker", organization.id, "schedule")

    admin_session.refresh(monitor)
    assert (monitor.last_outcome, monitor.next_run_at) == ("queued", due + timedelta(days=1))
    assert sweep() == ({}, [])
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 1


def test_missed_periods_are_not_made_up_for(admin_session: Session, sweep: Any) -> None:
    *_, monitor = _schedule(admin_session, frequency="weekly", due=timedelta(days=-30))
    assert sweep()[0] == {"queued": 1}
    admin_session.refresh(monitor)
    assert timedelta(days=6, hours=23) < monitor.next_run_at - now() <= timedelta(days=7)


def test_an_asset_that_is_no_longer_verified_is_not_assessed(admin_session: Session, sweep: Any) -> None:
    *_, monitor = _schedule(admin_session, status="pending_verification")
    assert sweep() == ({"asset_not_verified": 1}, [])
    admin_session.refresh(monitor)
    assert monitor.last_outcome == "asset_not_verified"
    assert monitor.next_run_at > now()
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0


def test_a_hostname_that_is_being_assessed_is_left_alone(admin_session: Session, sweep: Any) -> None:
    organization, asset, _, _ = _schedule(admin_session)
    active = create_scan(admin_session, organization, asset, status="running")
    add_scope(admin_session, active, asset)
    admin_session.commit()
    assert sweep() == ({"already_active": 1}, [])
    assert admin_session.scalars(select(Scan.id)).all() == [active.id]


def test_a_deleted_organization_is_left_alone(admin_session: Session, sweep: Any) -> None:
    organization, *_ = _schedule(admin_session)
    organization.deletion_requested_at = now()
    admin_session.commit()
    assert sweep() == ({}, [])


def test_a_broker_outage_leaves_the_assessment_queued(admin_session: Session, tasks: Any, settings: Settings) -> None:
    from app.worker.celery_app import BrokerUnavailable
    from app.worker.monitor_tasks import start_due_monitors

    _schedule(admin_session)

    def unavailable(*_: Any, **__: Any) -> None:
        raise BrokerUnavailable("down")

    assert start_due_monitors(settings=settings, enqueue=unavailable) == {"queued": 1}
    assert admin_session.scalars(select(Scan.status)).all() == ["queued"]


def test_two_sweeps_never_take_the_same_schedule(admin_session: Session, admin_engine: Engine, sweep: Any) -> None:
    *_, monitor = _schedule(admin_session)
    with admin_engine.connect() as other:
        other.execute(text("SELECT 1 FROM asset_monitors WHERE id = :id FOR UPDATE"), {"id": monitor.id})
        assert sweep() == ({}, [])
        other.rollback()
    assert sweep()[0] == {"queued": 1}


def test_the_worker_role_can_only_start_what_is_due(admin_session: Session, settings: Settings, tasks: Any) -> None:
    organization, asset, _, _ = _schedule(admin_session, due=timedelta(hours=1))
    engine = create_engine(settings.WORKER_DATABASE_URL)
    refused = (
        "SELECT * FROM asset_monitors",
        "UPDATE asset_monitors SET next_run_at = now()",
        f"INSERT INTO scans (organization_id, asset_id) VALUES ('{organization.id}', '{asset.id}')",
        "INSERT INTO scan_scope (scan_id, asset_id, organization_id, role, hostname) "
        f"VALUES (gen_random_uuid(), '{asset.id}', '{organization.id}', 'primary', 'other.example.com')",
    )
    try:
        for statement in refused:
            with engine.connect() as connection:
                connection.execute(
                    text("SELECT set_config('app.current_org_id', :id, true)"), {"id": str(organization.id)}
                )
                with pytest.raises(DBAPIError, match="permission denied"):
                    connection.execute(text(statement))
    finally:
        engine.dispose()
    with create_engine(settings.DATABASE_URL).connect() as application, pytest.raises(DBAPIError, match="denied"):
        application.execute(text("SELECT * FROM start_due_monitor(ARRAY['tls'], '{}'::jsonb)"))


def test_a_scheduled_assessment_announces_changes_only(
    admin_session: Session, settings: Settings, tasks: Any, sweep: Any, target: ScanFixture
) -> None:
    organization, _, user, monitor = _schedule(admin_session)

    def run() -> Scan:
        monitor.next_run_at = now() - timedelta(minutes=1)
        admin_session.commit()
        _, dispatched = sweep()
        outcome = tasks.execute_scan(
            dispatched[0], organization.id, settings=settings, dependencies=target.dependencies()
        )
        assert outcome == "completed"
        assert scope_is_released(admin_session, dispatched[0])
        return scan_row(admin_session, dispatched[0])

    first = run()
    assert first.summary is not None
    total = first.summary["findings"]["new"]
    assert total > 1
    notifications = _notifications(admin_session)
    assert [(row.type, row.user_id) for row in notifications if row.type != "critical_finding"] == [
        ("monitor_changes", user.id)
    ]
    assert f"{total} new" in str(next(row.body for row in notifications if row.type == "monitor_changes"))
    announced = len(notifications)

    # Nothing changed: nothing is announced.
    assert run().summary["findings"]["absent"] == 0  # type: ignore[index]
    assert len(_notifications(admin_session)) == announced

    # One finding is made to look unseen last time, and one of another rule as seen but gone.
    ids = admin_session.execute(text("SELECT id FROM findings ORDER BY rule_id LIMIT 1")).scalars().all()
    admin_session.execute(text("UPDATE findings SET detected_in_latest = false WHERE id = :id"), {"id": ids[0]})
    admin_session.execute(
        text(
            "INSERT INTO findings SELECT (jsonb_populate_record(f, jsonb_build_object("
            "'id', gen_random_uuid(), 'fingerprint', repeat('a', 64), 'detected_in_latest', true))).* "
            "FROM findings f WHERE id = :id"
        ),
        {"id": ids[0]},
    )
    admin_session.commit()
    third = run().summary
    assert third is not None
    assert (third["findings"]["returned"], third["findings"]["absent"]) == (1, 1)
    bodies = [row.body for row in _notifications(admin_session) if row.type == "monitor_changes"]
    assert any("1 detected again, 1 no longer detected" in str(body) for body in bodies)
