"""The approved scope: who may write it, what it holds, and when a hostname is free (WP5-B).

The scope of a scan is the only allow-list the worker reads. It is written by
the API, held by at most one queued or running scan per organization and
hostname, and released when the scan ends, whatever ends it.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from app.core.constants import SCAN_JOB_GROUPS
from app.modules.assets.models import Asset
from app.modules.auth.models import User
from app.modules.scans.models import Scan, ScanJob, ScanScope
from app.modules.scans.persistence import notify_user
from app.worker.db import worker_session_scope
from tests.support.factories import add_scope, create_asset, create_organization, create_scan, now
from tests.support.http import STRONG_PASSWORD
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    arrange_scan,
    asset_scans_url,
    cancel_url,
    create_verified_asset,
    csrf,
    scan_notifications,
    sign_in_verified,
    start_scan,
)

pytestmark = pytest.mark.integration

ORGANIZATION_URL = "/api/v1/organizations/current"


def _scope_of(admin_session: Session, scan_id: object) -> list[ScanScope]:
    admin_session.expire_all()
    return list(admin_session.scalars(select(ScanScope).where(ScanScope.scan_id == scan_id)))


def test_the_scope_names_exactly_the_assets_that_were_approved(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com", "www.example.com"))
    unlisted = create_verified_asset(scans_api, resolver, hostname="other.example.com")

    scope = _scope_of(admin_session, arranged.scan_id)
    assert [(row.asset_id, row.hostname, row.role) for row in scope] == [
        (uuid.UUID(arranged.assets[0]["id"]), "example.com", "primary"),
        (uuid.UUID(arranged.assets[1]["id"]), "www.example.com", "additional"),
    ]
    # An asset that was not listed has no scope row and no job in this scan.
    assert uuid.UUID(unlisted["id"]) not in {row.asset_id for row in scope}
    jobs = list(admin_session.scalars(select(ScanJob).where(ScanJob.scan_id == arranged.scan_id)))
    assert {job.hostname for job in jobs} == {"example.com", "www.example.com"}
    assert scans_api.get(asset_scans_url(unlisted["id"])).json()["total"] == 0


def test_two_active_scans_cannot_hold_the_same_hostname(admin_session: Session) -> None:
    """The database refuses it: the partial unique index, not the application, is the guarantee."""
    organization = create_organization(admin_session)
    asset = create_asset(admin_session, organization)
    first = create_scan(admin_session, organization, asset, status="queued")
    second = create_scan(admin_session, organization, asset, status="queued")
    add_scope(admin_session, first, asset)

    with pytest.raises(IntegrityError) as info:
        add_scope(admin_session, second, asset)
    assert "uq_scan_scope_active_hostname" in str(info.value)
    admin_session.rollback()


def test_a_released_hostname_can_be_held_by_another_scan(admin_session: Session) -> None:
    organization = create_organization(admin_session)
    asset = create_asset(admin_session, organization)
    first = create_scan(admin_session, organization, asset, status="queued")
    second = create_scan(admin_session, organization, asset, status="queued")
    add_scope(admin_session, first, asset)

    admin_session.execute(update(Scan).where(Scan.id == first.id).values(status="completed", finished_at=now()))
    admin_session.execute(update(ScanScope).where(ScanScope.scan_id == first.id).values(released_at=now()))
    # The finished scan may keep a second row for the same hostname: only held rows are unique.
    add_scope(admin_session, second, asset)
    admin_session.commit()
    assert admin_session.scalar(select(func.count()).select_from(ScanScope)) == 2


def test_the_same_hostname_may_be_assessed_in_two_organizations(admin_session: Session) -> None:
    first_org = create_organization(admin_session)
    second_org = create_organization(admin_session)
    first_asset = create_asset(admin_session, first_org, hostname="example.com")
    second_asset = create_asset(admin_session, second_org, hostname="example.com")
    add_scope(admin_session, create_scan(admin_session, first_org, first_asset, status="running"), first_asset)
    add_scope(admin_session, create_scan(admin_session, second_org, second_asset, status="running"), second_asset)
    admin_session.commit()
    assert admin_session.scalar(select(func.count()).select_from(ScanScope)) == 2


def test_a_queued_scan_cancelled_through_the_api_releases_its_hostnames(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com", "www.example.com"))

    assert scans_api.post(cancel_url(arranged.scan_id), headers=csrf(scans_api)).status_code == 200
    assert [row.released_at is not None for row in _scope_of(admin_session, arranged.scan_id)] == [True, True]

    # Both hostnames are free: a new scan may hold them.
    response = start_scan(scans_api, arranged.assets[1]["id"], [arranged.assets[0]["id"]])
    assert response.status_code == 201, response.text
    assert [row.released_at for row in _scope_of(admin_session, response.json()["id"])] == [None, None]


def test_a_scan_cancelled_by_the_deletion_of_its_organization_releases_its_hostnames(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    body = sign_in_verified(scans_api, mailer, organization_name="Doomed Org")
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    scan_id = uuid.UUID(start_scan(scans_api, asset["id"]).json()["id"])

    response = scans_api.request(
        "DELETE",
        ORGANIZATION_URL,
        json={"password": STRONG_PASSWORD, "slug": body["organization"]["slug"]},
        headers=csrf(scans_api),
    )
    assert response.status_code == 202, response.text

    admin_session.expire_all()
    scan = admin_session.get(Scan, scan_id)
    assert scan is not None
    assert scan.status == "cancelled"
    assert scan.cancel_requested_at is not None
    assert [row.released_at is not None for row in _scope_of(admin_session, scan_id)] == [True]


def test_the_worker_may_release_a_hostname_but_never_add_one(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com",))
    other = create_verified_asset(scans_api, resolver, hostname="www.example.com")
    scope = _scope_of(admin_session, arranged.scan_id)[0]

    with worker_session_scope(arranged.organization_id) as session:
        session.execute(
            update(ScanScope)
            .where(ScanScope.scan_id == arranged.scan_id, ScanScope.hostname == scope.hostname)
            .values(released_at=now())
        )
    assert _scope_of(admin_session, arranged.scan_id)[0].released_at is not None

    # The worker role has no INSERT on scan_scope: only the API may approve a hostname.
    with pytest.raises(ProgrammingError) as info, worker_session_scope(arranged.organization_id) as session:
        session.add(
            ScanScope(
                scan_id=arranged.scan_id,
                asset_id=uuid.UUID(other["id"]),
                organization_id=arranged.organization_id,
                role="additional",
                hostname="www.example.com",
            )
        )
        session.flush()
    assert "permission denied" in str(info.value).lower()
    assert admin_session.scalar(select(func.count()).select_from(ScanScope)) == 1


def test_the_worker_may_never_delete_anything(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com",))

    with pytest.raises(ProgrammingError) as info, worker_session_scope(arranged.organization_id) as session:
        session.execute(delete(ScanJob).where(ScanJob.scan_id == arranged.scan_id))
    assert "permission denied" in str(info.value).lower()
    admin_session.expire_all()
    assert admin_session.scalar(
        select(func.count()).select_from(ScanJob).where(ScanJob.scan_id == arranged.scan_id)
    ) == len(SCAN_JOB_GROUPS)


def test_the_worker_sees_only_the_organization_of_its_transaction(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    first = arrange_scan(scans_api, mailer, resolver, hosts=("a.example.com",), organization_name="Org A")
    second_client = make_client()
    second = arrange_scan(second_client, mailer, resolver, hosts=("b.example.com",), organization_name="Org B")

    for arranged, other in ((first, second), (second, first)):
        with worker_session_scope(arranged.organization_id) as session:
            assert [str(row.id) for row in session.scalars(select(Scan))] == [str(arranged.scan_id)]
            assert session.get(Scan, other.scan_id) is None
            assert {row.hostname for row in session.scalars(select(ScanScope))} == {arranged.assets[0]["hostname"]}
            assert {row.organization_id for row in session.scalars(select(Asset))} == {arranged.organization_id}


def test_the_worker_may_never_read_users(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    """The worker never reads a user row, so it is granted nothing on `users`.

    `users` carries no row-level security: a grant there would expose every
    organization's email addresses, password hashes, and login security data to
    the role that runs assessments.
    """
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com",))

    granted = admin_session.scalar(text("SELECT has_table_privilege('cybershield_worker', 'users', 'SELECT')"))
    assert granted is False
    with pytest.raises(ProgrammingError) as info, worker_session_scope(arranged.organization_id) as session:
        session.execute(select(User.email, User.password_hash, User.failed_login_attempts, User.locked_until))
    assert "permission denied" in str(info.value).lower()


def test_the_worker_notifies_the_requesting_user_without_reading_users(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    """The only statement that names a user is the notification, and it is an INSERT.

    The foreign key is checked by the database, as the table owner, so the
    worker role needs no SELECT on `users` to store a notification.
    """
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com",))

    with worker_session_scope(arranged.organization_id) as session:
        notify_user(
            session,
            organization_id=arranged.organization_id,
            user_id=arranged.user_id,
            kind="scan_completed",
            title="Assessment completed",
            body="The assessment finished.",
            payload={"scan_id": str(arranged.scan_id)},
        )

    assert [(row.organization_id, row.user_id) for row in scan_notifications(admin_session)] == [
        (arranged.organization_id, arranged.user_id)
    ]
