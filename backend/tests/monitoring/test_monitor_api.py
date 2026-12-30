"""The schedules API: who may use it, what it accepts, and what it reports."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.permissions import Action, Role, allows
from app.modules.assets.models import Asset
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.monitoring.models import AssetMonitor
from app.modules.organizations.models import Organization
from tests.support.factories import create_scan, now
from tests.support.http import login
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import create_verified_asset, csrf, sign_in_verified, verify_user

pytestmark = pytest.mark.integration

MONITORS_URL = "/api/v1/monitors"


def monitor_url(asset_id: object) -> str:
    return f"/api/v1/assets/{asset_id}/monitor"


def put(client: TestClient, asset_id: object, frequency: str = "daily"):  # type: ignore[no-untyped-def]
    return client.put(monitor_url(asset_id), json={"frequency": frequency}, headers=csrf(client))


def test_a_schedule_is_set_changed_and_removed(
    scans_api: TestClient, admin_session: Session, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")

    created = put(scans_api, asset["id"], "daily")
    assert created.status_code == 200, created.text
    body = created.json()
    assert (body["hostname"], body["frequency"], body["last_run_at"], body["latest"]) == (
        "example.com",
        "daily",
        None,
        None,
    )
    # The first assessment is a full period away.
    assert timedelta(hours=23) < datetime.fromisoformat(body["next_run_at"]) - now() <= timedelta(days=1)

    # The same request changes nothing, the date included.
    assert put(scans_api, asset["id"], "daily").json() == body

    changed = put(scans_api, asset["id"], "monthly").json()
    assert changed["id"] == body["id"]
    assert datetime.fromisoformat(changed["next_run_at"]) - now() > timedelta(days=27)
    assert [item["id"] for item in scans_api.get(MONITORS_URL).json()["items"]] == [body["id"]]

    assert scans_api.delete(monitor_url(asset["id"]), headers=csrf(scans_api)).status_code == 204
    assert scans_api.delete(monitor_url(asset["id"]), headers=csrf(scans_api)).status_code == 404
    assert scans_api.get(MONITORS_URL).json()["total"] == 0

    rows = admin_session.scalars(
        select(AuditLog).where(AuditLog.action.like("monitor.%")).order_by(AuditLog.created_at)
    ).all()
    assert [(row.action, row.meta.get("frequency"), row.meta.get("previous")) for row in rows] == [
        ("monitor.set", "daily", None),
        ("monitor.set", "monthly", "daily"),
        ("monitor.removed", "monthly", None),
    ]


def test_only_a_verified_asset_and_a_verified_member(
    scans_api: TestClient, admin_session: Session, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    assert put(scans_api, asset["id"], "hourly").status_code == 422

    row = admin_session.get_one(Asset, uuid.UUID(asset["id"]))
    row.verification_status = "pending_verification"
    admin_session.commit()
    refused = put(scans_api, asset["id"])
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "asset_not_verified")

    row.verification_status = "verified"
    admin_session.query(User).update({"email_verified_at": None})
    admin_session.commit()
    refused = put(scans_api, asset["id"])
    assert (refused.status_code, refused.json()["error"]["code"]) == (403, "email_not_verified")
    assert admin_session.scalar(select(func.count()).select_from(AssetMonitor)) == 0


def test_the_number_of_schedules_is_limited(
    scans_api: TestClient, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    scans_api.app.state.settings.MONITOR_MAX_PER_ORGANIZATION = 1  # type: ignore[attr-defined]
    sign_in_verified(scans_api, mailer)
    first = create_verified_asset(scans_api, resolver, hostname="one.example.com")
    second = create_verified_asset(scans_api, resolver, hostname="two.example.com")
    assert put(scans_api, first["id"]).status_code == 200
    refused = put(scans_api, second["id"])
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "monitor_limit_reached")
    assert put(scans_api, first["id"], "weekly").status_code == 200  # changing one is not adding one


def test_the_list_compares_the_two_latest_completed_assessments(
    scans_api: TestClient, admin_session: Session, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    body = sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    put(scans_api, asset["id"])
    organization = admin_session.get_one(Organization, uuid.UUID(body["organization"]["id"]))
    row = admin_session.get_one(Asset, uuid.UUID(asset["id"]))
    for age, score, findings in (
        (3, 70, {"total": 5, "new": 5}),  # stored before `returned` and `absent` were
        (2, 80, {"total": 4, "new": 0, "returned": 0, "absent": 1}),
        (1, 75, {"total": 5, "new": 1, "returned": 0, "absent": 0}),
    ):
        scan = create_scan(admin_session, organization, row)
        scan.finished_at = now() - timedelta(days=age)
        scan.summary = {"posture_score": score, "findings": findings}
    create_scan(admin_session, organization, row, status="failed")
    admin_session.commit()

    item = scans_api.get(MONITORS_URL).json()["items"][0]
    assert (item["latest"]["posture_score"], item["latest"]["new"]) == (75, 1)
    assert (item["previous"]["posture_score"], item["previous"]["no_longer_detected"]) == (80, 1)


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_every_route_follows_the_matrix(
    role: str,
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    body = sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    member = verify_user(admin_session, add_member(uuid.UUID(body["organization"]["id"]), role))
    client = make_client()
    assert login(client, member.email).status_code == 200

    may = allows(Role(role), Action.MONITOR_MANAGE)
    assert client.get(MONITORS_URL).status_code == 200
    assert put(client, asset["id"]).status_code == (200 if may else 403)
    put(scans_api, asset["id"])
    assert client.delete(monitor_url(asset["id"]), headers=csrf(client)).status_code == (204 if may else 403)
    assert client.put(monitor_url(asset["id"]), json={"frequency": "daily"}).status_code == 403  # no CSRF token


def test_another_organization_sees_and_changes_nothing(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    put(scans_api, asset["id"], "weekly")

    other = make_client()
    sign_in_verified(other, mailer, email="other@example.com", organization_name="Other")
    assert other.get(MONITORS_URL).json()["total"] == 0
    assert put(other, asset["id"]).status_code == 404
    assert other.delete(monitor_url(asset["id"]), headers=csrf(other)).status_code == 404
    assert admin_session.scalars(select(AssetMonitor.frequency)).all() == ["weekly"]


def test_deleting_the_asset_removes_its_schedule(
    scans_api: TestClient, admin_session: Session, mailer: RecordingMailer, resolver: FakeTxtResolver
) -> None:
    sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    put(scans_api, asset["id"])
    assert scans_api.delete(f"/api/v1/assets/{asset['id']}", headers=csrf(scans_api)).status_code == 200
    assert admin_session.scalar(select(func.count()).select_from(AssetMonitor)) == 0


def test_a_session_is_required(scans_api: TestClient) -> None:
    assert scans_api.get(MONITORS_URL).status_code == 401
