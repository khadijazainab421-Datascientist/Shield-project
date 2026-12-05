"""The scans API: starting, listing, and reading assessments (WP5-B, plan Sections 5.3 and 5.5).

Every test runs against the real application, the real PostgreSQL schema, and a
recorded dispatcher in place of the broker, so a created scan is committed and
can be inspected in the database.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, event, func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import SCAN_ERROR_ENQUEUE_FAILED, SCAN_JOB_GROUPS
from app.db.session import get_engine
from app.modules.audit.models import AuditLog
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan, ScanJob, ScanScope
from tests.support.assets import asset_url, create_asset
from tests.support.factories import create_asset as create_asset_row
from tests.support.http import login, sign_in
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    SCANS_URL,
    RecordingDispatcher,
    arrange_scan,
    asset_scans_url,
    create_verified_asset,
    csrf,
    scan_url,
    sign_in_verified,
    start_scan,
    use_dispatcher,
    wait_for_blocked_lock,
)

pytestmark = pytest.mark.integration


def _jobs(admin_session: Session, scan_id: object) -> list[ScanJob]:
    admin_session.expire_all()
    return list(admin_session.scalars(select(ScanJob).where(ScanJob.scan_id == scan_id)))


def _scope(admin_session: Session, scan_id: object) -> list[ScanScope]:
    admin_session.expire_all()
    return list(admin_session.scalars(select(ScanScope).where(ScanScope.scan_id == scan_id)))


def test_starting_a_scan_queues_it_with_its_scope_and_its_planned_jobs(
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    body = sign_in_verified(scans_api, mailer, organization_name="Scan Org")
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")

    response = start_scan(scans_api, asset["id"])
    assert response.status_code == 201, response.text
    scan = response.json()
    assert scan["status"] == "queued"
    assert scan["asset_id"] == asset["id"]
    assert scan["organization_id"] == body["organization"]["id"]
    assert scan["requested_by_user_id"] == body["user"]["id"]
    assert scan["cancel_requested_at"] is None
    assert scan["summary"] is None
    assert scan["observations"] == []
    assert scan["error"] is None
    assert scan["started_at"] is None
    assert scan["finished_at"] is None
    assert scan["configuration"]["hostnames"] == ["example.com"]
    assert scan["configuration"]["asset_ids"] == [asset["id"]]
    assert scan["configuration"]["limits"] == {
        "base_timeout_seconds": settings.SCAN_BASE_TIMEOUT_SECONDS,
        "extra_host_timeout_seconds": settings.SCAN_EXTRA_HOST_TIMEOUT_SECONDS,
        "max_redirects": settings.SCAN_MAX_REDIRECTS,
        "max_body_bytes": settings.SCAN_MAX_BODY_BYTES,
    }

    # The scan is published once, with the organization that owns it.
    assert dispatcher.calls == [(uuid.UUID(scan["id"]), uuid.UUID(body["organization"]["id"]))]

    # The approved scope: exactly the asset that was asked for.
    scope = _scope(admin_session, scan["id"])
    assert [(row.hostname, row.role, row.released_at) for row in scope] == [("example.com", "primary", None)]

    # One planned job per check group, none started.
    jobs = _jobs(admin_session, scan["id"])
    assert {job.check_group for job in jobs} == set(SCAN_JOB_GROUPS)
    assert {(job.hostname, job.status, job.attempt) for job in jobs} == {("example.com", "queued", 0)}

    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "scan.created"))
    assert audit is not None
    assert str(audit.actor_user_id) == body["user"]["id"]
    assert audit.actor_role == "owner"
    assert audit.source == "api"
    assert audit.resource_type == "scan"
    assert str(audit.resource_id) == scan["id"]
    assert audit.meta == {"hostnames": ["example.com"], "asset_ids": [asset["id"]]}


def test_reading_a_scan_returns_its_scope_and_the_progress_of_every_check_group(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com", "www.example.com"))

    response = scans_api.get(scan_url(arranged.scan["id"]))
    assert response.status_code == 200, response.text
    detail = response.json()
    assert detail["id"] == arranged.scan["id"]
    assert detail["scope"] == [
        {"asset_id": arranged.assets[0]["id"], "hostname": "example.com", "role": "primary"},
        {"asset_id": arranged.assets[1]["id"], "hostname": "www.example.com", "role": "additional"},
    ]
    # Jobs in the order they run: the primary hostname first, then the check groups.
    assert [(job["hostname"], job["check_group"]) for job in detail["jobs"]] == [
        (host, group) for host in ("example.com", "www.example.com") for group in SCAN_JOB_GROUPS
    ]
    assert {job["status"] for job in detail["jobs"]} == {"queued"}
    assert detail["progress"] == {
        "total": 14,
        "queued": 14,
        "running": 0,
        "completed": 0,
        "failed": 0,
        "skipped": 0,
        "not_assessed": 0,
    }


def test_a_scan_covers_the_primary_asset_and_up_to_three_more(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    sign_in_verified(scans_api, mailer)
    assets = [create_verified_asset(scans_api, resolver, hostname=f"site-{index}.example.com") for index in range(4)]

    response = start_scan(scans_api, assets[0]["id"], [asset["id"] for asset in assets[1:]])
    assert response.status_code == 201, response.text
    scan = response.json()
    assert scan["configuration"]["hostnames"] == [f"site-{index}.example.com" for index in range(4)]

    scope = _scope(admin_session, scan["id"])
    assert [(row.hostname, row.role) for row in scope] == [
        (f"site-{index}.example.com", "primary" if index == 0 else "additional") for index in range(4)
    ]
    assert len(_jobs(admin_session, scan["id"])) == 4 * len(SCAN_JOB_GROUPS)


def test_more_than_three_additional_assets_is_refused(
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    sign_in_verified(scans_api, mailer)
    assets = [create_verified_asset(scans_api, resolver, hostname=f"site-{index}.example.com") for index in range(5)]

    response = start_scan(scans_api, assets[0]["id"], [asset["id"] for asset in assets[1:]])
    assert response.status_code == 422, response.text
    assert response.json()["error"]["details"] == {"field": "additional_asset_ids", "max": 3}
    assert dispatcher.calls == []
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0
    assert admin_session.scalar(select(func.count()).select_from(ScanScope)) == 0
    assert admin_session.scalar(select(func.count()).select_from(ScanJob)) == 0


@pytest.mark.parametrize("kind", ["repeated", "primary"])
def test_a_repeated_asset_is_refused(
    kind: str,
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    sign_in_verified(scans_api, mailer)
    primary = create_verified_asset(scans_api, resolver, hostname="example.com")
    other = create_verified_asset(scans_api, resolver, hostname="www.example.com")
    additional = [other["id"], other["id"]] if kind == "repeated" else [other["id"], primary["id"]]

    response = start_scan(scans_api, primary["id"], additional)
    assert response.status_code == 422, response.text
    assert response.json()["error"]["details"] == {"field": "additional_asset_ids"}
    assert dispatcher.calls == []
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0


def test_an_additional_asset_of_another_type_is_refused(
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    sign_in_verified(scans_api, mailer)
    website = create_verified_asset(scans_api, resolver, hostname="example.com", asset_type="website")
    application = create_verified_asset(scans_api, resolver, hostname="app.example.com", asset_type="web_application")

    response = start_scan(scans_api, website["id"], [application["id"]])
    assert response.status_code == 422, response.text
    details = response.json()["error"]["details"]
    assert details["field"] == "additional_asset_ids"
    assert details["asset_id"] == application["id"]
    assert details["type"] == "web_application"
    assert dispatcher.calls == []
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0


def test_an_unverified_asset_is_refused(
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    sign_in_verified(scans_api, mailer)
    verified = create_verified_asset(scans_api, resolver, hostname="example.com")
    pending = create_asset(scans_api, hostname="pending.example.com")

    for asset_id, additional in ((pending["id"], ()), (verified["id"], (pending["id"],))):
        response = start_scan(scans_api, asset_id, additional)
        assert response.status_code == 409, response.text
        assert response.json()["error"]["code"] == "asset_not_verified"
        assert response.json()["error"]["details"] == {"asset_id": pending["id"]}
    assert dispatcher.calls == []
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0


def test_an_unknown_or_deleted_asset_is_not_found(
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    other = create_verified_asset(scans_api, resolver, hostname="www.example.com")
    assert scans_api.delete(asset_url(other["id"]), headers=csrf(scans_api)).status_code == 200

    for asset_id, additional in ((uuid.uuid4(), ()), (asset["id"], (uuid.uuid4(),)), (asset["id"], (other["id"],))):
        response = start_scan(scans_api, asset_id, additional)
        assert response.status_code == 404, response.text
        assert response.json()["error"]["code"] == "not_found"
    assert dispatcher.calls == []


def test_a_hostname_that_an_active_scan_holds_is_refused(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("example.com", "www.example.com"))
    free = create_verified_asset(scans_api, resolver, hostname="free.example.com")

    # The primary hostname, and an additional hostname, are both held by the queued scan.
    for asset_id, additional in ((arranged.assets[0]["id"], ()), (free["id"], (arranged.assets[1]["id"],))):
        response = start_scan(scans_api, asset_id, additional)
        assert response.status_code == 409, response.text
        assert response.json()["error"]["code"] == "scan_already_active"
        assert response.json()["error"]["details"]["hostnames"] in (["example.com"], ["www.example.com"])

    # A hostname nobody holds can still be assessed.
    assert start_scan(scans_api, free["id"]).status_code == 201
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 2


def test_an_unverified_email_address_cannot_start_a_scan(
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    sign_in(scans_api, organization_name="Unverified Org")
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")

    response = start_scan(scans_api, asset["id"])
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "email_not_verified"
    assert dispatcher.calls == []
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0


def test_starting_a_scan_requires_the_csrf_header_and_a_known_body(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")

    without_header = scans_api.post(SCANS_URL, json={"asset_id": asset["id"]})
    assert without_header.status_code == 403
    assert without_header.json()["error"]["code"] == "csrf_failed"

    unknown_field = scans_api.post(
        SCANS_URL, json={"asset_id": asset["id"], "scope": ["evil.example"]}, headers=csrf(scans_api)
    )
    assert unknown_field.status_code == 422
    assert unknown_field.json()["error"]["code"] == "validation_error"

    not_a_uuid = scans_api.post(SCANS_URL, json={"asset_id": "example.com"}, headers=csrf(scans_api))
    assert not_a_uuid.status_code == 422


def test_starting_scans_is_rate_limited_per_organization(
    limited_scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    admin_session: Session,
    settings: Settings,
) -> None:
    body = sign_in_verified(limited_scans_api, mailer)
    limit = settings.SCAN_RATE_LIMIT_PER_HOUR
    # The assets are arranged directly, so that the verification bucket is not
    # what refuses the last request.
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None
    assets = [
        create_asset_row(admin_session, organization, hostname=f"site-{index}.example.com")
        for index in range(limit + 1)
    ]
    admin_session.commit()

    for asset in assets[:limit]:
        assert start_scan(limited_scans_api, asset.id).status_code == 201
    refused = start_scan(limited_scans_api, assets[limit].id)
    assert refused.status_code == 429, refused.text
    assert refused.json()["error"]["code"] == "rate_limited"
    assert int(refused.headers["Retry-After"]) >= 1
    assert len(dispatcher.calls) == limit


def test_a_broker_outage_fails_the_scan_and_reports_the_queue_unavailable(
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    body = sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    dispatcher.fail = True

    response = start_scan(scans_api, asset["id"])
    assert response.status_code == 503, response.text
    error = response.json()["error"]
    assert error["code"] == "service_unavailable"
    scan_id = uuid.UUID(error["details"]["scan_id"])

    # The scan never ran: it is recorded as failed, with its jobs skipped and its hostname released.
    admin_session.expire_all()
    scan = admin_session.get(Scan, scan_id)
    assert scan is not None
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_ENQUEUE_FAILED
    assert scan.started_at is None
    assert scan.finished_at is not None
    assert {job.status for job in _jobs(admin_session, scan_id)} == {"skipped"}
    assert [row.released_at is not None for row in _scope(admin_session, scan_id)] == [True]
    actions = list(admin_session.scalars(select(AuditLog.action).where(AuditLog.resource_id == scan_id)))
    assert sorted(actions) == ["scan.created", "scan.failed"]
    failed = admin_session.scalar(select(AuditLog).where(AuditLog.action == "scan.failed"))
    assert failed is not None
    assert failed.meta == {"reason": SCAN_ERROR_ENQUEUE_FAILED}
    assert str(failed.actor_user_id) == body["user"]["id"]

    # The hostname is free again, so the user can retry once the queue is back.
    dispatcher.fail = False
    assert start_scan(scans_api, asset["id"]).status_code == 201


def test_listing_scans_is_paginated_filtered_and_newest_first(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("a.example.com",))
    first = arranged.scan["id"]
    other = create_verified_asset(scans_api, resolver, hostname="b.example.com")
    second = start_scan(scans_api, other["id"]).json()["id"]

    page = scans_api.get(SCANS_URL).json()
    assert page["total"] == 2
    assert [item["id"] for item in page["items"]] == [second, first]

    assert scans_api.get(SCANS_URL, params={"limit": 1, "offset": 1}).json()["items"][0]["id"] == first
    assert scans_api.get(SCANS_URL, params={"status": "queued"}).json()["total"] == 2
    assert scans_api.get(SCANS_URL, params={"status": "completed"}).json() == {
        "items": [],
        "total": 0,
        "limit": 20,
        "offset": 0,
    }
    assert scans_api.get(SCANS_URL, params={"status": "unknown"}).status_code == 422

    by_asset = scans_api.get(SCANS_URL, params={"asset_id": arranged.assets[0]["id"]}).json()
    assert [item["id"] for item in by_asset["items"]] == [first]
    assert scans_api.get(SCANS_URL, params={"asset_id": uuid.uuid4()}).json()["total"] == 0


def test_an_assets_scans_are_every_scan_whose_scope_contains_it(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=("a.example.com",))
    shared = create_verified_asset(scans_api, resolver, hostname="b.example.com")
    primary = create_verified_asset(scans_api, resolver, hostname="c.example.com")
    second = start_scan(scans_api, primary["id"], [shared["id"]]).json()["id"]

    own_page = scans_api.get(asset_scans_url(arranged.assets[0]["id"])).json()
    assert [item["id"] for item in own_page["items"]] == [arranged.scan["id"]]
    # The asset that is only an additional one still has the scan in its history.
    shared_page = scans_api.get(asset_scans_url(shared["id"])).json()
    assert [item["id"] for item in shared_page["items"]] == [second]
    assert scans_api.get(asset_scans_url(uuid.uuid4())).status_code == 404


def test_a_scan_that_does_not_exist_is_not_found(scans_api: TestClient, mailer: RecordingMailer) -> None:
    sign_in_verified(scans_api, mailer)
    assert scans_api.get(scan_url(uuid.uuid4())).status_code == 404
    assert scans_api.get(scan_url("not-a-uuid")).status_code == 422


def test_only_one_of_two_simultaneous_requests_for_a_hostname_wins(
    api: TestClient,
    make_client: Callable[[], TestClient],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    dispatcher: RecordingDispatcher,
    admin_session: Session,
) -> None:
    """The partial unique index on the scope decides, whatever the two requests see."""
    use_dispatcher(api.app, dispatcher)
    first = make_client()
    second = make_client()
    body = sign_in_verified(first, mailer)
    asset = create_verified_asset(first, resolver, hostname="example.com")
    assert login(second, body["user"]["email"]).status_code == 200

    results: list[Any] = []
    barrier = threading.Barrier(2)

    def request(client: TestClient) -> None:
        barrier.wait()
        results.append(start_scan(client, asset["id"]))

    threads = [threading.Thread(target=request, args=(client,)) for client in (first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    statuses = sorted(response.status_code for response in results)
    assert statuses == [201, 409], [response.text for response in results]
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 1
    assert admin_session.scalar(select(func.count()).select_from(ScanScope)) == 1


_SCOPE_INSERT = "INSERT INTO scan_scope"


class _HoldSecondScopeRow:
    """Pauses each request just before it inserts its second scope row.

    A request continues as soon as the other request has inserted its first
    scope row, or is already waiting for a lock this request holds. Both
    requests therefore hold one hostname before either asks for its second.
    """

    def __init__(self, admin_engine: Engine) -> None:
        self._admin_engine = admin_engine
        self._guard = threading.Lock()
        self._first_rows = 0
        self._both_hold_one = threading.Event()

    def before(self, conn: Any, cursor: Any, statement: str, parameters: Any, context: Any, executemany: bool) -> None:
        if _SCOPE_INSERT in statement and conn.info.get("scope_rows", 0) == 1:
            self._wait_for_the_other_request()

    def after(self, conn: Any, cursor: Any, statement: str, parameters: Any, context: Any, executemany: bool) -> None:
        if _SCOPE_INSERT not in statement:
            return
        rows = conn.info.get("scope_rows", 0) + 1
        conn.info["scope_rows"] = rows
        if rows == 1:
            with self._guard:
                self._first_rows += 1
                if self._first_rows == 2:
                    self._both_hold_one.set()

    def _wait_for_the_other_request(self) -> None:
        deadline = time.monotonic() + 15.0
        while not self._both_hold_one.is_set() and time.monotonic() < deadline:
            if wait_for_blocked_lock(self._admin_engine, timeout=0.05):
                return


def test_two_simultaneous_overlapping_scopes_in_opposite_order_cannot_deadlock(
    api: TestClient,
    make_client: Callable[[], TestClient],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    dispatcher: RecordingDispatcher,
    admin_session: Session,
    admin_engine: Engine,
) -> None:
    """Two multi-hostname scopes in opposite order: one is created, the other is refused.

    Each request is held until both hold one hostname. Written in the order the
    caller listed the assets, the two requests would then wait for each other
    and PostgreSQL would end one with a deadlock. `create_scan` writes the scope
    in hostname order, so the loser waits for the winner and the partial unique
    index refuses it: `409 scan_already_active`, with nothing left behind.
    """
    use_dispatcher(api.app, dispatcher)
    first = make_client()
    second = make_client()
    body = sign_in_verified(first, mailer)
    one = create_verified_asset(first, resolver, hostname="one.example.com")
    two = create_verified_asset(first, resolver, hostname="two.example.com")
    assert login(second, body["user"]["email"]).status_code == 200

    results: list[Any] = []
    barrier = threading.Barrier(2)

    def request(client: TestClient, primary: dict[str, Any], additional: dict[str, Any]) -> None:
        barrier.wait()
        results.append(start_scan(client, primary["id"], [additional["id"]]))

    engine = get_engine()
    hold = _HoldSecondScopeRow(admin_engine)
    event.listen(engine, "before_cursor_execute", hold.before)
    event.listen(engine, "after_cursor_execute", hold.after)
    try:
        threads = [
            threading.Thread(target=request, args=(first, one, two)),
            threading.Thread(target=request, args=(second, two, one)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
    finally:
        event.remove(engine, "before_cursor_execute", hold.before)
        event.remove(engine, "after_cursor_execute", hold.after)

    assert len(results) == 2
    statuses = sorted(response.status_code for response in results)
    assert statuses == [201, 409], [response.text for response in results]
    refused = next(response for response in results if response.status_code == 409).json()["error"]
    assert refused["code"] == "scan_already_active"
    assert sorted(refused["details"]["hostnames"]) == ["one.example.com", "two.example.com"]

    # One scan, its two scope rows, its jobs, and its audit row; nothing of the loser.
    admin_session.expire_all()
    winner = admin_session.scalar(select(Scan))
    assert winner is not None
    assert {row.hostname for row in _scope(admin_session, winner.id)} == {"one.example.com", "two.example.com"}
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 1
    assert admin_session.scalar(select(func.count()).select_from(ScanScope)) == 2
    assert len(_jobs(admin_session, winner.id)) == 2 * len(SCAN_JOB_GROUPS)
    assert sorted(admin_session.scalars(select(AuditLog.action).where(AuditLog.resource_type == "scan"))) == [
        "scan.created"
    ]
