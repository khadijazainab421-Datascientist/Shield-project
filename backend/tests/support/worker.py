"""Helpers for the scans API tests and the worker tests (WP5-B).

Nothing here reaches the network or a broker:

* the API tests replace the scan dispatcher with `RecordingDispatcher`, so a
  created scan is published to a list instead of to Redis;
* the worker tests run `execute_scan` against a local fixture server through
  the scanner's injected connect function and resolver.

`app.worker` is imported lazily (`worker_tasks`). Importing it builds the
Celery application from the settings, which is only possible once the test
services have exported them.
"""

from __future__ import annotations

import socket
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.notifications.models import Notification
from app.modules.scans.models import Scan, ScanJob, ScanScope
from app.modules.scans.router import get_scan_dispatcher
from tests.support.assets import attempt, create_asset, issue_challenge
from tests.support.certs import server_context, shared_ca, trusted_context
from tests.support.factories import now
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.http import VERIFY_EMAIL_URL, sign_in
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.scanner import FakeResolver, dual_connect, loopback_policy

SCANS_URL = "/api/v1/scans"

# A landing page with no security headers at all: several header rules fire.
WEAK_PAGE = "<html><head><title>Home</title></head><body><h1>Home</h1></body></html>"
# A landing page that names its server software and its CMS.
RICH_PAGE = (
    "<html><head><title>Home</title>"
    '<meta name="generator" content="WordPress 6.4.1">'
    '<script src="/static/jquery-3.7.1.min.js"></script>'
    "</head><body><h1>Home</h1></body></html>"
)
RICH_HEADERS = {"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.2.10"}


def scan_url(scan_id: object) -> str:
    return f"{SCANS_URL}/{scan_id}"


def cancel_url(scan_id: object) -> str:
    return f"{SCANS_URL}/{scan_id}/cancel"


def asset_scans_url(asset_id: object) -> str:
    return f"/api/v1/assets/{asset_id}/scans"


def csrf(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": client.cookies.get("cybershield_csrf", "")}


def worker_tasks() -> Any:
    """The worker task module. Imported late: it reads the settings when it loads."""
    from app.worker import tasks

    return tasks


# ------------------------------------------------------------------ accounts and assets


def verify_email(client: TestClient, mailer: RecordingMailer) -> None:
    """Prove the address of the user who just registered with this client."""
    response = client.post(VERIFY_EMAIL_URL, json={"token": mailer.last_token()})
    assert response.status_code == 200, response.text


def sign_in_verified(client: TestClient, mailer: RecordingMailer, **overrides: str) -> dict[str, Any]:
    """Register a user, prove the address, and return the registration body."""
    body = sign_in(client, **overrides)
    verify_email(client, mailer)
    return body


def verify_user(admin_session: Session, user: User) -> User:
    """Mark a user who was arranged directly in the database as verified."""
    user.email_verified_at = now()
    admin_session.commit()
    return user


def create_verified_asset(
    client: TestClient,
    resolver: FakeTxtResolver,
    *,
    hostname: str = "example.com",
    asset_type: str = "website",
) -> dict[str, Any]:
    """Create an asset through the API and prove ownership of it."""
    asset = create_asset(client, hostname=hostname, asset_type=asset_type)
    challenge = issue_challenge(client, asset["id"])
    resolver.records = (challenge["value"],)
    response = attempt(client, asset["id"], challenge["id"])
    assert response.status_code == 200, response.text
    return asset


# ------------------------------------------------------------------ the dispatcher


class RecordingDispatcher:
    """Stands in for the broker: records what the API published, and can refuse."""

    def __init__(self) -> None:
        self.calls: list[tuple[uuid.UUID, uuid.UUID]] = []
        self.fail = False

    def __call__(self, scan_id: uuid.UUID, organization_id: uuid.UUID) -> object:
        self.calls.append((scan_id, organization_id))
        if self.fail:
            raise RuntimeError("the broker is unreachable")
        return f"task-{len(self.calls)}"


def use_dispatcher(app: FastAPI, dispatcher: RecordingDispatcher) -> None:
    app.dependency_overrides[get_scan_dispatcher] = lambda: dispatcher


def start_scan(
    client: TestClient,
    asset_id: object,
    additional: Sequence[object] = (),
) -> Any:
    """Create a queued scan through the API."""
    return client.post(
        SCANS_URL,
        json={"asset_id": str(asset_id), "additional_asset_ids": [str(item) for item in additional]},
        headers=csrf(client),
    )


@dataclass(frozen=True)
class ArrangedScan:
    """A verified user, their verified assets, and a queued scan of them."""

    organization_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    scan: dict[str, Any]
    assets: tuple[dict[str, Any], ...]

    @property
    def scan_id(self) -> uuid.UUID:
        return uuid.UUID(self.scan["id"])


def arrange_scan(
    client: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    *,
    hosts: Sequence[str] = ("example.com",),
    organization_name: str = "Scan Org",
) -> ArrangedScan:
    """Sign in a verified user, verify one asset per hostname, and queue a scan of them."""
    body = sign_in_verified(client, mailer, organization_name=organization_name)
    assets = tuple(create_verified_asset(client, resolver, hostname=host) for host in hosts)
    response = start_scan(client, assets[0]["id"], [asset["id"] for asset in assets[1:]])
    assert response.status_code == 201, response.text
    return ArrangedScan(
        organization_id=uuid.UUID(body["organization"]["id"]),
        user_id=uuid.UUID(body["user"]["id"]),
        email=body["user"]["email"],
        scan=response.json(),
        assets=assets,
    )


# ------------------------------------------------------------------ the fixture target


def dns_records(hosts: Sequence[str]) -> dict[tuple[str, str], list[str]]:
    """DNS answers that satisfy every DNS rule."""
    records: dict[tuple[str, str], list[str]] = {}
    for host in hosts:
        records[(host, "SOA")] = [host]
        records[(host, "TXT")] = ["v=spf1 -all"]
        records[(f"_dmarc.{host}", "TXT")] = ["v=DMARC1; p=reject"]
        records[(host, "CAA")] = ['0 issue "letsencrypt.org"']
        records[(host, "DNSKEY")] = ["flags=257 protocol=3 algorithm=13"]
    return records


class ScanFixture:
    """A fixture-backed assessment target: HTTPS and port 80 for `hosts`.

    The hostnames resolve to the loopback address, the egress policy permits
    loopback, and every connection goes to the local fixture servers through
    the injected connect function.
    """

    def __init__(
        self,
        start_server: Callable[..., FixtureServer],
        hosts: Sequence[str] = ("example.com",),
        *,
        page: str = WEAK_PAGE,
        headers: Mapping[str, str] | None = None,
        records: Mapping[tuple[str, str], Sequence[str]] | None = None,
        addresses: Mapping[str, Sequence[str]] | None = None,
        plain: bool = True,
    ) -> None:
        self.hosts = tuple(hosts)
        leaf = shared_ca().issue(*self.hosts)
        self.tls = start_server(ssl_context=server_context([leaf]))
        self.plain = start_server() if plain else None
        for host in self.hosts:
            self.tls.route("/", Reply.html(page, **dict(headers or {})), host=host)
            self.tls.route("/robots.txt", Reply.text("User-agent: *\n"), host=host)
            self.tls.route("/.well-known/security.txt", Reply.text("Contact: mailto:security@example.com\n"), host=host)
            if self.plain is not None:
                self.plain.route("/", Reply.redirect(f"https://{host}/"), host=host)
        self.connections: list[tuple[str, int]] = []
        tls_server, plain_server = self.tls, self.plain

        def connect(address: str, port: int, timeout: float | None) -> socket.socket:
            self.connections.append((address, port))
            return dual_connect(tls_server, plain_server)(address, port, timeout)

        self.connect = connect
        self.resolver = FakeResolver(
            addresses={host: list((addresses or {}).get(host, ["127.0.0.1"])) for host in self.hosts},
            records={
                key: list(value) for key, value in (records if records is not None else dns_records(self.hosts)).items()
            },
        )

    def dependencies(self, **overrides: object) -> Any:
        """The `ScannerDependencies` that reach this fixture and nothing else."""
        tasks = worker_tasks()
        values: dict[str, object] = {
            "resolver": self.resolver,
            "connect": self.connect,
            "ssl_context": trusted_context(),
            "tls_ca_data": shared_ca().pem,
            "policy": loopback_policy(),
        }
        values.update(overrides)
        return tasks.ScannerDependencies(**values)  # type: ignore[arg-type]


def never_connect(address: str, port: int, timeout: float | None) -> socket.socket:
    """A connect function that fails the test if it is called at all."""
    raise AssertionError("a connection was made when none was allowed")


# ------------------------------------------------------------------ inspection


def scan_row(admin_session: Session, scan_id: object) -> Scan:
    admin_session.expire_all()
    scan = admin_session.get(Scan, scan_id)
    assert scan is not None
    return scan


def job_rows(admin_session: Session, scan_id: object) -> list[ScanJob]:
    admin_session.expire_all()
    return list(admin_session.scalars(select(ScanJob).where(ScanJob.scan_id == scan_id)))


def job_map(admin_session: Session, scan_id: object) -> dict[str, ScanJob]:
    """The jobs of a single-hostname scan, by check group."""
    return {job.check_group: job for job in job_rows(admin_session, scan_id)}


def audit_row(admin_session: Session, scan_id: object, action: str) -> AuditLog:
    admin_session.expire_all()
    row = admin_session.scalar(select(AuditLog).where(AuditLog.resource_id == scan_id, AuditLog.action == action))
    assert row is not None, f"no audit row for {action}"
    return row


def audit_actions(admin_session: Session, scan_id: object) -> list[str]:
    admin_session.expire_all()
    return sorted(admin_session.scalars(select(AuditLog.action).where(AuditLog.resource_id == scan_id)))


def scan_notifications(admin_session: Session) -> list[Notification]:
    """The notifications about scans; the verification ones are not the subject here."""
    admin_session.expire_all()
    return list(admin_session.scalars(select(Notification).where(Notification.type.startswith("scan_"))))


def scope_is_released(admin_session: Session, scan_id: object) -> bool:
    admin_session.expire_all()
    rows = list(admin_session.scalars(select(ScanScope).where(ScanScope.scan_id == scan_id)))
    return bool(rows) and all(row.released_at is not None for row in rows)


def wait_for_blocked_lock(engine: Engine, timeout: float = 15.0) -> bool:
    """Wait until a session is waiting for a row lock. True when one was seen.

    A session that waits for a row lock waits on the tuple or, once the tuple
    lock is free, on the transaction that holds the row.
    """
    deadline = time.monotonic() + timeout
    statement = text("SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype IN ('tuple', 'transactionid')")
    while time.monotonic() < deadline:
        with engine.connect() as connection:
            if int(connection.execute(statement).scalar_one()) > 0:
                return True
        time.sleep(0.02)
    return False
