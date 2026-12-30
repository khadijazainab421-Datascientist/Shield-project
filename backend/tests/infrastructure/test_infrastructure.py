"""The infrastructure listing, from what real assessments of a fixture site stored."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.modules.infrastructure.schemas import SnapshotOut
from app.modules.infrastructure.service import compare, read_snapshot
from app.modules.organizations.models import Organization
from tests.support.factories import add_scope, create_asset, create_scan
from tests.support.fixture_server import FixtureServer
from tests.support.http import sign_in
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    RICH_HEADERS,
    RICH_PAGE,
    ScanFixture,
    arrange_scan,
    scan_row,
    start_scan,
    worker_tasks,
)

URL = "/api/v1/infrastructure"
CERTIFICATE = {
    "subject": "CN=example.com",
    "issuer": "CN=Some CA",
    "not_before": "2026-10-01T00:00:00+00:00",
    "not_after": "2027-01-01T00:00:00+00:00",
    "fingerprint_sha256": "a" * 64,
}


def snapshot(**overrides: Any) -> SnapshotOut:
    values: dict[str, Any] = {
        "addresses": ["192.0.2.1"],
        "ports": [{"port": 80, "state": "open"}, {"port": 443, "state": "open"}],
        "certificate": CERTIFICATE,
        "tls_versions": ["TLSv1.3"],
        "tls_versions_unknown": ["TLSv1.2"],
    }
    return SnapshotOut.model_validate({**values, **overrides})


def test_only_a_known_difference_is_a_change() -> None:
    before = snapshot()
    assert compare(before, snapshot()) == []
    assert (
        compare(
            before,
            snapshot(
                ports=[{"port": 80, "state": "unknown"}, {"port": 443, "state": "open"}],
                certificate=None,
                tls_versions=["TLSv1.2", "TLSv1.3"],
                tls_versions_unknown=[],
            ),
        )
        == []
    )
    changes = compare(
        before,
        snapshot(
            addresses=["192.0.2.1", "192.0.2.9"],
            ports=[{"port": 80, "state": "closed"}, {"port": 443, "state": "open"}],
            certificate={**CERTIFICATE, "fingerprint_sha256": "b" * 64, "not_after": "2027-04-01T00:00:00+00:00"},
            tls_versions=["TLSv1", "TLSv1.3"],
        ),
    )
    assert [(change.kind, change.removed, change.added) for change in changes] == [
        ("addresses", [], ["192.0.2.9"]),
        ("ports", ["80 open"], ["80 closed"]),
        (
            "certificate",
            ["CN=Some CA, valid until 2027-01-01, aaaaaaaaaaaa"],
            ["CN=Some CA, valid until 2027-04-01, bbbbbbbbbbbb"],
        ),
        ("tls_versions", [], ["TLSv1"]),
    ]


@pytest.mark.parametrize(
    "observations",
    [None, [], ["text"], [{"host": "a.example", "detail": {"kind": "infrastructure", "addresses": 5}}]],
)
def test_a_missing_or_unreadable_record_is_no_snapshot(observations: Any) -> None:
    assert read_snapshot(observations, "a.example") is None


@pytest.mark.integration
def test_the_servers_of_an_assessment_and_what_changed(
    scans_api: TestClient,
    admin_session: Session,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    start_server: Callable[..., FixtureServer],
) -> None:
    hosts = ("example.com", "www.example.com")
    arranged = arrange_scan(scans_api, mailer, resolver, hosts=hosts)
    before = scans_api.get(URL).json()
    assert [(item["hostname"], item["scan_id"], item["snapshot"]) for item in before["items"]] == [
        ("example.com", None, None),
        ("www.example.com", None, None),
    ]

    tasks = worker_tasks()
    site = ScanFixture(start_server, hosts=hosts, page=RICH_PAGE, headers=RICH_HEADERS)
    tasks.execute_scan(arranged.scan_id, arranged.organization_id, dependencies=site.dependencies())
    assert scan_row(admin_session, arranged.scan_id).status == "completed"

    first, second = scans_api.get(URL).json()["items"]
    # The second hostname was in the scope of the same assessment.
    assert first["scan_id"] == second["scan_id"] == str(arranged.scan_id)
    assert first["snapshot"]["addresses"] == ["127.0.0.1"]
    assert first["snapshot"]["ports"] == [{"port": 80, "state": "open"}, {"port": 443, "state": "open"}]
    assert "TLSv1.3" in first["snapshot"]["tls_versions"]
    assert first["snapshot"]["certificate"]["issuer"]
    assert {"nginx", "PHP"} <= {item["name"] for item in first["technologies"]}
    assert (first["compared_with"], first["changes"]) == (None, [])

    again = start_scan(scans_api, arranged.assets[0]["id"])
    assert again.status_code == 201, again.text
    closed = ScanFixture(start_server, hosts=hosts[:1], plain=False)
    tasks.execute_scan(uuid.UUID(again.json()["id"]), arranged.organization_id, dependencies=closed.dependencies())
    first, second = scans_api.get(URL).json()["items"]
    assert first["scan_id"] == again.json()["id"]
    assert first["compared_with"] is not None
    assert {"kind": "ports", "removed": ["80 open"], "added": ["80 closed"]} in first["changes"]
    assert second["scan_id"] == str(arranged.scan_id)


@pytest.mark.integration
def test_another_organizations_servers_are_not_listed(
    api: TestClient, admin_session: Session, make_client: Callable[[], TestClient]
) -> None:
    body = sign_in(api, organization_name="Server Org")
    organization = admin_session.get_one(Organization, uuid.UUID(body["organization"]["id"]))
    asset = create_asset(admin_session, organization, hostname="server.example.com")
    scan = create_scan(admin_session, organization, asset)
    add_scope(admin_session, scan, asset)
    admin_session.commit()
    # An assessment from before the record existed.
    listed = api.get(URL).json()
    assert listed["total"] == 1
    assert (listed["items"][0]["scan_id"], listed["items"][0]["snapshot"]) == (str(scan.id), None)

    stranger = make_client()
    sign_in(stranger, organization_name="Stranger Org")
    assert stranger.get(URL).json() == {"items": [], "total": 0, "limit": 20, "offset": 0}
