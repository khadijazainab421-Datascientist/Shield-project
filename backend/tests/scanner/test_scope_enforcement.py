"""Scope enforcement end to end (plan Section 5.8, gate "Scope enforcement").

The approved scope of an assessment is the primary asset plus the additional
assets the requester listed. The API writes it once, and the scanner's allow-list
is exactly that list. This module covers what the other suites do not:

* the regression of criterion 8, end to end: a cross-host redirect to a verified
  asset of the same organization that was not listed is not followed, and the
  unlisted hostname is never resolved, contacted, or assessed;
* the same redirect when the hostname is listed explicitly, which is followed;
* an assessment refused after the target changed, until the new target is
  verified again.

The unit-level redirect rules are in `test_redirect_validation.py`, the runner's
allow-list in `test_runner.py`, and the API's scope checks in `tests/scans/`.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.assets.models import Asset, AssetComponent
from app.modules.findings.models import Finding
from app.modules.scans.models import Scan, ScanScope
from tests.support.assets import asset_url, attempt, csrf, issue_challenge
from tests.support.fixture_server import Reply
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    RecordingDispatcher,
    ScanFixture,
    create_verified_asset,
    job_rows,
    scan_row,
    sign_in_verified,
    start_scan,
)

pytestmark = pytest.mark.integration

PRIMARY = "example.com"
OTHER = "www.example.com"


def _redirect_hops(scan: Scan) -> list[dict[str, Any]]:
    """The redirect hops the assessment recorded, in the order they were stored."""
    return [
        item for item in scan.observations if item["kind"] == "observation" and item["detail"]["kind"] == "redirect_hop"
    ]


def _scope_rows(admin_session: Session, scan_id: uuid.UUID) -> list[tuple[str, str]]:
    admin_session.expire_all()
    rows = admin_session.scalars(select(ScanScope).where(ScanScope.scan_id == scan_id))
    return sorted((row.hostname, row.role) for row in rows)


def test_a_verified_asset_that_was_not_listed_is_not_followed(
    tasks: Any,
    start_server: Callable[..., Any],
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    """Criterion 8: membership in the same organization is never a reason to follow a redirect."""
    fixture = ScanFixture(start_server, (PRIMARY, OTHER))
    fixture.tls.route("/", Reply.redirect(f"https://{OTHER}/"), host=PRIMARY)

    body = sign_in_verified(scans_api, mailer, organization_name="Scope Org")
    primary = create_verified_asset(scans_api, resolver, hostname=PRIMARY)
    unlisted = create_verified_asset(scans_api, resolver, hostname=OTHER)  # verified, same organization
    response = start_scan(scans_api, primary["id"])  # and not listed in the request
    assert response.status_code == 201, response.text
    scan_id = uuid.UUID(response.json()["id"])
    organization_id = uuid.UUID(body["organization"]["id"])

    outcome = tasks.execute_scan(scan_id, organization_id, settings=settings, dependencies=fixture.dependencies())
    assert outcome == tasks.OUTCOME_COMPLETED

    # The approved scope is the listed asset and nothing else, before and after the assessment.
    scan = scan_row(admin_session, scan_id)
    assert scan.status == "completed" and scan.error is None
    assert scan.configuration["hostnames"] == [PRIMARY]
    assert _scope_rows(admin_session, scan_id) == [(PRIMARY, "primary")]
    assert {row.hostname for row in job_rows(admin_session, scan_id)} == {PRIMARY}
    assert [host["hostname"] for host in scan.summary["hosts"]] == [PRIMARY]

    # The unlisted hostname was never resolved, never contacted, and never assessed.
    assert fixture.tls.requests  # the listed hostname was
    assert all(request.host == PRIMARY for request in fixture.tls.requests)
    assert all(request.host == PRIMARY for request in fixture.plain.requests)
    assert OTHER not in fixture.tls.handshakes
    assert all(name != OTHER for name, _ in fixture.resolver.queries)

    # The redirect is recorded as not followed.
    hops = _redirect_hops(scan)
    assert len(hops) == 1
    assert hops[0]["host"] == PRIMARY
    assert hops[0]["detail"]["from_url"] == f"https://{PRIMARY}/"
    assert hops[0]["detail"]["location"] == f"https://{OTHER}/"
    assert hops[0]["detail"]["followed"] is False
    assert hops[0]["detail"]["reason"] == "cross_host_out_of_scope"

    # Nothing was stored for the unlisted asset, which is still verified and untouched.
    assert list(admin_session.scalars(select(Finding).where(Finding.asset_id == unlisted["id"]))) == []
    assert list(admin_session.scalars(select(AssetComponent).where(AssetComponent.asset_id == unlisted["id"]))) == []
    row = admin_session.get(Asset, unlisted["id"])
    assert row is not None and row.verification_status == "verified" and row.deleted_at is None


def test_a_redirect_to_a_listed_hostname_is_followed(
    tasks: Any,
    start_server: Callable[..., Any],
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
    settings: Settings,
) -> None:
    """The same redirect, with the hostname listed in the request: followed, and both are assessed."""
    fixture = ScanFixture(start_server, (PRIMARY, OTHER))
    fixture.tls.route("/", Reply.redirect(f"https://{OTHER}/"), host=PRIMARY)

    body = sign_in_verified(scans_api, mailer, organization_name="Scope Org")
    primary = create_verified_asset(scans_api, resolver, hostname=PRIMARY)
    listed = create_verified_asset(scans_api, resolver, hostname=OTHER)
    response = start_scan(scans_api, primary["id"], [listed["id"]])
    assert response.status_code == 201, response.text
    scan_id = uuid.UUID(response.json()["id"])
    organization_id = uuid.UUID(body["organization"]["id"])

    outcome = tasks.execute_scan(scan_id, organization_id, settings=settings, dependencies=fixture.dependencies())
    assert outcome == tasks.OUTCOME_COMPLETED

    scan = scan_row(admin_session, scan_id)
    assert scan.status == "completed" and scan.error is None
    assert _scope_rows(admin_session, scan_id) == [(PRIMARY, "primary"), (OTHER, "additional")]
    assert [host["hostname"] for host in scan.summary["hosts"]] == [PRIMARY, OTHER]
    assert scan.summary["hosts"][0]["final_url"] == f"https://{OTHER}/"

    # The first request reached the listed hostname, the second followed the redirect to the other one.
    assert [request.host for request in fixture.tls.requests][:2] == [PRIMARY, OTHER]
    hops = _redirect_hops(scan)
    assert len(hops) == 1
    assert hops[0]["detail"]["followed"] is True
    assert hops[0]["detail"]["reason"] == "cross_host_in_scope"


@pytest.mark.parametrize(
    "change",
    [{"hostname": "changed.example.com"}, {"scheme": "http"}],
    ids=["hostname", "scheme"],
)
def test_an_assessment_is_refused_after_the_target_changed_until_it_is_verified_again(
    change: dict[str, str],
    scans_api: TestClient,
    dispatcher: RecordingDispatcher,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    sign_in_verified(scans_api, mailer)
    asset = create_verified_asset(scans_api, resolver, hostname=PRIMARY)

    updated = scans_api.patch(asset_url(asset["id"]), json=change, headers=csrf(scans_api))
    assert updated.status_code == 200, updated.text
    assert updated.json()["verification_status"] == "pending_verification"

    refused = start_scan(scans_api, asset["id"])
    assert refused.status_code == 409, refused.text
    assert refused.json()["error"]["code"] == "asset_not_verified"
    assert refused.json()["error"]["details"] == {"asset_id": asset["id"]}
    assert dispatcher.calls == []
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Scan)) == 0

    # The new target is verified again, and only then may it be assessed.
    challenge = issue_challenge(scans_api, asset["id"])
    resolver.records = (challenge["value"],)
    assert attempt(scans_api, asset["id"], challenge["id"]).status_code == 200
    accepted = start_scan(scans_api, asset["id"])
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["configuration"]["hostnames"] == [updated.json()["hostname"]]
