"""The findings of a soft-deleted asset (WP6, decision P3).

Deleting an asset hides the asset; it does not delete what the assessments
found on it. The findings, their history, the findings of an assessment, and
the summary counts stay readable to the roles that may read findings, inside
the owning organization only, and can still be triaged. The asset itself is
gone: it has no components, and it cannot become an assessment target.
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
from app.core.constants import SCAN_ERROR_ASSET_NOT_SCANNABLE
from app.modules.assets.models import Asset
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.findings.models import Finding, FindingEvent
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan
from tests.findings.conftest import (
    FINDINGS_URL,
    SUMMARY_URL,
    add_finding,
    components_url,
    events_url,
    finding_url,
    scan_findings_url,
    triage,
)
from tests.support.assets import asset_url
from tests.support.factories import create_asset_component
from tests.support.http import csrf, login
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import (
    asset_scans_url,
    create_verified_asset,
    never_connect,
    sign_in_verified,
    start_scan,
)

pytestmark = pytest.mark.integration


def _arrange(
    scans_api: TestClient,
    admin_session: Session,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> dict[str, Any]:
    """A verified owner, a verified asset, a queued assessment of it, and what the assessment found."""
    body = sign_in_verified(scans_api, mailer, organization_name="Deleted Assets Org")
    organization = admin_session.get(Organization, uuid.UUID(body["organization"]["id"]))
    assert organization is not None
    asset = create_verified_asset(scans_api, resolver, hostname="example.com")
    started = start_scan(scans_api, asset["id"])
    assert started.status_code == 201, started.text
    asset_id = uuid.UUID(asset["id"])
    scan_id = uuid.UUID(started.json()["id"])
    asset_row = admin_session.get(Asset, asset_id)
    scan_row = admin_session.get(Scan, scan_id)
    assert asset_row is not None and scan_row is not None
    findings = [
        add_finding(admin_session, organization, asset=asset_row, scan=scan_row, rule_id="HTTP-003", severity="medium"),
        add_finding(
            admin_session, organization, asset=asset_row, scan=scan_row, rule_id="TLS-001", severity="critical"
        ),
    ]
    create_asset_component(admin_session, organization, asset_row, scan_row, name="nginx")
    admin_session.commit()
    return {
        "organization": organization,
        "user_id": uuid.UUID(body["user"]["id"]),
        "asset": asset_row,
        "scan": scan_row,
        "findings": findings,
    }


def _delete(scans_api: TestClient, asset_id: object) -> None:
    response = scans_api.delete(asset_url(asset_id), headers=csrf(scans_api))
    assert response.status_code == 200, response.text
    assert response.json() == {"message": "The asset was deleted."}


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin", "owner"])
def test_the_findings_of_a_deleted_asset_stay_readable_for_the_same_roles(
    role: str,
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = _arrange(scans_api, admin_session, mailer, resolver)
    finding = arranged["findings"][0]
    member = add_member(arranged["organization"].id, role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    _delete(scans_api, arranged["asset"].id)

    listing = member_client.get(FINDINGS_URL)
    assert listing.status_code == 200
    assert {item["id"] for item in listing.json()["items"]} == {str(row.id) for row in arranged["findings"]}
    assert all(item["asset_deleted"] is True for item in listing.json()["items"])
    assert all(item["asset_hostname"] == "example.com" for item in listing.json()["items"])

    detail = member_client.get(finding_url(finding.id))
    assert detail.status_code == 200
    assert detail.json()["asset_deleted"] is True
    assert detail.json()["asset_id"] == str(arranged["asset"].id)
    assert member_client.get(events_url(finding.id)).status_code == 200

    summary = member_client.get(SUMMARY_URL)
    assert summary.status_code == 200
    assert summary.json()["open_risk"] == {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
    assert summary.json()["from_deleted_assets"] == 2

    scan_findings = member_client.get(scan_findings_url(arranged["scan"].id))
    assert scan_findings.status_code == 200
    assert {item["id"] for item in scan_findings.json()["items"]} == {str(row.id) for row in arranged["findings"]}
    assert all(item["asset_deleted"] is True for item in scan_findings.json()["items"])

    # The asset itself is gone, so its components are not listed.
    components = member_client.get(components_url(arranged["asset"].id))
    assert components.status_code == 404
    assert components.json()["error"]["message"] == "Asset not found."


def test_a_finding_of_a_deleted_asset_can_still_be_triaged(
    scans_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = _arrange(scans_api, admin_session, mailer, resolver)
    finding = arranged["findings"][1]
    analyst = add_member(arranged["organization"].id, "analyst")
    analyst_client = make_client()
    assert login(analyst_client, analyst.email).status_code == 200
    _delete(scans_api, arranged["asset"].id)
    note = "The certificate is issued by the internal CA."

    response = triage(analyst_client, finding.id, "accepted", note)

    assert response.status_code == 200, response.text
    assert response.json()["triage_status"] == "accepted"
    assert response.json()["triage_note"] == note
    assert response.json()["triaged_by_user_id"] == str(analyst.id)
    assert response.json()["asset_deleted"] is True
    admin_session.expire_all()
    row = admin_session.get(Finding, finding.id)
    assert row is not None
    assert row.triage_status == "accepted"
    event = admin_session.scalar(select(FindingEvent).where(FindingEvent.finding_id == finding.id))
    assert event is not None
    assert event.event_type == "triage_changed"
    assert (event.previous_status, event.new_status, event.note) == ("open", "accepted", note)
    assert event.actor_user_id == analyst.id
    entry = admin_session.scalar(select(AuditLog).where(AuditLog.action == "finding.triaged"))
    assert entry is not None
    assert entry.resource_id == finding.id
    assert entry.actor_role == "analyst"
    assert entry.meta == {"previous_status": "open", "new_status": "accepted"}
    # The accepted finding leaves the open risk and stays visible under its own status.
    summary = analyst_client.get(SUMMARY_URL).json()
    assert summary["open_risk"] == {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0}
    assert summary["by_triage_status"]["accepted"] == {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert summary["from_deleted_assets"] == 2


def test_the_asset_id_of_a_deleted_asset_still_narrows_the_list_and_the_summary(
    scans_api: TestClient,
    admin_session: Session,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
) -> None:
    arranged = _arrange(scans_api, admin_session, mailer, resolver)
    _delete(scans_api, arranged["asset"].id)
    asset_id = str(arranged["asset"].id)

    listing = scans_api.get(FINDINGS_URL, params={"asset_id": asset_id})
    assert listing.status_code == 200
    assert listing.json()["total"] == 2
    assert all(item["asset_deleted"] is True for item in listing.json()["items"])

    summary = scans_api.get(SUMMARY_URL, params={"asset_id": asset_id})
    assert summary.status_code == 200
    assert summary.json()["open_risk"] == {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
    assert summary.json()["from_deleted_assets"] == 2


def test_a_deleted_asset_cannot_become_an_assessment_target(
    scans_api: TestClient,
    admin_session: Session,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    settings: Settings,
    tasks: Any,
) -> None:
    arranged = _arrange(scans_api, admin_session, mailer, resolver)
    scan_id = arranged["scan"].id
    _delete(scans_api, arranged["asset"].id)

    # Every asset route answers "not found" for it.
    for url in (
        asset_url(arranged["asset"].id),
        asset_scans_url(arranged["asset"].id),
        components_url(arranged["asset"].id),
    ):
        assert scans_api.get(url).status_code == 404

    # The API refuses to start an assessment of it.
    refused = start_scan(scans_api, arranged["asset"].id)
    assert refused.status_code == 404
    assert refused.json()["error"]["message"] == "Asset not found."

    # And the worker re-verifies the asset before a single request: the queued assessment fails.
    outcome = tasks.execute_scan(
        scan_id,
        arranged["organization"].id,
        settings=settings,
        dependencies=tasks.ScannerDependencies(resolver=resolver, connect=never_connect),
    )
    assert outcome == tasks.OUTCOME_FAILED
    admin_session.expire_all()
    scan = admin_session.get(Scan, scan_id)
    assert scan is not None
    assert scan.status == "failed"
    assert scan.error == SCAN_ERROR_ASSET_NOT_SCANNABLE
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 2
    assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 0

    # What the assessment found stays readable under it.
    assert scans_api.get(scan_findings_url(scan_id)).status_code == 200
    assert scans_api.get(scan_findings_url(scan_id)).json()["total"] == 2
