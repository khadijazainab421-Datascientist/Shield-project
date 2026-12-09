"""Tenant isolation for the findings API (WP6).

A finding, a scan, or an asset of another organization is not found, whatever
the caller's role and whether or not the asset was soft-deleted; the listing
and the summary show only the caller's organization; a filter that names
another organization's asset returns an empty page or zero counts; row-level
security hides the other organization's rows from the application role. No
route takes an organization id.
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
from app.core.constants import MAX_TEXT_LENGTH, SEVERITIES, TRIAGE_STATUSES
from app.core.errors import NotFoundError
from app.core.pagination import PageParams
from app.core.permissions import Action, Role, allows
from app.db.session import session_scope
from app.main import create_app
from app.modules.assets.models import AssetComponent
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.findings import service
from app.modules.findings.models import Finding, FindingEvent
from tests.findings.conftest import (
    FINDINGS_URL,
    SUMMARY_URL,
    add_asset,
    add_finding,
    add_scan,
    arrange_organization,
    components_url,
    events_url,
    finding_url,
    scan_findings_url,
)
from tests.support.factories import create_asset_component, create_finding_event, now
from tests.support.http import csrf, login

pytestmark = pytest.mark.integration

ZERO = dict.fromkeys(SEVERITIES, 0)

# (method, path builder, action). The identifier in the path is the other organization's.
CALLS: list[tuple[str, Callable[[object], str], Action]] = [
    ("GET", finding_url, Action.FINDING_READ),
    ("GET", events_url, Action.FINDING_READ),
    ("PATCH", finding_url, Action.FINDING_TRIAGE),
    ("GET", scan_findings_url, Action.SCAN_READ),
    ("GET", components_url, Action.COMPONENT_READ),
]


def _audit_count(admin_session: Session, organization_id: object) -> int:
    admin_session.expire_all()
    return int(
        admin_session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.organization_id == organization_id)
        )
        or 0
    )


def _arrange(client: TestClient, admin_session: Session, *, name: str, hostname: str) -> dict[str, Any]:
    arranged = arrange_organization(client, admin_session, organization_name=name)
    asset = add_asset(admin_session, arranged.organization, hostname=hostname)
    scan = add_scan(admin_session, arranged.organization, asset)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="critical")
    create_finding_event(admin_session, finding, event_type="triage_changed", note="A private note.")
    create_asset_component(admin_session, arranged.organization, asset, scan, name="nginx")
    admin_session.commit()
    return {"arranged": arranged, "asset": asset, "scan": scan, "finding": finding}


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin", "owner"])
def test_every_findings_endpoint_hides_another_organizations_data(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    first = _arrange(api, admin_session, name="Organization A", hostname="a.example.com")
    client_b = make_client()
    second = _arrange(client_b, admin_session, name="Organization B", hostname="b.example.com")
    member = add_member(second["arranged"].organization.id, role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    headers = csrf(member_client)
    body = {"triage_status": "accepted", "triage_note": "Trying another organization's finding."}
    identifiers = {
        finding_url: first["finding"].id,
        events_url: first["finding"].id,
        scan_findings_url: first["scan"].id,
        components_url: first["asset"].id,
    }

    before = _audit_count(admin_session, first["arranged"].organization.id)
    for method, path, action in CALLS:
        target = path(identifiers[path])
        unknown = path(uuid.uuid4())
        # A role that may not perform the action is refused before the lookup; a
        # role that may gets "not found". Neither answer says anything about A.
        expected = 404 if allows(Role(role), action) else 403
        response = member_client.request(method, target, json=body, headers=headers)
        assert response.status_code == expected, (role, method, target, response.text)
        error = response.json()["error"]
        assert error["code"] == ("not_found" if expected == 404 else "forbidden")
        reference = member_client.request(method, unknown, json=body, headers=headers)
        assert reference.status_code == expected
        assert reference.json()["error"]["message"] == error["message"]
        assert "a.example.com" not in response.text
        assert "A private note." not in response.text
        assert "nginx" not in response.text

    # Organization A is untouched: its finding is still open and its audit trail is unchanged.
    assert _audit_count(admin_session, first["arranged"].organization.id) == before
    admin_session.expire_all()
    row = admin_session.get(Finding, first["finding"].id)
    assert row is not None
    assert row.triage_status == "open"
    assert row.triage_note is None
    assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 2  # one per organization

    # The member reads their own organization's data.
    assert member_client.get(finding_url(second["finding"].id)).status_code == 200
    assert member_client.get(events_url(second["finding"].id)).status_code == 200
    assert member_client.get(scan_findings_url(second["scan"].id)).status_code == 200
    assert member_client.get(components_url(second["asset"].id)).status_code == 200


def test_the_listing_and_the_summary_show_only_the_callers_organization(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    first = _arrange(api, admin_session, name="Organization A", hostname="a.example.com")
    client_b = make_client()
    second = _arrange(client_b, admin_session, name="Organization B", hostname="b.example.com")

    page_a = api.get(FINDINGS_URL).json()
    page_b = client_b.get(FINDINGS_URL).json()
    assert [item["id"] for item in page_a["items"]] == [str(first["finding"].id)]
    assert [item["id"] for item in page_b["items"]] == [str(second["finding"].id)]
    assert "b.example.com" not in api.get(FINDINGS_URL).text
    assert "a.example.com" not in client_b.get(FINDINGS_URL).text

    summary_a = api.get(SUMMARY_URL).json()
    summary_b = client_b.get(SUMMARY_URL).json()
    assert summary_a["open_risk"] == {**ZERO, "critical": 1}
    assert summary_b["open_risk"] == {**ZERO, "critical": 1}
    assert summary_a["by_triage_status"]["open"] == {**ZERO, "critical": 1}

    # A filter that names the other organization's asset matches nothing and is not an error.
    for client, other in ((api, second), (client_b, first)):
        page = client.get(FINDINGS_URL, params={"asset_id": str(other["asset"].id)})
        assert page.status_code == 200
        assert page.json() == {"items": [], "total": 0, "limit": 20, "offset": 0}
        assert other["asset"].hostname not in page.text
        summary = client.get(SUMMARY_URL, params={"asset_id": str(other["asset"].id)})
        assert summary.status_code == 200
        assert summary.json()["open_risk"] == ZERO
        assert summary.json()["by_triage_status"] == dict.fromkeys(TRIAGE_STATUSES, ZERO)
        assert summary.json()["from_deleted_assets"] == 0
        assert summary.json()["posture_score"] == 100


def test_a_finding_of_another_organizations_deleted_asset_is_not_found(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    first = _arrange(api, admin_session, name="Organization A", hostname="a.example.com")
    client_b = make_client()
    _arrange(client_b, admin_session, name="Organization B", hostname="b.example.com")
    first["asset"].deleted_at = now()
    admin_session.commit()
    headers = csrf(client_b)

    assert client_b.get(finding_url(first["finding"].id)).status_code == 404
    assert client_b.get(events_url(first["finding"].id)).status_code == 404
    refused = client_b.patch(
        finding_url(first["finding"].id),
        json={"triage_status": "accepted", "triage_note": "Trying."},
        headers=headers,
    )
    assert refused.status_code == 404
    assert client_b.get(scan_findings_url(first["scan"].id)).status_code == 404
    assert client_b.get(components_url(first["asset"].id)).status_code == 404
    assert client_b.get(FINDINGS_URL, params={"asset_id": str(first["asset"].id)}).json()["total"] == 0
    assert client_b.get(SUMMARY_URL, params={"asset_id": str(first["asset"].id)}).json()["open_risk"] == ZERO
    assert "a.example.com" not in client_b.get(FINDINGS_URL).text

    # Organization A still reads its own deleted asset's finding.
    assert api.get(finding_url(first["finding"].id)).json()["asset_deleted"] is True
    assert api.get(SUMMARY_URL).json()["from_deleted_assets"] == 1
    assert client_b.get(SUMMARY_URL).json()["from_deleted_assets"] == 0


def test_row_level_security_hides_the_other_organizations_rows_from_the_application_role(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    first = _arrange(api, admin_session, name="Organization A", hostname="a.example.com")
    client_b = make_client()
    second = _arrange(client_b, admin_session, name="Organization B", hostname="b.example.com")

    for own, other in ((first, second), (second, first)):
        organization_id = own["arranged"].organization.id
        with session_scope(organization_id) as session:  # the application role
            assert [str(row.id) for row in session.scalars(select(Finding))] == [str(own["finding"].id)]
            assert session.get(Finding, other["finding"].id) is None
            assert [row.finding_id for row in session.scalars(select(FindingEvent))] == [own["finding"].id]
            assert [str(row.id) for row in session.scalars(select(AssetComponent))] == [
                str(component.id)
                for component in admin_session.scalars(
                    select(AssetComponent).where(AssetComponent.organization_id == organization_id)
                )
            ]
            assert {row.organization_id for row in session.scalars(select(AuditLog))} == {organization_id}
            # The service's own lookups, run with the wrong organization in the path.
            assert (
                service.get_finding(session, organization_id=organization_id, finding_id=own["finding"].id).finding.id
                == own["finding"].id
            )
            with pytest.raises(NotFoundError):
                service.get_finding(session, organization_id=organization_id, finding_id=other["finding"].id)
            with pytest.raises(NotFoundError):
                service.list_scan_findings(
                    session,
                    organization_id=organization_id,
                    scan_id=other["scan"].id,
                    params=PageParams(),
                )
            with pytest.raises(NotFoundError):
                service.list_asset_components(
                    session,
                    organization_id=organization_id,
                    asset_id=other["asset"].id,
                    params=PageParams(),
                )


def test_no_findings_route_takes_an_organization_id(settings: Settings) -> None:
    document = create_app(settings).openapi()
    paths = sorted(path for path in document["paths"] if path.startswith("/api/v1/findings"))
    assert paths == [
        "/api/v1/findings",
        "/api/v1/findings/summary",
        "/api/v1/findings/{finding_id}",
        "/api/v1/findings/{finding_id}/events",
    ]
    for path, operations in document["paths"].items():
        if not path.startswith(("/api/v1/findings", "/api/v1/scans/", "/api/v1/assets/")):
            continue
        for operation in operations.values():
            assert "organization" not in str(operation.get("parameters", [])).lower()
            assert "organization_id" not in str(operation.get("requestBody", {})).lower()
    # The triage body accepts nothing but the status and the note.
    triage = document["paths"]["/api/v1/findings/{finding_id}"]["patch"]["requestBody"]
    reference = triage["content"]["application/json"]["schema"]["$ref"]
    schema = document["components"]["schemas"][reference.rsplit("/", 1)[-1]]
    assert schema["additionalProperties"] is False
    assert sorted(schema["properties"]) == ["triage_note", "triage_status"]
    assert sorted(schema["required"]) == ["triage_note", "triage_status"]
    assert schema["properties"]["triage_status"]["enum"] == list(TRIAGE_STATUSES)
    assert schema["properties"]["triage_note"]["anyOf"][0]["maxLength"] == MAX_TEXT_LENGTH
