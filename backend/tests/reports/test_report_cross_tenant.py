"""Tenant isolation for the reports API and the report worker (WP9).

A report belongs to one organization. Whatever the caller's role, a report or
an assessment of another organization is not found, nothing of it appears in a
response, and no request of another organization can change it. Row-level
security hides the other organization's rows from the application role and
from the worker role even when a query names the other organization.
"""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import NotFoundError
from app.core.pagination import PageParams
from app.db.session import session_scope
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.auth.models import User
from app.modules.auth.service import RequestContext
from app.modules.findings.models import Finding
from app.modules.reports import service
from app.modules.reports.models import Report
from app.modules.reports.storage import LocalReportStorage
from app.modules.scans.models import Scan
from app.worker.db import worker_session_scope
from tests.reports.conftest import (
    REPORTS_URL,
    Arranged,
    add_asset,
    add_finding,
    add_ready_report,
    add_report,
    add_scan,
    arrange_organization,
    download_url,
    report_audit_actions,
    report_row,
    report_url,
    stored_summary,
)
from tests.support.http import csrf, login

pytestmark = pytest.mark.integration


def _arrange(
    client: TestClient,
    admin_session: Session,
    storage: LocalReportStorage,
    *,
    name: str,
    hostname: str,
    rule_id: str,
) -> dict[str, Any]:
    arranged: Arranged = arrange_organization(client, admin_session, organization_name=name)
    asset = add_asset(admin_session, arranged.organization, hostname=hostname)
    scan = add_scan(
        admin_session,
        arranged.organization,
        asset,
        summary=stored_summary(
            hosts=[
                {
                    "hostname": hostname,
                    "assessed": True,
                    "https_available": True,
                    "final_url": f"https://{hostname}/",
                    "findings": 1,
                    "not_assessed": [],
                }
            ]
        ),
    )
    finding = add_finding(
        admin_session,
        arranged.organization,
        asset,
        scan,
        rule_id=rule_id,
        evidence={"marker": f"evidence-{hostname}"},
    )
    ready = add_ready_report(admin_session, storage, arranged.organization, scan, data=f"%PDF-1.7 {hostname}".encode())
    queued = add_report(admin_session, arranged.organization, scan, status="queued")
    return {
        "arranged": arranged,
        "asset": asset,
        "scan": scan,
        "finding": finding,
        "ready": ready,
        "queued": queued,
    }


@pytest.mark.parametrize("role", ["viewer", "analyst", "admin", "owner"])
def test_no_report_of_another_organization_is_ever_returned(
    role: str,
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    storage: LocalReportStorage,
) -> None:
    first = _arrange(
        reports_api, admin_session, storage, name="Organization A", hostname="a.example.com", rule_id="TLS-001"
    )
    client_b = make_client()
    second = _arrange(
        client_b, admin_session, storage, name="Organization B", hostname="b.example.com", rule_id="TLS-002"
    )
    member = add_member(second["arranged"].organization.id, role)
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200
    secrets = (
        str(first["ready"].id),
        str(first["queued"].id),
        str(first["scan"].id),
        str(first["asset"].id),
        str(first["finding"].id),
        str(first["ready"].storage_key),
        str(first["ready"].sha256),
        "a.example.com",
        "TLS-001",
        "evidence-a.example.com",
        str(first["arranged"].user_id),
        first["arranged"].body["user"]["email"],
        first["arranged"].body["user"]["full_name"],
        first["arranged"].organization.name,
    )
    own_ids = {str(second["ready"].id), str(second["queued"].id)}

    # The list shows organization B's reports and nothing else.
    listing = member_client.get(REPORTS_URL)
    assert listing.status_code == 200
    assert {item["id"] for item in listing.json()["items"]} == own_ids
    assert listing.json()["total"] == 2

    # A filter that names the other organization's assessment matches nothing and is not an error.
    narrowed = member_client.get(REPORTS_URL, params={"scan_id": str(first["scan"].id)})
    assert narrowed.status_code == 200
    assert narrowed.json() == {"items": [], "total": 0, "limit": 20, "offset": 0}

    # Every report of the other organization is not found.
    answers = [listing, narrowed]
    for report in (first["ready"], first["queued"]):
        for url in (report_url(report.id), download_url(report.id)):
            response = member_client.get(url)
            assert response.status_code == 404, url
            assert response.json()["error"]["code"] == "not_found"
            answers.append(response)

    # So is its assessment: a viewer is refused before the lookup, every other role is told it is not found.
    refused = member_client.post(REPORTS_URL, json={"scan_id": str(first["scan"].id)}, headers=csrf(member_client))
    assert refused.status_code == 403 if role == "viewer" else 404
    answers.append(refused)

    # Organization B's own report is downloadable, and it is B's bytes.
    own_download = member_client.get(download_url(second["ready"].id))
    assert own_download.status_code == 200
    assert own_download.content == b"%PDF-1.7 b.example.com"
    answers.append(own_download)

    for response in answers:
        for secret in secrets:
            assert secret not in response.text, secret

    # Nothing of organization A changed.
    assert report_row(admin_session, first["ready"].id).status == "ready"
    assert report_row(admin_session, first["queued"].id).status == "queued"
    assert storage.get(str(first["ready"].storage_key)) == b"%PDF-1.7 a.example.com"
    assert report_audit_actions(admin_session, first["ready"].id) == []
    assert report_audit_actions(admin_session, first["queued"].id) == []

    # And organization A still reads its own reports.
    own = reports_api.get(REPORTS_URL).json()
    assert {item["id"] for item in own["items"]} == {str(first["ready"].id), str(first["queued"].id)}
    assert reports_api.get(download_url(first["ready"].id)).content == b"%PDF-1.7 a.example.com"


def test_row_level_security_hides_the_other_organizations_reports_from_the_application_role(
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    storage: LocalReportStorage,
) -> None:
    first = _arrange(
        reports_api, admin_session, storage, name="Organization A", hostname="a.example.com", rule_id="TLS-001"
    )
    client_b = make_client()
    second = _arrange(
        client_b, admin_session, storage, name="Organization B", hostname="b.example.com", rule_id="TLS-002"
    )
    context = RequestContext(ip_address=None, user_agent=None)

    for own, other in ((first, second), (second, first)):
        organization_id = own["arranged"].organization.id
        other_id = other["arranged"].organization.id
        with session_scope(organization_id) as session:  # the application role
            # The raw tables show one organization's rows only.
            assert {row.id for row in session.scalars(select(Report))} == {own["ready"].id, own["queued"].id}
            assert [row.id for row in session.scalars(select(Scan))] == [own["scan"].id]
            assert [row.id for row in session.scalars(select(Asset))] == [own["asset"].id]
            assert [row.id for row in session.scalars(select(Finding))] == [own["finding"].id]

            # The service's own queries, run with the other organization in the filter.
            with pytest.raises(NotFoundError):
                service.get_report(session, organization_id=other_id, report_id=other["ready"].id)
            rows, total = service.list_reports(session, organization_id=other_id, params=PageParams())
            assert (rows, total) == ([], 0)
            other_principal = SimpleNamespace(organization=SimpleNamespace(id=other_id))
            with pytest.raises(NotFoundError):
                service.read_report_file(
                    session,
                    principal=other_principal,
                    report_id=other["ready"].id,
                    context=context,
                    storage=storage,
                )

            # The caller's own rows are visible to the same queries.
            assert (
                service.get_report(session, organization_id=organization_id, report_id=own["ready"].id).id
                == own["ready"].id
            )
            rows, total = service.list_reports(session, organization_id=organization_id, params=PageParams())
            assert {row.id for row in rows} == {own["ready"].id, own["queued"].id}
            assert total == 2

    # The refused read changed nothing.
    assert report_row(admin_session, first["ready"].id).status == "ready"
    assert report_row(admin_session, second["ready"].id).status == "ready"
    assert report_audit_actions(admin_session, first["ready"].id) == []
    assert report_audit_actions(admin_session, second["ready"].id) == []


def test_the_worker_role_sees_one_organization_only(
    report_tasks: Any,
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    storage: LocalReportStorage,
    settings: Settings,
) -> None:
    first = _arrange(
        reports_api, admin_session, storage, name="Organization A", hostname="a.example.com", rule_id="TLS-001"
    )
    client_b = make_client()
    second = _arrange(
        client_b, admin_session, storage, name="Organization B", hostname="b.example.com", rule_id="TLS-002"
    )
    own_id = first["arranged"].organization.id
    other_id = second["arranged"].organization.id
    stale = settings.REPORT_STALE_AFTER_SECONDS

    with worker_session_scope(own_id) as session:
        assert {row.id for row in session.scalars(select(Report))} == {first["ready"].id, first["queued"].id}
        assert session.get(Report, second["queued"].id) is None
        assert session.get(Report, second["ready"].id) is None

    # A task that names the other organization's report, in this organization's context, changes nothing.
    assert report_tasks.claim_report(second["queued"].id, own_id, stale_after_seconds=stale) is None
    assert report_tasks.fail_queued_report(second["queued"].id, own_id, error="worker_unavailable") is False
    outcome = report_tasks.execute_report(second["queued"].id, own_id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_SKIPPED

    # A task that names this organization's report, in the other organization's context, changes nothing.
    assert report_tasks.claim_report(first["queued"].id, other_id, stale_after_seconds=stale) is None
    assert report_tasks.fail_queued_report(first["queued"].id, other_id, error="worker_unavailable") is False
    outcome = report_tasks.execute_report(first["queued"].id, other_id, settings=settings, storage=storage)
    assert outcome == report_tasks.OUTCOME_SKIPPED

    assert report_row(admin_session, first["queued"].id).status == "queued"
    assert report_row(admin_session, second["queued"].id).status == "queued"
    assert storage.get(str(first["ready"].storage_key)) == b"%PDF-1.7 a.example.com"
    assert report_audit_actions(admin_session, first["queued"].id) == []
    assert report_audit_actions(admin_session, second["queued"].id) == []


def test_no_report_route_takes_an_organization_id(settings: Settings) -> None:
    document = create_app(settings).openapi()
    paths = sorted(path for path in document["paths"] if path.startswith(REPORTS_URL))
    assert paths == [
        REPORTS_URL,
        f"{REPORTS_URL}/{{report_id}}",
        f"{REPORTS_URL}/{{report_id}}/download",
    ]
    for path in paths:
        for operation in document["paths"][path].values():
            names = [parameter["name"] for parameter in operation.get("parameters", [])]
            assert not any("organization" in name.lower() for name in names), path

    # The one request body names an assessment and nothing else, and takes no extra field.
    body = document["components"]["schemas"]["CreateReportRequest"]
    assert set(body["properties"]) == {"scan_id"}
    assert body["additionalProperties"] is False
