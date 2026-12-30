"""Organization deletion: the owner's request, and the purge that follows (plan Section 5.3).

The request makes the organization unusable at once. The purge
(`python -m app.cli organizations purge`) removes its data and keeps every
audit row.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.session import session_scope
from app.main import create_app
from app.modules.ai.models import AiAnalysis
from app.modules.assets.models import Asset, AssetComponent, AssetVerification
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User, UserSession
from app.modules.findings.models import Finding, FindingEvent
from app.modules.monitoring.models import AssetMonitor
from app.modules.notifications.models import Notification
from app.modules.organizations import purge
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.reports.models import Report
from app.modules.scans.models import Scan, ScanJob, ScanScope
from tests.support.factories import (
    add_scope,
    create_asset,
    create_asset_component,
    create_asset_verification,
    create_finding,
    create_finding_event,
    create_notification,
    create_organization,
    create_report,
    create_scan,
    create_scan_job,
    now,
)
from tests.support.http import (
    CSRF_COOKIE,
    ORGANIZATION_URL,
    SESSION_COOKIE,
    STRONG_PASSWORD,
    csrf,
    login,
    sign_in,
)

TENANT_MODELS = (
    Report,
    FindingEvent,
    Finding,
    ScanJob,
    ScanScope,
    Scan,
    AssetComponent,
    AssetMonitor,
    AiAnalysis,
    AssetVerification,
    Asset,
    Notification,
    OrganizationMember,
    UserSession,
)


def _count(session: Session, model: type, organization_id: str) -> int:
    return int(
        session.scalar(
            select(func.count()).select_from(model).where(model.organization_id == organization_id)  # type: ignore[attr-defined]
        )
        or 0
    )


def _audit_count(session: Session, organization_id: str) -> int:
    return int(
        session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.organization_id == organization_id))
        or 0
    )


def _tenant_data(admin_session: Session, organization: Organization, owner_id: str) -> None:
    """One row in every tenant table."""
    owner = admin_session.get(User, owner_id)
    assert owner is not None
    asset = create_asset(admin_session, organization, hostname="example.com")
    create_asset_verification(admin_session, organization, asset)
    scan = create_scan(admin_session, organization, asset, requested_by=owner)
    add_scope(admin_session, scan, asset)
    create_scan_job(admin_session, scan)
    create_asset_component(admin_session, organization, asset, scan)
    admin_session.add(
        AssetMonitor(organization_id=organization.id, asset_id=asset.id, frequency="daily", next_run_at=now())
    )
    admin_session.add(AiAnalysis(organization_id=organization.id, asset_id=asset.id, scan_id=scan.id))
    finding = create_finding(admin_session, organization, asset, scan)
    create_finding_event(admin_session, finding)
    create_report(admin_session, organization, asset, scan)
    create_notification(admin_session, organization, owner)
    admin_session.commit()


def _request_deletion(client: TestClient, slug: str, password: str = STRONG_PASSWORD) -> object:
    return client.request("DELETE", ORGANIZATION_URL, json={"password": password, "slug": slug}, headers=csrf(client))


def test_owner_requests_deletion_with_password_and_slug(
    client: TestClient, make_client: Callable[[], TestClient], admin_session: Session, add_member: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]
    member = add_member(organization_id, "analyst")
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200

    organization = admin_session.get(Organization, organization_id)
    assert organization is not None
    asset = create_asset(admin_session, organization, hostname="example.com")
    queued = create_scan(admin_session, organization, asset, status="queued")
    running = create_scan(admin_session, organization, asset, status="running")
    finished = create_scan(admin_session, organization, asset, status="completed")
    admin_session.commit()

    response = _request_deletion(client, "doomed-org")
    assert response.status_code == 202  # type: ignore[attr-defined]
    assert response.json() == {  # type: ignore[attr-defined]
        "message": "The organization is scheduled for deletion. Every member has been signed out."
    }
    assert client.cookies.get(SESSION_COOKIE) is None
    assert client.cookies.get(CSRF_COOKIE) is None

    admin_session.expire_all()
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None
    assert organization.deletion_requested_at is not None
    assert _count(admin_session, UserSession, organization_id) == 2
    assert (
        admin_session.scalar(
            select(func.count())
            .select_from(UserSession)
            .where(UserSession.organization_id == organization_id, UserSession.revoked_at.is_(None))
        )
        == 0
    )
    for scan, expected in ((queued, "cancelled"), (running, "cancelled"), (finished, "completed")):
        admin_session.refresh(scan)
        assert scan.status == expected
    assert queued.finished_at is not None
    assert running.finished_at is not None

    row = admin_session.scalar(
        select(AuditLog).where(
            AuditLog.organization_id == organization_id, AuditLog.action == "organization.deletion_requested"
        )
    )
    assert row is not None
    assert str(row.actor_user_id) == body["user"]["id"]
    assert row.actor_role == "owner"
    assert row.resource_type == "organization"
    assert str(row.resource_id) == organization_id
    assert row.source == "api"
    assert row.meta == {"sessions_revoked": 2, "scans_cancelled": 2}

    # No member can use the organization any more.
    assert client.get(ORGANIZATION_URL).status_code == 401
    assert member_client.get(ORGANIZATION_URL).status_code == 401
    refused = login(client, body["user"]["email"])
    assert refused.status_code == 401
    assert refused.json()["error"]["code"] == "account_inactive"


def test_a_wrong_password_is_refused(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]

    response = _request_deletion(client, "doomed-org", password="not the owner password")
    assert response.status_code == 400  # type: ignore[attr-defined]
    assert response.json()["error"]["code"] == "invalid_password"  # type: ignore[attr-defined]

    admin_session.expire_all()
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None and organization.deletion_requested_at is None
    assert client.get(ORGANIZATION_URL).status_code == 200  # the session is untouched
    rows = list(
        admin_session.scalars(
            select(AuditLog).where(
                AuditLog.organization_id == organization_id, AuditLog.action == "organization.deletion_denied"
            )
        )
    )
    assert len(rows) == 1
    assert rows[0].meta == {"reason": "invalid_password"}
    assert (
        admin_session.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.organization_id == organization_id, AuditLog.action == "organization.deletion_requested")
        )
        == 0
    )


def test_a_wrong_slug_is_refused(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]

    response = _request_deletion(client, "some-other-org")
    assert response.status_code == 400  # type: ignore[attr-defined]
    assert response.json()["error"]["code"] == "slug_mismatch"  # type: ignore[attr-defined]

    admin_session.expire_all()
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None and organization.deletion_requested_at is None
    rows = list(
        admin_session.scalars(
            select(AuditLog).where(
                AuditLog.organization_id == organization_id, AuditLog.action == "organization.deletion_denied"
            )
        )
    )
    assert len(rows) == 1
    assert rows[0].meta == {"reason": "slug_mismatch"}


def test_deletion_requires_the_csrf_header(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    response = client.request("DELETE", ORGANIZATION_URL, json={"password": STRONG_PASSWORD, "slug": "doomed-org"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"
    admin_session.expire_all()
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None and organization.deletion_requested_at is None


def test_failed_confirmations_are_rate_limited(settings: Settings, clean_db: None, clean_redis: None) -> None:
    # The package switches rate limiting off for the other tests; this one keeps the real limiter.
    with TestClient(create_app(settings)) as client:
        body = sign_in(client, organization_name="Doomed Org")
        limit = settings.ORGANIZATION_DELETE_RATE_LIMIT_PER_HOUR
        for _ in range(limit):
            response = _request_deletion(client, "doomed-org", password="not the owner password")
            assert response.status_code == 400  # type: ignore[attr-defined]
        response = _request_deletion(client, "doomed-org", password="not the owner password")
        assert response.status_code == 429  # type: ignore[attr-defined]
        error = response.json()["error"]  # type: ignore[attr-defined]
        assert error["code"] == "rate_limited"
        assert error["details"]["bucket"] == "organization-delete"
        assert int(response.headers["retry-after"]) >= 1  # type: ignore[attr-defined]
        # Even the correct password is refused while the limit lasts.
        assert _request_deletion(client, "doomed-org").status_code == 429  # type: ignore[attr-defined]
    assert body["role"] == "owner"


def test_the_organization_row_stays_until_the_purge(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]
    assert _request_deletion(client, "doomed-org").status_code == 202  # type: ignore[attr-defined]

    admin_session.expire_all()
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None  # the data is still there; only the purge removes it
    assert organization.deletion_requested_at is not None
    assert client.get(ORGANIZATION_URL).status_code == 401


def test_purge_removes_tenant_data_and_keeps_every_audit_row(
    client: TestClient, admin_session: Session, add_member: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]
    owner_id = body["user"]["id"]
    add_member(organization_id, "analyst")
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None
    _tenant_data(admin_session, organization, owner_id)

    other = create_organization(admin_session, name="Other Organization")
    other_asset = create_asset(admin_session, other, hostname="other.example.com")
    admin_session.commit()

    for model in TENANT_MODELS:
        assert _count(admin_session, model, organization_id) >= 1, model.__name__
    assert _request_deletion(client, "doomed-org").status_code == 202  # type: ignore[attr-defined]
    admin_session.expire_all()
    audit_before = _audit_count(admin_session, organization_id)

    with session_scope() as session:  # the application role, with row-level security
        results = purge.purge_pending(session)

    assert len(results) == 1
    result = results[0]
    assert str(result.organization_id) == organization_id
    assert result.slug == "doomed-org"
    assert result.deleted == {
        "reports": 1,
        "finding_events": 1,
        "findings": 1,
        "scan_jobs": 1,
        "scan_scope": 1,
        "scans": 1,
        "asset_components": 1,
        "asset_monitors": 1,
        "ai_analyses": 1,
        "asset_verifications": 1,
        "assets": 1,
        "notifications": 1,
        "organization_members": 2,
        "sessions": 1,  # the owner's; the second member never signed in
    }

    admin_session.expire_all()
    assert admin_session.get(Organization, organization_id) is None
    for model in TENANT_MODELS:
        assert _count(admin_session, model, organization_id) == 0, model.__name__
    # The user accounts are not tenant data and stay.
    assert admin_session.get(User, owner_id) is not None
    # Another organization is untouched.
    assert admin_session.get(Organization, other.id) is not None
    assert admin_session.get(Asset, other_asset.id) is not None

    # Every audit row is still there, plus the record of the purge.
    assert _audit_count(admin_session, organization_id) == audit_before + 1
    row = admin_session.get(AuditLog, result.audit_id)
    assert row is not None
    assert row.action == "organization.purged"
    assert row.organization_slug == "doomed-org"
    assert row.actor_user_id is None
    assert row.resource_type == "organization"
    assert row.source == "cli"
    assert row.meta == {"deleted": result.deleted}

    # Idempotent: nothing is pending any more, and no second record is written.
    with session_scope() as session:
        assert purge.purge_pending(session) == []
    admin_session.expire_all()
    assert _audit_count(admin_session, organization_id) == audit_before + 1

    assert client.get(ORGANIZATION_URL).status_code == 401


def test_purge_is_batched_and_can_be_resumed(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None
    for index in range(3):
        asset = create_asset(admin_session, organization, hostname=f"site-{index}.example.com")
        scan = create_scan(admin_session, organization, asset)
        create_finding(admin_session, organization, asset, scan)
    admin_session.commit()
    assert _request_deletion(client, "doomed-org").status_code == 202  # type: ignore[attr-defined]

    with session_scope() as session:
        result = purge.purge_organization(session, uuid.UUID(organization_id), batch_size=1)
    assert result is not None
    assert result.deleted["assets"] == 3
    assert result.deleted["scans"] == 3
    assert result.deleted["findings"] == 3
    admin_session.expire_all()
    assert admin_session.get(Organization, organization_id) is None


def test_purge_skips_an_organization_that_was_not_marked(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Active Org")
    organization_id = body["organization"]["id"]
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None
    create_asset(admin_session, organization, hostname="example.com")
    admin_session.commit()

    with session_scope() as session:
        assert purge.purge_pending(session) == []
        assert purge.purge_organization(session, uuid.UUID(organization_id)) is None

    admin_session.expire_all()
    assert admin_session.get(Organization, organization_id) is not None
    assert _count(admin_session, Asset, organization_id) == 1
    assert client.get(ORGANIZATION_URL).status_code == 200


def test_audit_rows_of_a_purged_organization_still_cannot_be_changed(
    client: TestClient, admin_session: Session
) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]
    assert _request_deletion(client, "doomed-org").status_code == 202  # type: ignore[attr-defined]
    with session_scope() as session:
        purge.purge_pending(session)
    admin_session.expire_all()
    assert _audit_count(admin_session, organization_id) >= 2  # registration and the deletion request

    # The application role has no DELETE privilege on the table.
    with pytest.raises(DBAPIError) as info, session_scope() as session:
        session.execute(delete(AuditLog).where(AuditLog.organization_id == organization_id))
    assert type(info.value.orig).__name__ == "InsufficientPrivilege"

    # The superuser reaches the row trigger, which refuses.
    with pytest.raises(DBAPIError) as info:
        admin_session.execute(text("DELETE FROM audit_logs WHERE organization_id = :org"), {"org": organization_id})
    assert type(info.value.orig).__name__ == "RaiseException"
    assert "DELETE is not allowed" in str(info.value.orig)
    admin_session.rollback()
    assert _audit_count(admin_session, organization_id) >= 2
