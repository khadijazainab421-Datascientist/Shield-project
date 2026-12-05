"""Test data builders.

They write through a superuser session, so row-level security does not get in
the way of arranging a test. Tests that check tenant isolation use the
application role through `app.db.session.session_scope` instead.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.core.security import sha256_hex
from app.modules.assets.models import Asset, AssetComponent, AssetVerification
from app.modules.audit.models import AuditLog
from app.modules.auth.models import EmailToken, User, UserSession
from app.modules.findings.models import Finding, FindingEvent
from app.modules.notifications.models import Notification
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.reports.models import Report
from app.modules.scans.models import Scan, ScanJob, ScanScope

# A syntactically valid Argon2id hash is not needed to arrange rows; tests that
# exercise password hashing use app.core.security directly.
PLACEHOLDER_PASSWORD_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
)


def now() -> datetime:
    return datetime.now(UTC)


def unique_email(prefix: str = "user") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}@example.com"


def unique_slug(prefix: str = "org") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def create_user(
    session: Session,
    email: str | None = None,
    *,
    full_name: str = "Test User",
    password_hash: str = PLACEHOLDER_PASSWORD_HASH,
) -> User:
    user = User(email=email or unique_email(), password_hash=password_hash, full_name=full_name)
    session.add(user)
    session.flush()
    return user


def create_organization(session: Session, *, name: str = "Test Organization", slug: str | None = None) -> Organization:
    organization = Organization(name=name, slug=slug or unique_slug())
    session.add(organization)
    session.flush()
    return organization


def create_membership(
    session: Session, organization: Organization, user: User, *, role: str = "owner"
) -> OrganizationMember:
    membership = OrganizationMember(organization_id=organization.id, user_id=user.id, role=role)
    session.add(membership)
    session.flush()
    return membership


def create_session(
    session: Session,
    user: User,
    organization: Organization,
    *,
    raw_token: str | None = None,
    idle_for: timedelta = timedelta(0),
    expires_in: timedelta = timedelta(days=7),
) -> tuple[UserSession, str]:
    """An active session row and the cookie value that addresses it."""
    raw = raw_token or secrets.token_urlsafe(32)
    created = now() - idle_for
    row = UserSession(
        token_hash=sha256_hex(raw),
        csrf_token=secrets.token_urlsafe(32),
        user_id=user.id,
        organization_id=organization.id,
        created_at=created,
        last_seen_at=created,
        expires_at=now() + expires_in,
        ip_address="127.0.0.1",
        user_agent="pytest",
    )
    session.add(row)
    session.flush()
    return row, raw


def create_email_token(
    session: Session,
    user: User,
    *,
    purpose: str = "verify_email",
    raw_token: str | None = None,
    expires_in: timedelta = timedelta(hours=24),
) -> tuple[EmailToken, str]:
    raw = raw_token or secrets.token_urlsafe(32)
    row = EmailToken(
        user_id=user.id,
        purpose=purpose,
        token_hash=sha256_hex(raw),
        expires_at=now() + expires_in,
    )
    session.add(row)
    session.flush()
    return row, raw


def create_asset(
    session: Session,
    organization: Organization,
    *,
    hostname: str = "example.com",
    scheme: str = "https",
    verified: bool = True,
    asset_type: str = "website",
    name: str | None = None,
    flush: bool = True,
) -> Asset:
    asset = Asset(
        organization_id=organization.id,
        type=asset_type,
        name=name or hostname,
        hostname=hostname,
        scheme=scheme,
        verification_status="verified" if verified else "pending_verification",
        verification_method="dns_txt" if verified else None,
        verified_at=now() if verified else None,
    )
    session.add(asset)
    if flush:
        session.flush()
    return asset


def create_scan(
    session: Session,
    organization: Organization,
    asset: Asset,
    *,
    status: str = "completed",
    requested_by: User | None = None,
) -> Scan:
    scan = Scan(
        organization_id=organization.id,
        asset_id=asset.id,
        requested_by_user_id=requested_by.id if requested_by else None,
        status=status,
        started_at=now(),
        finished_at=now() if status in {"completed", "failed", "cancelled"} else None,
    )
    session.add(scan)
    session.flush()
    return scan


def add_scope(
    session: Session, scan: Scan, asset: Asset, *, role: str = "primary", released: bool | None = None
) -> ScanScope:
    """Add one hostname to a scan's approved scope.

    A scan that has already finished has released its hostnames, so by default
    the row is created released for a finished scan and held for an active one.
    """
    if released is None:
        released = scan.status not in {"queued", "running"}
    entry = ScanScope(
        scan_id=scan.id,
        asset_id=asset.id,
        organization_id=scan.organization_id,
        role=role,
        hostname=asset.hostname,
        released_at=now() if released else None,
    )
    session.add(entry)
    session.flush()
    return entry


def create_finding(
    session: Session,
    organization: Organization,
    asset: Asset,
    scan: Scan,
    *,
    rule_id: str = "HTTP-003",
    severity: str = "medium",
    evidence_status: str = "evidence_confirmed",
    fingerprint: str | None = None,
    first_scan: Scan | None = None,
    evidence: dict[str, object] | None = None,
    flush: bool = True,
) -> Finding:
    fingerprint = fingerprint or uuid.uuid4().hex + uuid.uuid4().hex
    finding = Finding(
        organization_id=organization.id,
        asset_id=asset.id,
        first_scan_id=(first_scan or scan).id,
        last_scan_id=scan.id,
        rule_id=rule_id,
        rule_version="1.0.0",
        severity=severity,
        evidence_status=evidence_status,
        title=f"{rule_id} test finding",
        description="A configuration observation recorded by a test.",
        evidence=evidence or {"url": "https://example.com/", "status_code": 200},
        remediation="Apply the recommended configuration.",
        verification_steps="Run the documented command and compare the output.",
        references=[{"name": "RFC 6797", "url": "https://www.rfc-editor.org/rfc/rfc6797"}],
        fingerprint=fingerprint,
        evidence_hash=uuid.uuid4().hex + uuid.uuid4().hex,
    )
    session.add(finding)
    if flush:
        session.flush()
    return finding


def create_scan_job(
    session: Session,
    scan: Scan,
    *,
    hostname: str = "example.com",
    check_group: str = "https",
    status: str = "completed",
) -> ScanJob:
    job = ScanJob(
        organization_id=scan.organization_id,
        scan_id=scan.id,
        hostname=hostname,
        check_group=check_group,
        status=status,
    )
    session.add(job)
    session.flush()
    return job


def create_finding_event(
    session: Session,
    finding: Finding,
    *,
    event_type: str = "triage",
    previous_status: str | None = "open",
    new_status: str | None = "in_progress",
    note: str | None = None,
) -> FindingEvent:
    event = FindingEvent(
        organization_id=finding.organization_id,
        finding_id=finding.id,
        event_type=event_type,
        previous_status=previous_status,
        new_status=new_status,
        note=note,
    )
    session.add(event)
    session.flush()
    return event


def create_report(session: Session, organization: Organization, asset: Asset, scan: Scan) -> Report:
    report = Report(
        organization_id=organization.id,
        scan_id=scan.id,
        asset_id=asset.id,
        status="ready",
        storage_key=f"{organization.id}/{uuid.uuid4()}.pdf",
        size_bytes=2048,
        sha256=uuid.uuid4().hex + uuid.uuid4().hex,
    )
    session.add(report)
    session.flush()
    return report


def create_notification(
    session: Session, organization: Organization, user: User, *, kind: str = "scan_completed"
) -> Notification:
    notification = Notification(
        organization_id=organization.id,
        user_id=user.id,
        type=kind,
        title="Assessment completed",
        body="The assessment finished.",
    )
    session.add(notification)
    session.flush()
    return notification


def create_asset_verification(
    session: Session,
    organization: Organization,
    asset: Asset,
    *,
    method: str = "dns_txt",
    status: str = "verified",
) -> AssetVerification:
    verification = AssetVerification(
        organization_id=organization.id,
        asset_id=asset.id,
        method=method,
        status=status,
        token_hash=sha256_hex(secrets.token_urlsafe(32)),
        expires_at=now() + timedelta(hours=24),
        verified_at=now() if status == "verified" else None,
    )
    session.add(verification)
    session.flush()
    return verification


def create_asset_component(
    session: Session,
    organization: Organization,
    asset: Asset,
    scan: Scan,
    *,
    category: str = "server",
    name: str = "nginx",
    version: str = "1.26.0",
) -> AssetComponent:
    component = AssetComponent(
        organization_id=organization.id,
        asset_id=asset.id,
        scan_id=scan.id,
        category=category,
        name=name,
        version=version,
        detection_source="response_header",
    )
    session.add(component)
    session.flush()
    return component


def create_audit_log(
    session: Session,
    *,
    organization: Organization | None = None,
    action: str = "test.action",
    created_at: datetime | None = None,
    meta: dict[str, object] | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization.id if organization else None,
        organization_slug=organization.slug if organization else None,
        action=action,
        meta=meta or {},
        created_at=created_at or now(),
    )
    session.add(entry)
    session.flush()
    return entry


__all__ = [
    "PLACEHOLDER_PASSWORD_HASH",
    "AssetComponent",
    "AssetVerification",
    "AuditLog",
    "EmailToken",
    "Finding",
    "FindingEvent",
    "Notification",
    "Organization",
    "OrganizationMember",
    "Report",
    "Scan",
    "ScanJob",
    "ScanScope",
    "User",
    "UserSession",
    "add_scope",
    "create_asset",
    "create_asset_component",
    "create_asset_verification",
    "create_audit_log",
    "create_email_token",
    "create_finding",
    "create_finding_event",
    "create_membership",
    "create_notification",
    "create_organization",
    "create_report",
    "create_scan",
    "create_scan_job",
    "create_session",
    "create_user",
    "now",
    "timedelta",
    "unique_email",
    "unique_slug",
]
