"""The Phase 1 schema on real PostgreSQL (WP1).

Ported from the approved feasibility spike (`tools/feasibility/test_postgres.py`)
and run against the real models and the real migration. The spike proved that
pgserver's PostgreSQL supports every feature the design needs; these tests prove
that the shipped schema uses them.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from datetime import timedelta

import pytest
from sqlalchemy import Engine, delete, func, insert, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db.session import get_session_factory, session_scope, set_actor
from app.modules.assets.models import Asset, AssetVerification
from app.modules.auth.models import EmailToken, User
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.scans.models import Scan, ScanScope
from tests.support.factories import (
    add_scope,
    create_asset,
    create_finding,
    create_membership,
    create_organization,
    create_scan,
    create_user,
    now,
    unique_slug,
)

pytestmark = pytest.mark.integration

MODEL_TABLES = {
    "asset_components",
    "ai_analyses",
    "asset_monitors",
    "asset_verifications",
    "assets",
    "audit_logs",
    "email_tokens",
    "finding_events",
    "findings",
    "notifications",
    "organization_members",
    "organizations",
    "reports",
    "retention_policy",
    "scan_jobs",
    "scan_scope",
    "scans",
    "sessions",
    "users",
}

# Tables whose rows belong to one organization. `organizations` itself is the
# tenant root and `audit_logs` has its own three policies.
TENANT_TABLES = {
    "ai_analyses",
    "asset_monitors",
    "organization_members",
    "assets",
    "asset_verifications",
    "asset_components",
    "scans",
    "scan_jobs",
    "scan_scope",
    "findings",
    "finding_events",
    "reports",
    "notifications",
}


def attempt(admin_engine: Engine, build: Callable[[Session], None]) -> str:
    """Insert in a transaction of its own; return the database error class name, or ALLOWED.

    A failed flush invalidates the session's transaction, so every expected
    failure gets a session of its own.
    """
    with Session(admin_engine, autoflush=False, expire_on_commit=False) as session:
        try:
            build(session)
            session.flush()
            session.commit()
        except DBAPIError as exc:
            session.rollback()
            return type(getattr(exc, "orig", exc)).__name__
    return "ALLOWED"


def test_expected_tables_exist(admin_session: Session) -> None:
    rows = admin_session.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))
    assert {row[0] for row in rows} == MODEL_TABLES | {"alembic_version"}


def test_column_types(admin_session: Session) -> None:
    rows = admin_session.execute(
        text(
            "SELECT table_name, column_name, data_type FROM information_schema.columns "
            "WHERE table_schema = 'public' AND column_name IN ('id', 'evidence', 'metadata', 'configuration')"
        )
    )
    kinds = {(row[0], row[1]): row[2] for row in rows}
    assert kinds[("assets", "id")] == "uuid"
    assert kinds[("findings", "evidence")] == "jsonb"
    assert kinds[("audit_logs", "metadata")] == "jsonb"
    assert kinds[("scans", "configuration")] == "jsonb"


def test_same_hostname_in_two_organizations(admin_session: Session) -> None:
    org_a = create_organization(admin_session)
    org_b = create_organization(admin_session)
    create_asset(admin_session, org_a, hostname="example.com")
    create_asset(admin_session, org_b, hostname="example.com")
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 2


def test_composite_foreign_key_blocks_cross_tenant_finding(admin_engine: Engine, admin_session: Session) -> None:
    org_a = create_organization(admin_session)
    org_b = create_organization(admin_session)
    asset_a = create_asset(admin_session, org_a)
    asset_b = create_asset(admin_session, org_b)
    scan_b = create_scan(admin_session, org_b, asset_b)
    admin_session.commit()

    def cross_tenant(session: Session) -> None:
        session.add(create_finding(session, org_b, asset_a, scan_b, flush=False))

    assert attempt(admin_engine, cross_tenant) == "ForeignKeyViolation"


def test_check_constraint_rejects_invalid_severity(admin_engine: Engine, admin_session: Session) -> None:
    org = create_organization(admin_session)
    asset = create_asset(admin_session, org)
    scan = create_scan(admin_session, org, asset)
    admin_session.commit()

    def invalid(session: Session) -> None:
        session.add(create_finding(session, org, asset, scan, severity="urgent", flush=False))

    assert attempt(admin_engine, invalid) == "CheckViolation"


def test_partial_unique_index_on_active_origin(admin_engine: Engine, admin_session: Session) -> None:
    org = create_organization(admin_session)
    create_asset(admin_session, org, hostname="dup.example")
    admin_session.commit()

    def duplicate(session: Session) -> None:
        session.add(create_asset(session, org, hostname="dup.example", verified=False, flush=False))

    def soft_deleted(session: Session) -> None:
        asset = create_asset(session, org, hostname="dup.example", verified=False, flush=False)
        asset.deleted_at = now()
        session.add(asset)

    assert attempt(admin_engine, duplicate) == "UniqueViolation"
    assert attempt(admin_engine, soft_deleted) == "ALLOWED"  # a deleted asset no longer occupies the origin


def test_scan_scope_composite_keys(admin_engine: Engine, admin_session: Session) -> None:
    org_a = create_organization(admin_session)
    org_b = create_organization(admin_session)
    asset_a = create_asset(admin_session, org_a, hostname="example.com")
    asset_a2 = create_asset(admin_session, org_a, hostname="www.example.com")
    asset_b = create_asset(admin_session, org_b, hostname="example.com")
    # Active scans, because an active scan holds its hostnames (WP5-B).
    scan_a = create_scan(admin_session, org_a, asset_a, status="queued")
    scan_b = create_scan(admin_session, org_b, asset_b, status="queued")
    add_scope(admin_session, scan_a, asset_a)
    add_scope(admin_session, scan_a, asset_a2, role="additional")
    admin_session.commit()

    def scope(scan: Scan, org: Organization, asset: Asset, role: str, hostname: str) -> Callable[[Session], None]:
        def build(session: Session) -> None:
            session.add(
                ScanScope(scan_id=scan.id, asset_id=asset.id, organization_id=org.id, role=role, hostname=hostname)
            )

        return build

    # Hostnames that scan_a does not already list, so that the unique key does
    # not fire before the foreign keys do.
    assert (
        attempt(admin_engine, scope(scan_a, org_a, asset_b, "additional", "foreign.example")) == "ForeignKeyViolation"
    )
    assert attempt(admin_engine, scope(scan_b, org_b, asset_a, "additional", "example.com")) == "ForeignKeyViolation"
    assert (
        attempt(admin_engine, scope(scan_a, org_b, asset_b, "additional", "mismatched.example"))
        == "ForeignKeyViolation"
    )
    assert attempt(admin_engine, scope(scan_a, org_a, asset_a, "additional", "example.com")) == "UniqueViolation"

    # Once the first scan finishes, it releases the hostnames and another scan may take them.
    admin_session.execute(update(Scan).where(Scan.id == scan_a.id).values(status="cancelled", finished_at=now()))
    admin_session.execute(update(ScanScope).where(ScanScope.scan_id == scan_a.id).values(released_at=now()))
    admin_session.commit()
    scan_c = create_scan(admin_session, org_a, asset_a, status="queued")
    add_scope(admin_session, scan_c, asset_a)

    in_scope = admin_session.execute(
        select(ScanScope.asset_id, ScanScope.organization_id).where(ScanScope.scan_id == scan_a.id)
    ).all()
    assert {(row[0], row[1]) for row in in_scope} == {(asset_a.id, org_a.id), (asset_a2.id, org_a.id)}


def test_transaction_rollback(admin_engine: Engine, clean_db: None) -> None:
    with admin_engine.connect() as connection:
        before = connection.execute(text("SELECT count(*) FROM users")).scalar_one()
    with pytest.raises(RuntimeError), admin_engine.begin() as connection:
        connection.execute(text("INSERT INTO users (email, password_hash) VALUES ('rollback@example.com', 'x')"))
        raise RuntimeError("boom")
    with admin_engine.connect() as connection:
        after = connection.execute(text("SELECT count(*) FROM users")).scalar_one()
    assert before == after


def test_jsonb_path_query(admin_session: Session) -> None:
    org = create_organization(admin_session)
    asset = create_asset(admin_session, org)
    scan = create_scan(admin_session, org, asset)
    create_finding(admin_session, org, asset, scan, evidence={"header": "strict-transport-security", "present": False})
    create_finding(admin_session, org, asset, scan, evidence={"note": "none"})
    missing = admin_session.scalar(
        select(func.count()).select_from(Finding).where(Finding.evidence["present"].as_boolean() == False)  # noqa: E712
    )
    assert missing == 1


def test_twelve_concurrent_writers(services: object, clean_db: None) -> None:
    factory = get_session_factory()
    errors: list[str] = []

    def writer(index: int) -> None:
        try:
            with factory() as session:
                session.add(User(email=f"pool-{index}@example.com", password_hash="x"))
                session.commit()
        except Exception as exc:  # pragma: no cover - reported through the assertion
            errors.append(repr(exc))

    threads = [threading.Thread(target=writer, args=(index,)) for index in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    with factory() as session:
        rows = session.scalar(select(func.count()).select_from(User).where(User.email.like("pool-%")))
    assert not errors
    assert rows == 12


def _two_tenants(admin_session: Session) -> tuple[Organization, Organization, Finding, Finding]:
    org_a = create_organization(admin_session, name="Organization A")
    org_b = create_organization(admin_session, name="Organization B")
    asset_a = create_asset(admin_session, org_a, hostname="a.example")
    asset_b = create_asset(admin_session, org_b, hostname="b.example")
    finding_a = create_finding(admin_session, org_a, asset_a, create_scan(admin_session, org_a, asset_a))
    finding_b = create_finding(admin_session, org_b, asset_b, create_scan(admin_session, org_b, asset_b))
    admin_session.commit()
    return org_a, org_b, finding_a, finding_b


def test_tenant_isolation_through_the_application_role(services: object, admin_session: Session) -> None:
    org_a, org_b, finding_a, finding_b = _two_tenants(admin_session)

    with session_scope(org_a.id) as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 1
        assert session.get(Finding, finding_a.id) is not None
        assert session.get(Finding, finding_b.id) is None
    with session_scope(org_b.id) as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 1
        assert session.get(Finding, finding_b.id) is not None
        assert session.get(Finding, finding_a.id) is None


def test_with_check_blocks_writing_another_tenants_row(services: object, admin_session: Session) -> None:
    org_a, _, _, _ = _two_tenants(admin_session)
    with pytest.raises(DBAPIError) as info, session_scope(org_a.id) as session:
        session.add(Organization(name="Injected", slug=unique_slug()))
    assert type(info.value.orig).__name__ == "InsufficientPrivilege"


def test_no_tenant_context_sees_no_rows(services: object, admin_session: Session) -> None:
    _two_tenants(admin_session)
    with session_scope() as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 0
        assert session.scalar(select(func.count()).select_from(Organization)) == 0
        assert session.scalar(select(func.count()).select_from(Asset)) == 0


def test_superuser_bypasses_row_level_security(admin_session: Session) -> None:
    _two_tenants(admin_session)
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 2


def test_tenant_context_is_transaction_local_and_does_not_leak(services: object, admin_session: Session) -> None:
    org_a, org_b, _, _ = _two_tenants(admin_session)

    with session_scope(org_a.id) as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 1
        session.commit()  # the setting is transaction-local and is applied again for the next transaction
        assert session.scalar(select(func.count()).select_from(Finding)) == 1
    with session_scope(org_b.id) as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 1
    with session_scope() as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 0


def test_row_level_security_is_enabled_on_every_tenant_table(admin_session: Session) -> None:
    rows = admin_session.execute(text("SELECT tablename, rowsecurity FROM pg_tables WHERE schemaname = 'public'"))
    enabled = {row[0] for row in rows if row[1]}
    assert enabled == TENANT_TABLES | {"organizations", "audit_logs"}
    policies = {
        (row[0], row[1])
        for row in admin_session.execute(
            text("SELECT tablename, policyname FROM pg_policies WHERE schemaname = 'public'")
        )
    }
    # One policy per tenant table, three on audit_logs, and the sign-in lookup (migration 0002).
    assert len(policies) == len(TENANT_TABLES) + 4 + 1
    assert ("organization_members", "membership_self_lookup") in policies
    assert ("organization_members", "tenant_isolation") in policies


def test_membership_self_lookup_is_select_only_and_limited_to_the_caller(
    services: object, admin_session: Session
) -> None:
    """Sign-in has to read the caller's membership before the organization is known (migration 0002)."""
    org_a = create_organization(admin_session, name="Organization A")
    org_b = create_organization(admin_session, name="Organization B")
    user_a = create_user(admin_session)
    user_b = create_user(admin_session)
    create_membership(admin_session, org_a, user_a)
    create_membership(admin_session, org_b, user_b)
    admin_session.commit()

    def visible(session: Session) -> list[uuid.UUID]:
        return sorted(session.scalars(select(OrganizationMember.user_id)))

    with session_scope() as session:
        assert visible(session) == []
        set_actor(session, user_a.id)
        assert visible(session) == [user_a.id]
        set_actor(session, user_b.id)
        assert visible(session) == [user_b.id]
        set_actor(session, None)
        assert visible(session) == []

    # Inside a tenant the tenant policy still applies; the lookup only adds the
    # caller's own row, wherever it is.
    with session_scope(org_a.id) as session:
        assert visible(session) == [user_a.id]
        set_actor(session, user_b.id)
        assert visible(session) == sorted([user_a.id, user_b.id])

    # The lookup grants nothing on any other tenant table.
    with session_scope() as session:
        set_actor(session, user_a.id)
        assert session.scalar(select(func.count()).select_from(Asset)) == 0
        assert session.scalar(select(func.count()).select_from(Organization)) == 0

    # And it is SELECT only: writes still need the tenant context.
    with pytest.raises(DBAPIError) as info, session_scope() as session:
        set_actor(session, user_a.id)
        session.execute(insert(OrganizationMember).values(organization_id=org_b.id, user_id=user_b.id, role="viewer"))
    assert type(info.value.orig).__name__ == "InsufficientPrivilege"

    # An UPDATE or DELETE finds its rows through the tenant policy, so with only
    # the lookup setting in place it matches nothing and changes nothing.
    with session_scope() as session:
        set_actor(session, user_a.id)
        assert session.execute(update(OrganizationMember).values(role="admin")).rowcount == 0
        assert session.execute(delete(OrganizationMember)).rowcount == 0
    assert admin_session.scalar(select(func.count()).select_from(OrganizationMember)) == 2
    assert sorted(admin_session.scalars(select(OrganizationMember.role))) == ["owner", "owner"]


def test_finding_survives_deletion_of_its_first_scan(admin_session: Session) -> None:
    org = create_organization(admin_session)
    asset = create_asset(admin_session, org)
    first = create_scan(admin_session, org, asset)
    latest = create_scan(admin_session, org, asset)
    finding = create_finding(admin_session, org, asset, latest, first_scan=first)

    def remaining() -> int:
        return int(admin_session.scalar(select(func.count()).select_from(Finding).where(Finding.id == finding.id)) or 0)

    admin_session.delete(first)
    admin_session.flush()
    assert remaining() == 1  # first_scan_id has no foreign key, so retention can remove old scans

    admin_session.delete(latest)
    admin_session.flush()
    assert remaining() == 0  # last_scan_id cascades


def test_email_uniqueness_is_case_insensitive(admin_engine: Engine, admin_session: Session) -> None:
    create_user(admin_session, email="Person@Example.com")
    admin_session.commit()

    def same_address(session: Session) -> None:
        session.add(User(email="person@example.com", password_hash="x"))

    assert attempt(admin_engine, same_address) == "UniqueViolation"


def test_one_unused_email_token_per_user_and_purpose(admin_engine: Engine, admin_session: Session) -> None:
    user = create_user(admin_session)
    admin_session.commit()
    expires_at = now() + timedelta(hours=1)

    def token(token_hash: str, used_at: object = None) -> Callable[[Session], None]:
        def build(session: Session) -> None:
            session.add(
                EmailToken(
                    user_id=user.id,
                    purpose="verify_email",
                    token_hash=token_hash,
                    expires_at=expires_at,
                    used_at=used_at,
                )
            )

        return build

    assert attempt(admin_engine, token("a" * 64)) == "ALLOWED"
    assert attempt(admin_engine, token("b" * 64)) == "UniqueViolation"
    assert attempt(admin_engine, token("c" * 64, used_at=now())) == "ALLOWED"


def test_one_organization_per_user(admin_engine: Engine, admin_session: Session) -> None:
    org_a = create_organization(admin_session)
    org_b = create_organization(admin_session)
    user = create_user(admin_session)
    create_membership(admin_session, org_a, user)
    admin_session.commit()

    def second_membership(session: Session) -> None:
        session.add(OrganizationMember(organization_id=org_b.id, user_id=user.id, role="viewer"))

    assert attempt(admin_engine, second_membership) == "UniqueViolation"


def test_one_pending_verification_per_asset(admin_engine: Engine, admin_session: Session) -> None:
    org = create_organization(admin_session)
    asset = create_asset(admin_session, org, verified=False)
    admin_session.commit()
    expires_at = now() + timedelta(hours=24)

    def challenge(token_hash: str, status: str = "pending") -> Callable[[Session], None]:
        def build(session: Session) -> None:
            session.add(
                AssetVerification(
                    organization_id=org.id,
                    asset_id=asset.id,
                    method="dns_txt",
                    status=status,
                    token_hash=token_hash,
                    expires_at=expires_at,
                )
            )

        return build

    assert attempt(admin_engine, challenge("a" * 64)) == "ALLOWED"
    assert attempt(admin_engine, challenge("b" * 64)) == "UniqueViolation"
    assert attempt(admin_engine, challenge("c" * 64, status="superseded")) == "ALLOWED"


def test_finding_deduplication_key(admin_engine: Engine, admin_session: Session) -> None:
    org = create_organization(admin_session)
    asset = create_asset(admin_session, org)
    scan = create_scan(admin_session, org, asset)
    fingerprint = "f" * 64
    create_finding(admin_session, org, asset, scan, fingerprint=fingerprint)
    admin_session.commit()

    def duplicate(session: Session) -> None:
        session.add(create_finding(session, org, asset, scan, fingerprint=fingerprint, flush=False))

    assert attempt(admin_engine, duplicate) == "UniqueViolation"

    # The same observation on another asset is a different finding.
    other = create_asset(admin_session, org, hostname="other.example")
    create_finding(admin_session, org, other, create_scan(admin_session, org, other), fingerprint=fingerprint)
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 2
