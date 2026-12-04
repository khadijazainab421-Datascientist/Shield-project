"""The append-only audit log and the role-based retention purge (acceptance gate, criterion 14).

The application role may add audit rows and read its own, and nothing else. The
purge is authorized by a dedicated role, not by a session variable:
`audit_purger` (NOLOGIN) owns a SECURITY DEFINER function, and only
`audit_retention` (LOGIN) may execute it. The trigger checks `current_user` and
the retention policy, so no session variable can unlock a DELETE.

Ported from the approved feasibility spike and run against the real migration.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, func, insert, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import APP_ROLE, AUDIT_PURGE_BATCH_DEFAULT, AUDIT_PURGE_BATCH_HARD_MAX
from app.db.session import session_scope
from app.modules.assets.models import Asset
from app.modules.audit.models import AuditLog
from app.modules.audit.service import record
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization
from tests.support.factories import (
    create_asset,
    create_audit_log,
    create_finding,
    create_membership,
    create_organization,
    create_scan,
    create_user,
)
from tests.support.services import Services

pytestmark = pytest.mark.integration

# An audit row that is older than the default retention period (24 months).
INSERT_OLD_ROW = text(
    "INSERT INTO audit_logs (action, metadata, created_at) "
    "VALUES ('purge-old', '{}'::jsonb, now() - interval '30 months')"
)


@pytest.fixture()
def app_engine(services: Services) -> Iterator[Engine]:
    engine = create_engine(services.database_url, pool_pre_ping=True)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def retention_engine(services: Services) -> Iterator[Engine]:
    engine = create_engine(services.retention_url, pool_pre_ping=True)
    try:
        yield engine
    finally:
        engine.dispose()


def refused_by(engine: Engine, statements: list[str]) -> tuple[str, str]:
    """Run the statements in one transaction; return (error name, first line of the message) if refused."""
    try:
        with engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))
    except DBAPIError as exc:
        return type(exc.orig).__name__, str(exc.orig).splitlines()[0]
    return "ALLOWED", ""


def affected_rows(engine: Engine, statements: list[str]) -> int:
    """Run the statements in one transaction; return the number of rows the DML statements changed."""
    with engine.begin() as connection:
        total = 0
        for statement in statements:
            result = connection.execute(text(statement))
            rowcount = result.rowcount
            # rowcount is -1 for statements that do not report one (SET, for example).
            if rowcount is not None and rowcount > 0 and not statement.lstrip().upper().startswith("SELECT"):
                total += rowcount
        return total


def actions_in(engine: Engine) -> list[str]:
    with engine.connect() as connection:
        return sorted(row[0] for row in connection.execute(text("SELECT action FROM audit_logs")))


def test_audit_triggers_exist(admin_engine: Engine) -> None:
    with admin_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT tgname, pg_get_triggerdef(oid) FROM pg_trigger "
                "WHERE tgrelid = to_regclass('public.audit_logs') AND NOT tgisinternal"
            )
        ).all()
    definitions = {row[0]: row[1] for row in rows}
    assert set(definitions) == {"trg_audit_append_only", "trg_audit_no_truncate"}
    assert "BEFORE DELETE OR UPDATE ON public.audit_logs" in definitions["trg_audit_append_only"]
    assert "FOR EACH ROW" in definitions["trg_audit_append_only"]
    assert "BEFORE TRUNCATE ON public.audit_logs" in definitions["trg_audit_no_truncate"]
    assert "FOR EACH STATEMENT" in definitions["trg_audit_no_truncate"]


def test_purge_function_is_security_definer_owned_by_the_purger(admin_engine: Engine) -> None:
    with admin_engine.connect() as connection:
        security_definer, owner, acl, definition = connection.execute(
            text(
                "SELECT p.prosecdef, r.rolname, p.proacl::text, pg_get_functiondef(p.oid) "
                "FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner "
                "WHERE p.proname = 'audit_retention_purge'"
            )
        ).one()
    assert security_definer is True
    assert owner == "audit_purger"
    # EXECUTE for the owner and for the retention role, and for nobody else:
    # no entry for PUBLIC (which would start with "=") and none for the application role.
    assert set(acl.strip("{}").split(",")) == {"audit_purger=X/audit_purger", "audit_retention=X/audit_purger"}
    assert "SET search_path TO 'public', 'pg_temp'" in definition


def test_application_role_may_append_but_never_change_audit_rows(
    app_engine: Engine, admin_engine: Engine, clean_db: None
) -> None:
    with app_engine.begin() as connection:
        connection.execute(
            text("INSERT INTO audit_logs (organization_id, action, metadata) VALUES (NULL, 'test.append', '{}'::jsonb)")
        )
    attempts = {
        "update": refused_by(app_engine, ["UPDATE audit_logs SET action = 'tampered'"]),
        "delete": refused_by(app_engine, ["DELETE FROM audit_logs"]),
        "truncate": refused_by(app_engine, ["TRUNCATE audit_logs"]),
    }
    assert {name: result[0] for name, result in attempts.items()} == {
        "update": "InsufficientPrivilege",
        "delete": "InsufficientPrivilege",
        "truncate": "InsufficientPrivilege",
    }
    assert actions_in(admin_engine) == ["test.append"]


def test_retention_purge_removes_only_rows_older_than_the_cutoff(
    admin_engine: Engine, retention_engine: Engine, settings: Settings, clean_db: None
) -> None:
    with admin_engine.begin() as connection:
        connection.execute(INSERT_OLD_ROW)
        connection.execute(text("INSERT INTO audit_logs (action, metadata) VALUES ('purge-recent', '{}'::jsonb)"))

    with retention_engine.begin() as connection:
        removed = connection.execute(text(f"SELECT audit_retention_purge({AUDIT_PURGE_BATCH_DEFAULT})")).scalar_one()

    assert removed == 1
    assert actions_in(admin_engine) == ["audit.retention_purge", "purge-recent"]
    with admin_engine.connect() as connection:
        organization_id, meta = connection.execute(
            text("SELECT organization_id, metadata FROM audit_logs WHERE action = 'audit.retention_purge'")
        ).one()
    assert organization_id is None
    assert meta["rows_removed"] == 1
    assert meta["retention_months"] == settings.AUDIT_RETENTION_MONTHS
    assert meta["batch_limit"] == AUDIT_PURGE_BATCH_DEFAULT
    assert "cutoff" in meta


def test_purge_is_audited_in_the_same_transaction(
    admin_engine: Engine, retention_engine: Engine, clean_db: None
) -> None:
    with admin_engine.begin() as connection:
        connection.execute(INSERT_OLD_ROW)
    with pytest.raises(RuntimeError), retention_engine.begin() as connection:
        connection.execute(text("SELECT audit_retention_purge(10000)"))
        raise RuntimeError("roll the purge back")

    assert actions_in(admin_engine) == ["purge-old"]  # the row and the purge record both came back


def test_purger_identity_cannot_delete_a_row_inside_the_retention_period(admin_engine: Engine, clean_db: None) -> None:
    with admin_engine.begin() as connection:
        connection.execute(text("INSERT INTO audit_logs (action, metadata) VALUES ('purge-recent', '{}'::jsonb)"))
    name, message = refused_by(
        admin_engine, ["SET LOCAL ROLE audit_purger", "DELETE FROM audit_logs WHERE action = 'purge-recent'"]
    )
    assert name == "RaiseException"
    assert "newer than the cutoff" in message


def test_purge_rejects_batch_limits_outside_the_hard_maximum(
    admin_engine: Engine, retention_engine: Engine, clean_db: None
) -> None:
    with admin_engine.begin() as connection:
        for index in range(3):
            connection.execute(
                text(
                    "INSERT INTO audit_logs (action, metadata, created_at) "
                    f"VALUES ('old-{index}', '{{}}'::jsonb, now() - interval '30 months')"
                )
            )
    expected = f"batch_limit must be between 1 and {AUDIT_PURGE_BATCH_HARD_MAX}"
    for limit in ("0", "-1", str(AUDIT_PURGE_BATCH_HARD_MAX + 1), "NULL"):
        name, message = refused_by(retention_engine, [f"SELECT audit_retention_purge({limit})"])
        assert (name, message) == ("RaiseException", expected), limit

    with retention_engine.begin() as connection:
        removed = connection.execute(text("SELECT audit_retention_purge(1)")).scalar_one()
    assert removed == 1
    with admin_engine.connect() as connection:
        remaining = connection.execute(text("SELECT count(*) FROM audit_logs WHERE action LIKE 'old-%'")).scalar_one()
    assert remaining == 2


def test_application_role_cannot_bypass_the_audit_log(
    app_engine: Engine, admin_engine: Engine, settings: Settings, clean_db: None
) -> None:
    with admin_engine.begin() as connection:
        connection.execute(text("INSERT INTO audit_logs (action, metadata) VALUES ('login', '{}'::jsonb)"))
        connection.execute(INSERT_OLD_ROW)
    with admin_engine.connect() as connection:
        before = connection.execute(text("SELECT count(*) FROM audit_logs")).scalar_one()

    legacy_guc = "SELECT set_config('app.audit_purge_cutoff', (now() - interval '24 months')::text, true)"
    attempts = {
        "update": refused_by(app_engine, ["UPDATE audit_logs SET action = 'tampered' WHERE action = 'login'"]),
        "delete": refused_by(app_engine, ["DELETE FROM audit_logs WHERE action = 'login'"]),
        "truncate": refused_by(app_engine, ["TRUNCATE audit_logs"]),
        "legacy_guc": refused_by(app_engine, [legacy_guc, "DELETE FROM audit_logs WHERE action = 'login'"]),
        "call_purge": refused_by(app_engine, ["SELECT audit_retention_purge(10000)"]),
        "set_role_purger": refused_by(app_engine, ["SET ROLE audit_purger"]),
        "set_role_retention": refused_by(app_engine, ["SET ROLE audit_retention"]),
        "set_session_authorization": refused_by(app_engine, ["SET SESSION AUTHORIZATION audit_purger"]),
        "disable_trigger": refused_by(app_engine, ["ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_append_only"]),
        "change_policy": refused_by(app_engine, ["UPDATE retention_policy SET audit_months = 0"]),
    }
    assert {name: result[0] for name, result in attempts.items()} == dict.fromkeys(attempts, "InsufficientPrivilege")

    # Defense in depth: even if the privileges were granted by mistake, and even
    # with the superseded session variable set, no row can be changed or removed.
    with admin_engine.begin() as connection:
        connection.execute(text(f"GRANT UPDATE, DELETE, TRUNCATE ON audit_logs TO {APP_ROLE}"))
    try:
        # Row-level security hides every audit row from the application role, so
        # DELETE and UPDATE match nothing and never reach the row triggers.
        assert affected_rows(app_engine, [legacy_guc, "DELETE FROM audit_logs WHERE action = 'login'"]) == 0
        assert affected_rows(app_engine, [legacy_guc, "DELETE FROM audit_logs WHERE action = 'purge-old'"]) == 0
        assert affected_rows(app_engine, [legacy_guc, "UPDATE audit_logs SET action = 'tampered'"]) == 0
        # TRUNCATE is not subject to row-level security; the trigger refuses it.
        truncate = refused_by(app_engine, ["TRUNCATE audit_logs"])
    finally:
        with admin_engine.begin() as connection:
            connection.execute(text(f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM {APP_ROLE}"))

    assert truncate[0] == "RaiseException"
    assert "TRUNCATE is not allowed" in truncate[1]

    with admin_engine.connect() as connection:
        after = connection.execute(text("SELECT count(*) FROM audit_logs")).scalar_one()
        policy = connection.execute(text("SELECT audit_months FROM retention_policy")).scalar_one()
    assert after == before
    assert policy == settings.AUDIT_RETENTION_MONTHS


def test_row_triggers_refuse_changes_for_every_role_that_can_see_the_rows(admin_engine: Engine, clean_db: None) -> None:
    with admin_engine.begin() as connection:
        connection.execute(text("INSERT INTO audit_logs (action, metadata) VALUES ('login', '{}'::jsonb)"))
        connection.execute(INSERT_OLD_ROW)

    # The superuser bypasses row-level security, so the row triggers are reached.
    for statement, expected in (
        ("UPDATE audit_logs SET action = 'tampered'", "UPDATE is not allowed"),
        ("DELETE FROM audit_logs WHERE action = 'login'", "DELETE is not allowed"),
        ("DELETE FROM audit_logs WHERE action = 'purge-old'", "DELETE is not allowed"),
        ("TRUNCATE audit_logs", "TRUNCATE is not allowed"),
    ):
        name, message = refused_by(admin_engine, [statement])
        assert name == "RaiseException", statement
        assert expected in message

    # The purge identity may delete only rows older than the cutoff, and has no
    # UPDATE privilege at all.
    name, message = refused_by(
        admin_engine, ["SET LOCAL ROLE audit_purger", "DELETE FROM audit_logs WHERE action = 'login'"]
    )
    assert name == "RaiseException"
    assert "newer than the cutoff" in message
    name, _ = refused_by(admin_engine, ["SET LOCAL ROLE audit_purger", "UPDATE audit_logs SET action = 'x'"])
    assert name == "InsufficientPrivilege"
    assert (
        affected_rows(
            admin_engine, ["SET LOCAL ROLE audit_purger", "DELETE FROM audit_logs WHERE action = 'purge-old'"]
        )
        == 1
    )
    assert actions_in(admin_engine) == ["login"]


def test_retention_role_has_no_direct_table_access(retention_engine: Engine, clean_db: None) -> None:
    for statement in (
        "SELECT count(*) FROM audit_logs",
        "SELECT count(*) FROM users",
        "SELECT audit_months FROM retention_policy",
        "INSERT INTO audit_logs (action, metadata) VALUES ('forged', '{}'::jsonb)",
        "DELETE FROM audit_logs",
    ):
        name, _ = refused_by(retention_engine, [statement])
        assert name == "InsufficientPrivilege", statement


def test_retention_policy_is_seeded_and_read_only(
    admin_session: Session, app_engine: Engine, settings: Settings
) -> None:
    row = admin_session.execute(text("SELECT audit_months, scan_months FROM retention_policy")).one()
    assert row == (settings.AUDIT_RETENTION_MONTHS, settings.SCAN_RETENTION_MONTHS)
    name, _ = refused_by(app_engine, ["INSERT INTO retention_policy (id, audit_months, scan_months) VALUES (2, 1, 1)"])
    assert name == "InsufficientPrivilege"


def test_organization_deletion_keeps_every_audit_row(admin_session: Session) -> None:
    org = create_organization(admin_session)
    user = create_user(admin_session)
    create_membership(admin_session, org, user)
    asset = create_asset(admin_session, org)
    scan = create_scan(admin_session, org, asset, requested_by=user)
    create_finding(admin_session, org, asset, scan)
    entry = create_audit_log(admin_session, organization=org, action="organization.created")

    admin_session.delete(org)
    admin_session.flush()

    assert admin_session.scalar(select(func.count()).select_from(Organization)) == 0
    assert admin_session.scalar(select(func.count()).select_from(Asset)) == 0
    assert admin_session.scalar(select(func.count()).select_from(Finding)) == 0
    remaining = admin_session.execute(select(AuditLog).where(AuditLog.id == entry.id)).scalar_one()
    assert remaining.organization_id == org.id
    assert remaining.organization_slug == org.slug


def test_audit_rows_are_tenant_scoped_for_the_application_role(services: Services, admin_session: Session) -> None:
    org_a = create_organization(admin_session, name="Organization A")
    org_b = create_organization(admin_session, name="Organization B")
    create_audit_log(admin_session, organization=org_a, action="a.event")
    create_audit_log(admin_session, organization=org_b, action="b.event")
    create_audit_log(admin_session, action="system.event")
    admin_session.commit()

    with session_scope(org_a.id) as session:
        assert sorted(session.scalars(select(AuditLog.action))) == ["a.event"]
        record(session, action="a.appended", organization=org_a)
    with session_scope() as session:
        assert session.scalar(select(func.count()).select_from(AuditLog)) == 0
    with session_scope(org_a.id) as session:
        assert sorted(session.scalars(select(AuditLog.action))) == ["a.appended", "a.event"]

    with pytest.raises(DBAPIError) as info, session_scope(org_a.id) as session:
        session.execute(insert(AuditLog).values(id=uuid.uuid4(), organization_id=org_b.id, action="forged"))
    assert type(info.value.orig).__name__ == "InsufficientPrivilege"
