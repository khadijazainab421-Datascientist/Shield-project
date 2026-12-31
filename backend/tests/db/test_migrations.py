"""Migrations run up and down on an empty database (WP1).

Each test uses a database of its own on the same server as the test services,
so the suite's own schema is never downgraded.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url

from tests.db.test_schema import MODEL_TABLES
from tests.support.services import Services, run_alembic

pytestmark = pytest.mark.integration

GUARD_DATABASE = "cybershield_guard_test"
MIGRATION_DATABASE = "cybershield_migration_test"


@contextmanager
def fresh_database(admin_url: str, name: str) -> Iterator[str]:
    """Create an empty database, yield its superuser URL, and drop it afterwards."""
    maintenance_url = make_url(admin_url).set(database="postgres")
    engine = create_engine(maintenance_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            connection.execute(text(f'CREATE DATABASE "{name}"'))
    finally:
        engine.dispose()
    try:
        yield make_url(admin_url).set(database=name).render_as_string(hide_password=False)
    finally:
        engine = create_engine(maintenance_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
        try:
            with engine.connect() as connection:
                connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        finally:
            engine.dispose()


def public_tables(url: str) -> set[str]:
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            rows = connection.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))
            return {row[0] for row in rows}
    finally:
        engine.dispose()


def rename_role(admin_url: str, old: str, new: str) -> None:
    engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            connection.execute(text(f'ALTER ROLE "{old}" RENAME TO "{new}"'))
    finally:
        engine.dispose()


def test_upgrade_check_downgrade_and_upgrade_again(services: Services) -> None:
    with fresh_database(services.admin_url, MIGRATION_DATABASE) as url:
        assert public_tables(url) == set()

        result = run_alembic(["upgrade", "head"], url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert public_tables(url) == MODEL_TABLES | {"alembic_version"}

        current = run_alembic(["current"], url)
        assert "0007_least_privilege_and_index (head)" in current.stdout

        result = run_alembic(["check"], url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "No new upgrade operations detected" in result.stdout

        result = run_alembic(["downgrade", "base"], url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert public_tables(url) <= {"alembic_version"}

        result = run_alembic(["upgrade", "head"], url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert public_tables(url) == MODEL_TABLES | {"alembic_version"}


def test_downgrade_removes_every_function_trigger_and_policy(services: Services) -> None:
    def protection_objects(url: str) -> tuple[list[str], list[str], list[str]]:
        engine = create_engine(url)
        try:
            with engine.connect() as connection:
                functions = [
                    row[0]
                    for row in connection.execute(
                        text("SELECT proname FROM pg_proc WHERE pronamespace = 'public'::regnamespace")
                    )
                ]
                triggers = [
                    row[0]
                    for row in connection.execute(
                        text(
                            "SELECT tgname FROM pg_trigger "
                            "WHERE tgrelid = to_regclass('public.audit_logs') AND NOT tgisinternal"
                        )
                    )
                ]
                policies = [
                    row[0]
                    for row in connection.execute(
                        text("SELECT policyname FROM pg_policies WHERE schemaname = 'public'")
                    )
                ]
                return functions, triggers, policies
        finally:
            engine.dispose()

    with fresh_database(services.admin_url, MIGRATION_DATABASE) as url:
        assert run_alembic(["upgrade", "head"], url).returncode == 0
        functions, triggers, policies = protection_objects(url)
        assert functions == [
            "audit_logs_guard",
            "audit_retention_purge",
            "membership_organization_id",
            "retention_organization_ids",
            "stale_scan_candidates",
            "start_due_monitor",
        ]
        assert triggers == ["trg_audit_append_only", "trg_audit_no_truncate"]
        assert len(policies) == 18

        result = run_alembic(["downgrade", "base"], url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert protection_objects(url) == ([], [], [])


def test_second_migration_adds_and_removes_only_the_membership_lookup_policy(services: Services) -> None:
    def membership_policies(url: str) -> list[str]:
        engine = create_engine(url)
        try:
            with engine.connect() as connection:
                return [
                    row[0]
                    for row in connection.execute(
                        text(
                            "SELECT policyname FROM pg_policies "
                            "WHERE tablename = 'organization_members' ORDER BY policyname"
                        )
                    )
                ]
        finally:
            engine.dispose()

    first = (MODEL_TABLES - {"asset_monitors", "ai_analyses"}) | {"alembic_version"}  # added by 0005 and 0006
    with fresh_database(services.admin_url, MIGRATION_DATABASE) as url:
        assert run_alembic(["upgrade", "0001_initial_schema"], url).returncode == 0
        assert membership_policies(url) == ["tenant_isolation"]
        assert public_tables(url) == first

        assert run_alembic(["upgrade", "head"], url).returncode == 0
        assert membership_policies(url) == ["membership_self_lookup", "tenant_isolation"]
        assert public_tables(url) == MODEL_TABLES | {"alembic_version"}

        assert run_alembic(["downgrade", "0001_initial_schema"], url).returncode == 0
        assert membership_policies(url) == ["tenant_isolation"]
        assert public_tables(url) == first


def test_the_application_role_has_no_right_on_the_version_table(services: Services) -> None:
    def rights(url: str) -> list[bool]:
        engine = create_engine(url)
        try:
            with engine.connect() as connection:
                return [
                    bool(
                        connection.scalar(
                            text("SELECT has_table_privilege('cybershield_app', 'alembic_version', :right)"),
                            {"right": right},
                        )
                    )
                    for right in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")
                ]
        finally:
            engine.dispose()

    with fresh_database(services.admin_url, MIGRATION_DATABASE) as url:
        assert run_alembic(["upgrade", "head"], url).returncode == 0
        assert rights(url) == [False] * 5
        assert run_alembic(["downgrade", "0006_ai_analyses"], url).returncode == 0
        assert rights(url) == [True, True, True, True, False]


def test_the_fourth_migration_grants_the_worker_read_and_update_on_reports_only(services: Services) -> None:
    """WP9: the report task updates the row the API created; it never creates or deletes one."""

    def worker_privileges(url: str) -> set[str]:
        engine = create_engine(url)
        try:
            with engine.connect() as connection:
                return {
                    row[0]
                    for row in connection.execute(
                        text(
                            "SELECT privilege_type FROM information_schema.role_table_grants "
                            "WHERE grantee = 'cybershield_worker' AND table_name = 'reports'"
                        )
                    )
                }
        finally:
            engine.dispose()

    with fresh_database(services.admin_url, MIGRATION_DATABASE) as url:
        assert run_alembic(["upgrade", "0003_worker_and_scan_lifecycle"], url).returncode == 0
        assert worker_privileges(url) == set()

        assert run_alembic(["upgrade", "head"], url).returncode == 0
        assert worker_privileges(url) == {"SELECT", "UPDATE"}

        assert run_alembic(["downgrade", "0003_worker_and_scan_lifecycle"], url).returncode == 0
        assert worker_privileges(url) == set()


def test_the_fourth_migration_refuses_to_run_without_the_worker_role(services: Services) -> None:
    with fresh_database(services.admin_url, GUARD_DATABASE) as url:
        rename_role(services.admin_url, "cybershield_worker", "cybershield_worker_hidden")
        try:
            result = run_alembic(["upgrade", "head"], url)
        finally:
            rename_role(services.admin_url, "cybershield_worker_hidden", "cybershield_worker")
        output = result.stdout + result.stderr
        assert result.returncode != 0
        assert "required database role cybershield_worker is missing" in output
        assert "python -m app.cli db bootstrap" in output


def test_migration_refuses_to_run_when_a_required_role_is_missing(services: Services) -> None:
    with fresh_database(services.admin_url, GUARD_DATABASE) as url:
        rename_role(services.admin_url, "audit_retention", "audit_retention_hidden")
        try:
            result = run_alembic(["upgrade", "head"], url)
        finally:
            rename_role(services.admin_url, "audit_retention_hidden", "audit_retention")
        output = result.stdout + result.stderr
        assert result.returncode != 0
        assert "required database roles are missing" in output
        assert "python -m app.cli db bootstrap" in output


def test_roles_are_never_superusers_and_cannot_bypass_rls(admin_engine: Engine) -> None:
    with admin_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolcanlogin "
                "FROM pg_roles WHERE rolname IN ('cybershield_app', 'audit_purger', 'audit_retention')"
            )
        )
        roles = {row[0]: row[1:] for row in rows}
    assert set(roles) == {"cybershield_app", "audit_purger", "audit_retention"}
    for name, attributes in roles.items():
        assert attributes[:4] == (False, False, False, False), name
    assert roles["cybershield_app"][4] is True
    assert roles["audit_retention"][4] is True
    assert roles["audit_purger"][4] is False  # the purge identity cannot log in
