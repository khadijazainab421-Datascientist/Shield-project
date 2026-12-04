"""Feasibility spike: can pgserver back the real SQLAlchemy and Alembic requirements?

Starts a throwaway PostgreSQL instance with pgserver, exercises the schema features
the Phase 1 design depends on, and removes everything afterwards.

Run:  python test_postgres.py [--keep]
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import uuid
from pathlib import Path

from feas_common import check, finish, start_postgres, stop_postgres, workdir
from sqlalchemy import create_engine, func, insert, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, IntegrityError
from test_models import assets, audit_logs, findings, metadata, organizations, scan_scope, scans

HERE = Path(__file__).resolve().parent

ALEMBIC_ENV = '''
import os
import sys

sys.path.insert(0, os.environ["FEAS_MODELS_DIR"])
from alembic import context
from sqlalchemy import engine_from_config, pool
from test_models import metadata

config = context.config
# The URL arrives through the environment with %% escaping. A URL that contains
# percent-encoded characters (a Unix-socket URL does) cannot be written into
# alembic.ini, because configparser treats % as interpolation.
config.set_main_option("sqlalchemy.url", os.environ["FEAS_DB_URL"].replace("%", "%%"))
target_metadata = metadata


def run_migrations_online():
    connectable = engine_from_config(
        config.get_section(config.config_ini_section),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()
'''


def run_checks(work: Path, uri: str, server):
    admin_url = make_url(uri.replace("postgresql://", "postgresql+psycopg://", 1))

    # ---- connectivity -------------------------------------------------------
    admin_engine = create_engine(admin_url, pool_pre_ping=True, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        version = conn.execute(text("select version()")).scalar_one()
    check("connect with SQLAlchemy 2 + psycopg3", "PostgreSQL 16" in version, version.split(" on ")[0])
    with admin_engine.connect() as conn:
        conn.execute(text("DROP DATABASE IF EXISTS cs_feas"))
        conn.execute(text("CREATE DATABASE cs_feas"))
    db_url = admin_url.set(database="cs_feas")
    engine = create_engine(db_url, pool_size=5, max_overflow=5, pool_pre_ping=True)

    # ---- DDL: UUID, JSONB, partial unique index, composite FK, CHECK ---------
    metadata.create_all(engine)
    with engine.connect() as conn:
        kinds = dict(
            conn.execute(
                text(
                    "select table_name, data_type from information_schema.columns "
                    "where table_schema='public' and column_name in ('id','evidence','meta')"
                )
            ).all()
        )
    check(
        "UUID + JSONB columns created",
        kinds.get("findings") == "jsonb" and kinds.get("assets") == "uuid",
        str(kinds),
    )

    # ---- data and cross-tenant integrity ------------------------------------
    org_a, org_b = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(insert(organizations).values(id=org_a, name="Org A"))
        conn.execute(insert(organizations).values(id=org_b, name="Org B"))
        asset_a = conn.execute(
            insert(assets).values(organization_id=org_a, host="example.com")
        ).inserted_primary_key[0]
        asset_b = conn.execute(
            insert(assets).values(organization_id=org_b, host="example.com")
        ).inserted_primary_key[0]
        conn.execute(
            insert(findings).values(
                organization_id=org_a,
                asset_id=asset_a,
                severity="high",
                evidence={"header": "strict-transport-security", "present": False},
            )
        )
        conn.execute(
            insert(findings).values(
                organization_id=org_b,
                asset_id=asset_b,
                severity="info",
                evidence={"note": "none"},
            )
        )
    check("same host allowed in two organizations (per-organization uniqueness)", True)
    try:
        with engine.begin() as conn:
            conn.execute(
                insert(findings).values(
                    organization_id=org_b, asset_id=asset_a, severity="low", evidence={}
                )
            )
        check("composite FK blocks cross-tenant finding", False, "insert unexpectedly succeeded")
    except IntegrityError as exc:
        check("composite FK blocks cross-tenant finding", True, type(exc.orig).__name__)
    try:
        with engine.begin() as conn:
            conn.execute(
                insert(findings).values(
                    organization_id=org_a, asset_id=asset_a, severity="urgent", evidence={}
                )
            )
        check("CHECK constraint rejects invalid severity", False)
    except IntegrityError as exc:
        check("CHECK constraint rejects invalid severity", True, type(exc.orig).__name__)

    with engine.begin() as conn:
        conn.execute(insert(assets).values(organization_id=org_a, host="dup.example"))
    try:
        with engine.begin() as conn:
            conn.execute(insert(assets).values(organization_id=org_a, host="dup.example"))
        check("partial unique index blocks duplicate active host", False)
    except IntegrityError as exc:
        check("partial unique index blocks duplicate active host", True, type(exc.orig).__name__)
    try:
        with engine.begin() as conn:
            conn.execute(
                insert(assets).values(
                    organization_id=org_a, host="dup.example", deleted_at=func.now()
                )
            )
        check("partial unique index allows soft-deleted duplicate", True)
    except IntegrityError as exc:
        check("partial unique index allows soft-deleted duplicate", False, type(exc.orig).__name__)

    # ---- approved scope: composite FKs keep other tenants' assets out --------
    with engine.begin() as conn:
        asset_a2 = conn.execute(
            insert(assets).values(organization_id=org_a, host="www.example.com")
        ).inserted_primary_key[0]
        scan_a = conn.execute(
            insert(scans).values(organization_id=org_a, asset_id=asset_a, status="queued")
        ).inserted_primary_key[0]
        scan_b = conn.execute(
            insert(scans).values(organization_id=org_b, asset_id=asset_b, status="queued")
        ).inserted_primary_key[0]

    scope_result: dict[str, str] = {}

    def add_to_scope(name: str, scan_id, organization_id, asset_id, role: str, hostname: str) -> None:
        try:
            with engine.begin() as conn:
                conn.execute(
                    insert(scan_scope).values(
                        scan_id=scan_id,
                        organization_id=organization_id,
                        asset_id=asset_id,
                        role=role,
                        hostname=hostname,
                    )
                )
            scope_result[name] = "accepted"
        except IntegrityError as exc:
            scope_result[name] = type(exc.orig).__name__

    add_to_scope("own_primary", scan_a, org_a, asset_a, "primary", "example.com")
    add_to_scope("own_additional", scan_a, org_a, asset_a2, "additional", "www.example.com")
    add_to_scope("foreign_asset", scan_a, org_a, asset_b, "additional", "example.com")
    add_to_scope("foreign_scan", scan_b, org_b, asset_a, "additional", "example.com")
    add_to_scope("mismatched_org", scan_a, org_b, asset_b, "additional", "example.com")
    add_to_scope("duplicate", scan_a, org_a, asset_a, "additional", "example.com")
    with engine.connect() as conn:
        in_scope = {
            (str(row[0]), str(row[1]))
            for row in conn.execute(
                select(scan_scope.c.asset_id, scan_scope.c.organization_id).where(
                    scan_scope.c.scan_id == scan_a
                )
            ).all()
        }
    check(
        "scan_scope composite FKs keep another organization's assets out of a scan scope",
        scope_result["own_primary"] == "accepted"
        and scope_result["own_additional"] == "accepted"
        and all(
            scope_result[name] == "ForeignKeyViolation"
            for name in ("foreign_asset", "foreign_scan", "mismatched_org")
        )
        and scope_result["duplicate"] not in ("accepted", "")
        and in_scope == {(str(asset_a), str(org_a)), (str(asset_a2), str(org_a))},
        f"foreign_asset={scope_result['foreign_asset']} foreign_scan={scope_result['foreign_scan']} "
        f"mismatched_org={scope_result['mismatched_org']} duplicate={scope_result['duplicate']} "
        f"rows_in_scope={len(in_scope)}",
    )

    # ---- transactions, JSONB, pool ------------------------------------------
    with engine.connect() as conn:
        before = conn.execute(select(func.count()).select_from(organizations)).scalar_one()
    try:
        with engine.begin() as conn:
            conn.execute(insert(organizations).values(name="rolled back"))
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    with engine.connect() as conn:
        after = conn.execute(select(func.count()).select_from(organizations)).scalar_one()
    check("transaction rollback", before == after, f"{before} -> {after}")

    with engine.connect() as conn:
        rows = conn.execute(
            select(func.count())
            .select_from(findings)
            .where(findings.c.evidence["present"].as_boolean() == False)  # noqa: E712
        ).scalar_one()
    check("JSONB path query", rows == 1, f"rows={rows}")

    errors: list[str] = []

    def writer(index: int) -> None:
        try:
            with engine.begin() as conn:
                conn.execute(insert(organizations).values(name=f"pool-{index}"))
        except Exception as exc:  # pragma: no cover - reported through the check
            errors.append(repr(exc))

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    with engine.connect() as conn:
        rows = conn.execute(
            select(func.count())
            .select_from(organizations)
            .where(organizations.c.name.like("pool-%"))
        ).scalar_one()
    check("12 concurrent writers through the pool", not errors and rows == 12, f"rows={rows}")

    # ---- row-level security with a non-superuser role -----------------------
    # Local socket connections use trust authentication, so the role needs no password.
    with admin_engine.connect() as conn:
        conn.execute(text("CREATE ROLE app_user LOGIN"))
    with engine.begin() as conn:
        conn.execute(text("GRANT USAGE ON SCHEMA public TO app_user"))
        conn.execute(text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_user"))
        conn.execute(text("ALTER TABLE findings ENABLE ROW LEVEL SECURITY"))
        conn.execute(text("ALTER TABLE findings FORCE ROW LEVEL SECURITY"))
        conn.execute(
            text(
                """
                CREATE POLICY tenant_isolation ON findings
                USING (organization_id = nullif(current_setting('app.current_org_id', true), '')::uuid)
                WITH CHECK (organization_id = nullif(current_setting('app.current_org_id', true), '')::uuid)
                """
            )
        )
    app_engine = create_engine(db_url.set(username="app_user"), pool_pre_ping=True)
    try:
        with app_engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.current_org_id', :o, true)"), {"o": str(org_a)})
            rows = conn.execute(select(func.count()).select_from(findings)).scalar_one()
        check("RLS: tenant A sees only its own findings", rows == 1, f"rows={rows}")
        with app_engine.begin() as conn:
            conn.execute(text("SELECT set_config('app.current_org_id', :o, true)"), {"o": str(org_b)})
            rows = conn.execute(select(func.count()).select_from(findings)).scalar_one()
        check("RLS: tenant B sees only its own findings", rows == 1, f"rows={rows}")
        try:
            with app_engine.begin() as conn:
                conn.execute(text("SELECT set_config('app.current_org_id', :o, true)"), {"o": str(org_a)})
                conn.execute(
                    insert(findings).values(
                        organization_id=org_b, asset_id=asset_b, severity="low", evidence={}
                    )
                )
            check("RLS: WITH CHECK blocks writing another tenant's row", False)
        except DBAPIError as exc:
            check("RLS: WITH CHECK blocks writing another tenant's row", True, type(exc.orig).__name__)
        with app_engine.begin() as conn:
            rows = conn.execute(select(func.count()).select_from(findings)).scalar_one()
        check("RLS: no tenant set means no rows", rows == 0, f"rows={rows}")
        with engine.connect() as conn:
            rows = conn.execute(select(func.count()).select_from(findings)).scalar_one()
        check(
            "table owner bypasses RLS (expected; production must use a non-superuser role)",
            rows == 2,
            f"rows={rows}",
        )
    except Exception as exc:
        check("RLS tests ran", False, repr(exc)[:200])

    # ---- append-only audit log and the authorized retention purge ------------
    # The application role may add audit rows but never change or remove them.
    # The retention purge is authorized by a dedicated role, not by a session
    # variable: audit_purger (NOLOGIN) owns a SECURITY DEFINER function, and only
    # audit_retention (LOGIN) may execute it. The trigger checks current_user and
    # the retention policy, so a session variable cannot unlock a DELETE.
    with engine.begin() as conn:
        conn.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
        conn.execute(text("CREATE ROLE audit_purger NOLOGIN"))
        conn.execute(text("CREATE ROLE audit_retention LOGIN"))
        conn.execute(text("GRANT USAGE ON SCHEMA public TO audit_purger, audit_retention"))
        conn.execute(text("CREATE TABLE retention_policy (audit_months integer NOT NULL)"))
        conn.execute(text("INSERT INTO retention_policy VALUES (24)"))
        conn.execute(text("GRANT SELECT ON retention_policy TO app_user, audit_purger"))
        conn.execute(text("REVOKE UPDATE, DELETE ON audit_logs FROM app_user"))
        conn.execute(text("GRANT SELECT, INSERT, DELETE ON audit_logs TO audit_purger"))
        conn.execute(
            text(
                """
                CREATE OR REPLACE FUNCTION audit_logs_guard() RETURNS trigger AS $$
                DECLARE
                    months integer;
                    cutoff timestamptz;
                BEGIN
                    IF TG_OP = 'UPDATE' THEN
                        RAISE EXCEPTION 'audit_logs is append-only: UPDATE is not allowed';
                    END IF;
                    IF TG_OP = 'TRUNCATE' THEN
                        RAISE EXCEPTION 'audit_logs is append-only: TRUNCATE is not allowed';
                    END IF;
                    IF current_user <> 'audit_purger' THEN
                        RAISE EXCEPTION 'audit_logs is append-only: DELETE is not allowed';
                    END IF;
                    SELECT audit_months INTO months FROM public.retention_policy LIMIT 1;
                    IF months IS NULL THEN
                        RAISE EXCEPTION 'retention policy is not configured';
                    END IF;
                    cutoff := now() - make_interval(months => months);
                    IF OLD.created_at >= cutoff THEN
                        RAISE EXCEPTION 'audit_logs retention purge cannot delete a row newer than the cutoff';
                    END IF;
                    RETURN OLD;
                END;
                $$ LANGUAGE plpgsql;
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TRIGGER trg_audit_append_only BEFORE UPDATE OR DELETE ON audit_logs
                FOR EACH ROW EXECUTE FUNCTION audit_logs_guard();
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TRIGGER trg_audit_no_truncate BEFORE TRUNCATE ON audit_logs
                FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_guard();
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE FUNCTION audit_retention_purge(batch_limit integer DEFAULT 10000)
                RETURNS integer
                LANGUAGE plpgsql
                SECURITY DEFINER
                SET search_path = public, pg_temp
                AS $$
                DECLARE
                    months integer;
                    cutoff timestamptz;
                    removed integer;
                BEGIN
                    SELECT audit_months INTO months FROM public.retention_policy LIMIT 1;
                    IF months IS NULL THEN
                        RAISE EXCEPTION 'retention policy is not configured';
                    END IF;
                    IF batch_limit IS NULL OR batch_limit < 1 OR batch_limit > 100000 THEN
                        RAISE EXCEPTION 'batch_limit must be between 1 and 100000';
                    END IF;
                    cutoff := now() - make_interval(months => months);
                    WITH purged AS (
                        DELETE FROM public.audit_logs
                        WHERE id IN (
                            SELECT id FROM public.audit_logs
                            WHERE created_at < cutoff
                            ORDER BY created_at
                            LIMIT batch_limit
                        )
                        RETURNING id
                    )
                    SELECT count(*) INTO removed FROM purged;
                    INSERT INTO public.audit_logs (organization_id, action, meta, created_at)
                    VALUES (
                        NULL,
                        'audit.retention_purge',
                        jsonb_build_object(
                            'cutoff', cutoff,
                            'retention_months', months,
                            'rows_removed', removed,
                            'batch_limit', batch_limit
                        ),
                        now()
                    );
                    RETURN removed;
                END;
                $$;
                """
            )
        )
        conn.execute(text("ALTER FUNCTION audit_retention_purge(integer) OWNER TO audit_purger"))
        conn.execute(text("REVOKE ALL ON FUNCTION audit_retention_purge(integer) FROM PUBLIC"))
        conn.execute(text("GRANT EXECUTE ON FUNCTION audit_retention_purge(integer) TO audit_retention"))
        conn.execute(
            insert(audit_logs).values(organization_id=org_a, action="login", meta={"ip": "203.0.113.5"})
        )
    try:
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_logs"))
        check("append-only trigger blocks DELETE", False)
    except DBAPIError as exc:
        check("append-only trigger blocks DELETE", True, type(exc.orig).__name__)

    with engine.begin() as conn:
        conn.execute(
            insert(audit_logs).values(
                organization_id=org_a,
                action="purge-old",
                meta={"note": "older than the retention period"},
                created_at=text("now() - interval '30 months'"),
            )
        )
        conn.execute(
            insert(audit_logs).values(
                organization_id=org_a,
                action="purge-recent",
                meta={"note": "inside the retention period"},
            )
        )

    def refused_by(target, statements: list[str]) -> tuple[str, str]:
        """Run the statements in one transaction; return (error name, message) if refused."""
        try:
            with target.begin() as conn:
                for statement in statements:
                    conn.execute(text(statement))
        except DBAPIError as exc:
            return type(exc.orig).__name__, str(exc.orig).splitlines()[0]
        return "ALLOWED", ""

    # ---- the retention process: only rows older than the cutoff --------------
    retention_engine = create_engine(db_url.set(username="audit_retention"), pool_pre_ping=True)
    # The purge identity itself still cannot remove a row inside the retention
    # period: the trigger applies the cutoff independently of the function.
    newer_as_purger = refused_by(
        engine,
        [
            "SET LOCAL ROLE audit_purger",
            "DELETE FROM audit_logs WHERE action = 'purge-recent'",
        ],
    )
    with retention_engine.begin() as conn:
        removed = conn.execute(text("SELECT audit_retention_purge(10000)")).scalar_one()
    with engine.connect() as conn:
        remaining = sorted(row[0] for row in conn.execute(text("SELECT action FROM audit_logs")).all())
    check(
        "retention purge deletes only rows older than the policy cutoff",
        removed == 1
        and remaining == ["audit.retention_purge", "login", "purge-recent"]
        and newer_as_purger[0] == "RaiseException"
        and "newer than the cutoff" in newer_as_purger[1],
        f"removed={removed} remaining={','.join(remaining)} newer_row_as_purger={newer_as_purger[0]}",
    )

    # ---- the purge is audited in the same transaction ------------------------
    with engine.begin() as conn:
        conn.execute(
            insert(audit_logs).values(
                organization_id=org_a,
                action="purge-old-2",
                meta={"note": "used for the rollback check"},
                created_at=text("now() - interval '30 months'"),
            )
        )
    try:
        with retention_engine.begin() as conn:
            conn.execute(text("SELECT audit_retention_purge(10000)"))
            raise RuntimeError("roll the purge back")
    except RuntimeError:
        pass
    with engine.connect() as conn:
        after_rollback = sorted(row[0] for row in conn.execute(text("SELECT action FROM audit_logs")).all())
        purge_records = conn.execute(
            text("SELECT count(*) FROM audit_logs WHERE action = 'audit.retention_purge'")
        ).scalar_one()
        purge_meta = conn.execute(
            text("SELECT meta FROM audit_logs WHERE action = 'audit.retention_purge'")
        ).scalar_one()
    check(
        "retention purge is audited in the same transaction",
        purge_records == 1
        and after_rollback == ["audit.retention_purge", "login", "purge-old-2", "purge-recent"]
        and purge_meta.get("rows_removed") == 1
        and purge_meta.get("retention_months") == 24
        and "cutoff" in purge_meta,
        f"records={purge_records} rows_removed={purge_meta.get('rows_removed')} "
        f"retention_months={purge_meta.get('retention_months')} after_rollback={','.join(after_rollback)}",
    )

    # ---- negative test: the application role cannot bypass any of it ---------
    with engine.connect() as conn:
        rows_before = conn.execute(text("SELECT count(*) FROM audit_logs")).scalar_one()
    attempts = {
        "update": refused_by(app_engine, ["UPDATE audit_logs SET action = 'tampered' WHERE action = 'login'"]),
        "delete": refused_by(app_engine, ["DELETE FROM audit_logs WHERE action = 'login'"]),
        "truncate": refused_by(app_engine, ["TRUNCATE audit_logs"]),
        "legacy_guc": refused_by(
            app_engine,
            [
                "SELECT set_config('app.audit_purge_cutoff', (now() - interval '24 months')::text, true)",
                "DELETE FROM audit_logs WHERE action = 'login'",
            ],
        ),
        "call_purge": refused_by(app_engine, ["SELECT audit_retention_purge(10000)"]),
        "set_role_purger": refused_by(app_engine, ["SET ROLE audit_purger"]),
        "set_role_retention": refused_by(app_engine, ["SET ROLE audit_retention"]),
        "set_session_authorization": refused_by(
            app_engine, ["SET SESSION AUTHORIZATION audit_purger"]
        ),
        "disable_trigger": refused_by(
            app_engine, ["ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_append_only"]
        ),
        "change_policy": refused_by(app_engine, ["UPDATE retention_policy SET audit_months = 0"]),
    }
    denied_by_privilege = tuple(attempts)
    # Defense in depth: even if DELETE or TRUNCATE were granted by mistake, and even
    # with the superseded session variable set, the triggers refuse.
    with engine.begin() as conn:
        conn.execute(text("GRANT DELETE, TRUNCATE ON audit_logs TO app_user"))
    legacy_cutoff = "SELECT set_config('app.audit_purge_cutoff', (now() - interval '24 months')::text, true)"
    attempts["delete_newer_with_privilege_and_guc"] = refused_by(
        app_engine, [legacy_cutoff, "DELETE FROM audit_logs WHERE action = 'login'"]
    )
    attempts["delete_older_with_privilege_and_guc"] = refused_by(
        app_engine, [legacy_cutoff, "DELETE FROM audit_logs WHERE action = 'purge-old-2'"]
    )
    attempts["truncate_with_privilege"] = refused_by(app_engine, ["TRUNCATE audit_logs"])
    with engine.begin() as conn:
        conn.execute(text("REVOKE DELETE, TRUNCATE ON audit_logs FROM app_user"))
    with engine.connect() as conn:
        rows_after = conn.execute(text("SELECT count(*) FROM audit_logs")).scalar_one()
    check(
        "application role cannot bypass the append-only audit log or run the retention purge",
        all(attempts[name][0] == "InsufficientPrivilege" for name in denied_by_privilege)
        and all(
            attempts[name][0] == "RaiseException" and "DELETE is not allowed" in attempts[name][1]
            for name in ("delete_newer_with_privilege_and_guc", "delete_older_with_privilege_and_guc")
        )
        and attempts["truncate_with_privilege"][0] == "RaiseException"
        and "TRUNCATE is not allowed" in attempts["truncate_with_privilege"][1]
        and rows_before == rows_after,
        " ".join(f"{name}={result[0]}" for name, result in attempts.items())
        + f" rows={rows_before}->{rows_after}",
    )

    # ---- Alembic: autogenerate, upgrade, check, downgrade -------------------
    alembic_dir = work / "alembic_test"
    shutil.rmtree(alembic_dir, ignore_errors=True)
    ini = work / "alembic.ini"
    ini.unlink(missing_ok=True)
    subprocess.run(
        [sys.executable, "-m", "alembic", "init", "-t", "generic", "alembic_test"],
        cwd=work,
        check=True,
        capture_output=True,
    )
    ini.write_text(
        "\n".join(
            f"script_location = {alembic_dir}" if line.startswith("script_location") else line
            for line in ini.read_text().splitlines()
        )
        + "\n"
    )
    (alembic_dir / "env.py").write_text(ALEMBIC_ENV)
    with admin_engine.connect() as conn:
        conn.execute(text("DROP DATABASE IF EXISTS cs_alembic"))
        conn.execute(text("CREATE DATABASE cs_alembic"))
    alembic_url = db_url.set(database="cs_alembic")

    def alembic(*args: str) -> tuple[int, str]:
        env = dict(
            os.environ,
            FEAS_DB_URL=alembic_url.render_as_string(hide_password=False),
            FEAS_MODELS_DIR=str(HERE),
            PYTHONPATH=str(HERE),
        )
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ini), *args],
            cwd=work,
            capture_output=True,
            text=True,
            env=env,
        )
        return result.returncode, result.stdout + result.stderr

    def last_line(output: str) -> str:
        return output.strip().splitlines()[-1][:120] if output.strip() else ""

    code, out = alembic("revision", "--autogenerate", "-m", "init")
    check("alembic revision --autogenerate", code == 0, last_line(out))
    code, out = alembic("upgrade", "head")
    check("alembic upgrade head", code == 0, last_line(out))
    alembic_engine = create_engine(alembic_url)
    with alembic_engine.connect() as conn:
        tables = sorted(
            row[0]
            for row in conn.execute(text("select tablename from pg_tables where schemaname='public'")).all()
        )
    check(
        "migration created the tables",
        set(tables) >= {"organizations", "assets", "findings", "audit_logs", "alembic_version"},
        ",".join(tables),
    )
    code, out = alembic("check")
    check("alembic check reports no pending changes", code == 0, last_line(out))
    code, out = alembic("downgrade", "base")
    check("alembic downgrade base", code == 0, last_line(out))
    with alembic_engine.connect() as conn:
        tables = sorted(
            row[0]
            for row in conn.execute(text("select tablename from pg_tables where schemaname='public'")).all()
        )
    check("downgrade removed the tables", set(tables) <= {"alembic_version"}, ",".join(tables))

    # ---- worker-relevant SQL ------------------------------------------------
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE IF NOT EXISTS job_probe (id int primary key, state text)"))
        conn.execute(
            text(
                "INSERT INTO job_probe VALUES (1,'queued'),(2,'queued') "
                "ON CONFLICT (id) DO UPDATE SET state='queued'"
            )
        )
        claimed = conn.execute(
            text("SELECT id FROM job_probe WHERE state='queued' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1")
        ).scalar_one()
        locked = conn.execute(text("SELECT pg_try_advisory_lock(424242)")).scalar_one()
        conn.execute(text("SELECT pg_advisory_unlock(424242)"))
    check("FOR UPDATE SKIP LOCKED (job claiming)", claimed in (1, 2), f"claimed={claimed}")
    check("advisory lock", locked is True)
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO job_probe VALUES (1,'done') ON CONFLICT (id) DO UPDATE SET state=excluded.state")
        )
        state = conn.execute(text("SELECT state FROM job_probe WHERE id=1")).scalar_one()
    check("INSERT ... ON CONFLICT (upsert)", state == "done", str(state))
    with engine.connect() as conn:
        available = sorted(
            row[0] for row in conn.execute(text("select name from pg_available_extensions")).all()
        )
        has_uuid = conn.execute(text("select gen_random_uuid() is not null")).scalar_one()
    print("INFO  available extensions:", available)
    check("gen_random_uuid() built in (no pgcrypto needed)", has_uuid is True)

    # ---- restart persistence ------------------------------------------------
    with engine.begin() as conn:
        conn.execute(insert(organizations).values(name="persist-marker"))
    stop_postgres(server)
    _, uri_again, server = start_postgres(work)
    engine2 = create_engine(
        make_url(uri_again.replace("postgresql://", "postgresql+psycopg://", 1)).set(database="cs_feas")
    )
    with engine2.connect() as conn:
        rows = conn.execute(
            select(func.count()).select_from(organizations).where(organizations.c.name == "persist-marker")
        ).scalar_one()
    check("data survives server restart", rows == 1, f"rows={rows}")
    with engine2.connect() as conn:
        encoding = conn.execute(text("show server_encoding")).scalar_one()
        timezone = conn.execute(text("show timezone")).scalar_one()
    check("server encoding/timezone", encoding == "UTF8", f"{encoding}, {timezone}")
    return server


def main() -> int:
    with workdir("cybershield-feas-pg-") as work:
        _, uri, server = start_postgres(work)
        try:
            server = run_checks(work, uri, server)
        finally:
            stop_postgres(server)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
