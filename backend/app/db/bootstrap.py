"""Create the database roles that the application, the assessment worker, the
purge identity, and the retention command connect as (plan Section 5.3).

This runs once per database, as a superuser, before the first migration. It is
idempotent. The roles are cluster-level objects, so they are created here rather
than in a migration; the migration then grants privileges to them and refuses to
run if any is missing.
"""

from __future__ import annotations

import re

from sqlalchemy import create_engine, text

from app.core.constants import APP_ROLE, PURGER_ROLE, RETENTION_ROLE, WORKER_ROLE

_ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _quote_literal(value: str) -> str:
    if "\x00" in value:
        raise ValueError("password must not contain a NUL character")
    return "'" + value.replace("'", "''") + "'"


def _quote_identifier(name: str) -> str:
    if not _ROLE_NAME.match(name):
        raise ValueError(f"invalid role name: {name!r}")
    return '"' + name + '"'


def bootstrap_roles(
    admin_url: str,
    *,
    app_password: str = "",
    retention_password: str = "",
    worker_password: str = "",
) -> list[str]:
    """Create `cybershield_app`, `audit_purger`, `audit_retention`, and `cybershield_worker` if missing.

    Returns the names of the roles that were created. None of the roles is a
    superuser, and none may bypass row-level security. The worker role is the
    identity the assessment worker connects as; the migration grants it only the
    assessment tables (WP5-B).
    """
    created: list[str] = []
    engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            for name, login, password in (
                (APP_ROLE, True, app_password),
                (PURGER_ROLE, False, ""),
                (RETENTION_ROLE, True, retention_password),
                (WORKER_ROLE, True, worker_password),
            ):
                identifier = _quote_identifier(name)
                exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :name"), {"name": name}).scalar()
                if not exists:
                    conn.execute(
                        text(
                            f"CREATE ROLE {identifier} {'LOGIN' if login else 'NOLOGIN'} "
                            "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                        )
                    )
                    created.append(name)
                if login and password:
                    conn.execute(text(f"ALTER ROLE {identifier} WITH PASSWORD {_quote_literal(password)}"))
    finally:
        engine.dispose()
    return created
