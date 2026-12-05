"""The assessment worker role and the scan lifecycle columns (WP5-B).

Three changes:

1. `scans.cancel_requested_at` — a durable cancellation request for a running
   scan. The worker checks it between check groups, so the request survives a
   worker or broker restart (a queued message would not).
2. `scans.heartbeat_at` — the last time the worker holding a running scan was
   known to be alive. The periodic reconciliation fails a running scan whose
   heartbeat is too old. The index on `(status, heartbeat_at)` keeps that sweep
   cheap.
3. `scan_scope.released_at` plus a partial unique index on
   `(organization_id, hostname) WHERE released_at IS NULL` — at most one queued
   or running scan may hold a hostname in an organization. The database itself
   refuses a second active scan whose scope overlaps, whatever the application
   races look like.
4. `cybershield_worker` — the restricted role the Celery worker connects as —
   and `stale_scan_candidates`, the identifier-only lookup the periodic
   reconciliation uses to find a lost scan in any organization.

The worker role is deliberately small:

* `SELECT` on `organizations`, `assets`, and `scan_scope` (the approved
  allow-list, the assets it re-verifies before assessing them, and the
  organization slug its audit rows carry);
* `SELECT, INSERT` on `scan_jobs`, `asset_components`, `findings`,
  `finding_events`, `notifications`, and `audit_logs`;
* `SELECT, UPDATE` on `scans`, and `UPDATE` on `scan_jobs`, `findings`,
  `asset_components`, and `scan_scope` (to release the hostnames it holds).

It may never `DELETE` or `TRUNCATE` anything; it may never touch `sessions`,
`organization_members`, `email_tokens`, `asset_verifications`, `reports`, or
`retention_policy`; it may only append to `finding_events` and `audit_logs`; and
it may never `INSERT` into `scan_scope`, so the approved scope can only be
written by the API. It may never read `users` either: no worker statement reads
a user row. A notification is written with the requesting user's id and the
foreign key is checked by the database, so the worker needs no access to email
addresses, password hashes, or any other login datum — and `users` carries no
row-level security, so a grant there would reach every organization. Row-level
security still applies to every table it can reach, so the worker sees one
organization per transaction, exactly like the API.

The role is a cluster-level object created by `app.cli db bootstrap`; this
migration grants privileges and refuses to run when it is missing.

Revision ID: 0003_worker_and_scan_lifecycle
Revises: 0002_membership_self_lookup
Create Date: 2026-12-05
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_worker_and_scan_lifecycle"
down_revision: str | None = "0002_membership_self_lookup"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

WORKER_ROLE = "cybershield_worker"

# Tables the worker may only read. `users` is deliberately absent: the worker
# writes a notification by user id and never reads a user row.
WORKER_READ_ONLY = ("organizations", "assets")
# Tables the worker may read and append to.
WORKER_APPEND_ONLY = ("scan_jobs", "asset_components", "findings", "finding_events", "notifications", "audit_logs")
# Tables the worker may read and update (it never inserts a scan row).
WORKER_READ_UPDATE = ("scans",)
# Tables the worker may update after appending to them.
WORKER_UPDATE_ONLY = ("scan_jobs", "findings", "asset_components")
# The approved scope: the worker may release a hostname, never add one.
WORKER_SCOPE = ("scan_scope",)


def _grant_worker_privileges() -> None:
    op.execute(f"GRANT USAGE ON SCHEMA public TO {WORKER_ROLE}")
    # The worker role must never inherit anything the application role has.
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {WORKER_ROLE}")
    op.execute(f"GRANT SELECT ON {', '.join(WORKER_READ_ONLY)} TO {WORKER_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(WORKER_APPEND_ONLY)} TO {WORKER_ROLE}")
    op.execute(f"GRANT SELECT, UPDATE ON {', '.join(WORKER_READ_UPDATE)} TO {WORKER_ROLE}")
    op.execute(f"GRANT UPDATE ON {', '.join(WORKER_UPDATE_ONLY)} TO {WORKER_ROLE}")
    op.execute(f"GRANT SELECT, UPDATE ON {', '.join(WORKER_SCOPE)} TO {WORKER_ROLE}")
    # The worker may not create objects.
    op.execute(f"REVOKE CREATE ON SCHEMA public FROM {WORKER_ROLE}")


def upgrade() -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{WORKER_ROLE}') THEN
                RAISE EXCEPTION 'required database role {WORKER_ROLE} is missing; '
                    'run "python -m app.cli db bootstrap" as a superuser first';
            END IF;
        END
        $$;
        """
    )

    op.add_column("scans", sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scans", sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_scans_status_heartbeat", "scans", ["status", "heartbeat_at"], unique=False)

    op.add_column("scan_scope", sa.Column("released_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "uq_scan_scope_active_hostname",
        "scan_scope",
        ["organization_id", "hostname"],
        unique=True,
        postgresql_where=sa.text("released_at IS NULL"),
    )

    # ------------------------------------------- stale-scan candidate lookup
    # Row-level security hides every other organization's rows from the worker
    # role, so the periodic reconciliation cannot find a lost scan by itself.
    # This function returns the identifiers of the scans that need attention and
    # nothing else; the worker then re-checks each one inside that
    # organization's own transaction. It is the only cross-tenant read the
    # worker role has.
    op.execute(
        """
        CREATE FUNCTION stale_scan_candidates(p_stale_after_seconds integer)
        RETURNS TABLE (organization_id uuid, scan_id uuid, status text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
            SELECT s.organization_id, s.id, s.status
            FROM public.scans s
            WHERE s.status = 'running'
              AND coalesce(s.heartbeat_at, s.started_at, s.created_at)
                  < now() - make_interval(secs => p_stale_after_seconds)
            UNION ALL
            SELECT s.organization_id, s.id, s.status
            FROM public.scans s
            WHERE s.status = 'queued'
              AND s.created_at < now() - make_interval(secs => p_stale_after_seconds)
            ORDER BY 1, 2
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION stale_scan_candidates(integer) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION stale_scan_candidates(integer) TO {WORKER_ROLE}")

    # Future tables are not granted automatically: a new table stays invisible
    # to the worker until a migration grants it explicitly.
    op.execute(
        f"""
        DO $$
        BEGIN
            EXECUTE format(
                'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
                'REVOKE ALL ON TABLES FROM {WORKER_ROLE}',
                current_user
            );
        END
        $$;
        """
    )
    _grant_worker_privileges()


def downgrade() -> None:
    # The role itself is a cluster-level object and is left in place, like the
    # other roles; only its privileges and the columns are removed.
    op.execute("DROP FUNCTION IF EXISTS stale_scan_candidates(integer)")
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {WORKER_ROLE}")
    op.execute(f"REVOKE ALL ON SCHEMA public FROM {WORKER_ROLE}")
    op.execute(
        f"""
        DO $$
        BEGIN
            EXECUTE format(
                'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
                'REVOKE ALL ON TABLES FROM {WORKER_ROLE}',
                current_user
            );
        END
        $$;
        """
    )
    op.drop_index(
        "uq_scan_scope_active_hostname",
        table_name="scan_scope",
        postgresql_where=sa.text("released_at IS NULL"),
    )
    op.drop_column("scan_scope", "released_at")
    op.drop_index("ix_scans_status_heartbeat", table_name="scans")
    op.drop_column("scans", "heartbeat_at")
    op.drop_column("scans", "cancel_requested_at")
