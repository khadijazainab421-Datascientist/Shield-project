"""Let the worker read and update report rows (WP9).

The report task generates the PDF in the worker and writes the outcome to the
`reports` row the API created: status, size, checksum, storage key, and the
timestamps. Migration 0003 granted the worker role nothing on `reports`,
because no worker code touched that table then. This migration adds exactly
what the task needs and nothing else:

* `SELECT, UPDATE` on `reports`. The API still creates every report row, so the
  worker is granted no `INSERT`; the worker never removes a report or a file,
  so it is granted no `DELETE`.

Row-level security is unchanged. The `tenant_isolation` policy on `reports`
applies to the worker role exactly as it does to the application role, so a
worker transaction still sees one organization only.

The role is a cluster-level object created by `app.cli db bootstrap`; this
migration refuses to run when it is missing.

Revision ID: 0004_report_worker_grants
Revises: 0003_worker_and_scan_lifecycle
Create Date: 2026-12-10
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0004_report_worker_grants"
down_revision: str | None = "0003_worker_and_scan_lifecycle"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

WORKER_ROLE = "cybershield_worker"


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
    op.execute(f"GRANT SELECT, UPDATE ON reports TO {WORKER_ROLE}")


def downgrade() -> None:
    op.execute(f"REVOKE SELECT, UPDATE ON reports FROM {WORKER_ROLE}")
