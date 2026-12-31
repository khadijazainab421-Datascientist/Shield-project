"""Take the version table from the application role, and index the scan of a finding.

Migration 0001 granted the application role read and write on every table in
`public`, and Alembic's own table was one of them. No application code uses it.

The retention command and the AI analyst look findings up by the assessment that
observed them last, and so does the cascade when an assessment is deleted.

Revision ID: 0007_least_privilege_and_index
Revises: 0006_ai_analyses
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0007_least_privilege_and_index"
down_revision: str | None = "0006_ai_analyses"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cybershield_app"


def upgrade() -> None:
    op.execute(f"REVOKE ALL ON alembic_version FROM {APP_ROLE}")
    op.create_index("ix_findings_last_scan_id", "findings", ["last_scan_id"])


def downgrade() -> None:
    op.drop_index("ix_findings_last_scan_id", table_name="findings")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON alembic_version TO {APP_ROLE}")
