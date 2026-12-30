"""Analyses of the AI security analyst.

The API creates the row and the worker stores the outcome on it, so the worker
role may read and update it but not insert or delete, as with `reports`
(migration 0004).

Revision ID: 0006_ai_analyses
Revises: 0005_asset_monitors
Create Date: 2026-12-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_ai_analyses"
down_revision: str | None = "0005_asset_monitors"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cybershield_app"
WORKER_ROLE = "cybershield_worker"


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True)
    op.create_table(
        "ai_analyses",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=20), server_default=sa.text("'queued'"), nullable=False),
        sa.Column("error", sa.String(length=60), nullable=True),
        sa.Column("result", postgresql.JSONB(), nullable=True),
        sa.Column("model", sa.String(length=100), nullable=True),
        sa.Column("input_tokens", sa.Integer(), nullable=True),
        sa.Column("output_tokens", sa.Integer(), nullable=True),
        sa.Column("completed_at", timestamp, nullable=True),
        sa.Column("created_at", timestamp, server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", timestamp, server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("status IN ('queued', 'running', 'ready', 'failed')", name=op.f("ck_ai_analyses_status")),
        sa.ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            name="fk_ai_analyses_scan_id_scans",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_ai_analyses_asset_id_assets",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_ai_analyses_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            name=op.f("fk_ai_analyses_requested_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_analyses")),
    )
    op.create_index("ix_ai_analyses_organization_created", "ai_analyses", ["organization_id", "created_at"])
    op.create_index("ix_ai_analyses_scan_id", "ai_analyses", ["scan_id"])

    tenant_column = "organization_id = nullif(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(
        f"""
        ALTER TABLE ai_analyses ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation ON ai_analyses
            USING ({tenant_column})
            WITH CHECK ({tenant_column});
        """
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ai_analyses TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, UPDATE ON ai_analyses TO {WORKER_ROLE}")


def downgrade() -> None:
    op.drop_table("ai_analyses")
