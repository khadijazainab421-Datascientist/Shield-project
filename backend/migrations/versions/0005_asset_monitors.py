"""Schedules of assessments, and the function that starts a due one.

`start_due_monitor` is the only way a scheduled assessment comes into being. It
is `SECURITY DEFINER` because the worker role may neither read another
organization's rows nor insert into `scans` or `scan_scope` (migration 0003),
and that stays so: a worker that is taken over can start the assessments that
members scheduled, when they are due, and nothing else. The function takes no
asset and no hostname from its caller. The scope it writes is the one verified
asset the schedule belongs to.

One call handles one schedule in one transaction. `FOR UPDATE SKIP LOCKED` lets
two sweeps run side by side without starting the same schedule twice. Periods
that were missed while no worker ran are not made up for.

Revision ID: 0005_asset_monitors
Revises: 0004_report_worker_grants
Create Date: 2026-12-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_asset_monitors"
down_revision: str | None = "0004_report_worker_grants"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cybershield_app"
WORKER_ROLE = "cybershield_worker"


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True)
    op.create_table(
        "asset_monitors",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("frequency", sa.String(length=20), nullable=False),
        sa.Column("next_run_at", timestamp, nullable=False),
        sa.Column("last_run_at", timestamp, nullable=True),
        sa.Column("last_outcome", sa.String(length=30), nullable=True),
        sa.Column("created_at", timestamp, server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", timestamp, server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("frequency IN ('daily', 'weekly', 'monthly')", name=op.f("ck_asset_monitors_frequency")),
        sa.CheckConstraint(
            "last_outcome IS NULL OR last_outcome IN ('queued', 'already_active', 'asset_not_verified')",
            name=op.f("ck_asset_monitors_last_outcome"),
        ),
        sa.ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_asset_monitors_asset_id_assets",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_asset_monitors_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_asset_monitors_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_asset_monitors")),
        sa.UniqueConstraint("asset_id", name="uq_asset_monitors_asset_id"),
    )
    op.create_index("ix_asset_monitors_organization_id", "asset_monitors", ["organization_id"])
    op.create_index("ix_asset_monitors_next_run_at", "asset_monitors", ["next_run_at"])

    tenant_column = "organization_id = nullif(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(
        f"""
        ALTER TABLE asset_monitors ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation ON asset_monitors
            USING ({tenant_column})
            WITH CHECK ({tenant_column});
        """
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON asset_monitors TO {APP_ROLE}")

    op.execute(
        """
        CREATE FUNCTION start_due_monitor(p_check_groups text[], p_limits jsonb)
        RETURNS TABLE (
            out_organization_id uuid, out_organization_slug text, out_asset_id uuid,
            out_hostname text, out_scan_id uuid, out_outcome text
        )
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
        DECLARE
            v_due record;
            v_period interval;
            v_scan_id uuid;
            v_outcome text;
        BEGIN
            SELECT m.id, m.organization_id, m.asset_id, m.created_by_user_id, m.frequency, m.next_run_at,
                   o.slug, a.hostname, (a.verification_status = 'verified' AND a.deleted_at IS NULL) AS scannable
            INTO v_due
            FROM public.asset_monitors m
            JOIN public.assets a ON a.id = m.asset_id AND a.organization_id = m.organization_id
            JOIN public.organizations o ON o.id = m.organization_id
            WHERE m.next_run_at <= now() AND o.deletion_requested_at IS NULL
            ORDER BY m.next_run_at, m.id
            LIMIT 1
            FOR UPDATE OF m SKIP LOCKED;
            IF NOT FOUND THEN
                RETURN;
            END IF;

            IF NOT v_due.scannable THEN
                v_outcome := 'asset_not_verified';
            ELSE
                BEGIN
                    v_scan_id := gen_random_uuid();
                    INSERT INTO public.scans
                        (id, organization_id, asset_id, requested_by_user_id, status, configuration)
                    VALUES (
                        v_scan_id, v_due.organization_id, v_due.asset_id, v_due.created_by_user_id, 'queued',
                        jsonb_build_object(
                            'trigger', 'schedule',
                            'hostnames', jsonb_build_array(v_due.hostname),
                            'asset_ids', jsonb_build_array(v_due.asset_id),
                            'limits', p_limits
                        )
                    );
                    INSERT INTO public.scan_scope (scan_id, asset_id, organization_id, role, hostname)
                    VALUES (v_scan_id, v_due.asset_id, v_due.organization_id, 'primary', v_due.hostname);
                    INSERT INTO public.scan_jobs (organization_id, scan_id, hostname, check_group)
                    SELECT v_due.organization_id, v_scan_id, v_due.hostname, g
                    FROM unnest(p_check_groups) AS g;
                    v_outcome := 'queued';
                EXCEPTION WHEN unique_violation THEN
                    -- uq_scan_scope_active_hostname: an assessment already holds the hostname.
                    v_scan_id := NULL;
                    v_outcome := 'already_active';
                END;
            END IF;

            v_period := CASE v_due.frequency
                WHEN 'daily' THEN interval '1 day'
                WHEN 'weekly' THEN interval '7 days'
                ELSE interval '1 month'
            END;
            UPDATE public.asset_monitors
            SET next_run_at = CASE
                    WHEN v_due.next_run_at + v_period > now() THEN v_due.next_run_at + v_period
                    ELSE now() + v_period
                END,
                last_run_at = now(),
                last_outcome = v_outcome
            WHERE id = v_due.id;

            RETURN QUERY SELECT v_due.organization_id, v_due.slug::text, v_due.asset_id,
                                v_due.hostname::text, v_scan_id, v_outcome;
        END
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION start_due_monitor(text[], jsonb) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION start_due_monitor(text[], jsonb) TO {WORKER_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS start_due_monitor(text[], jsonb)")
    op.drop_table("asset_monitors")
