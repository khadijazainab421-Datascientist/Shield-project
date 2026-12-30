"""Scheduled assessments: at most one schedule per asset."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.mixins import TimestampMixin, uuid_pk


class AssetMonitor(TimestampMixin, Base):
    __tablename__ = "asset_monitors"
    __table_args__ = (
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            ondelete="CASCADE",
            name="fk_asset_monitors_asset_id_assets",
        ),
        CheckConstraint("frequency IN ('daily', 'weekly', 'monthly')", name="frequency"),
        CheckConstraint(
            "last_outcome IS NULL OR last_outcome IN ('queued', 'already_active', 'asset_not_verified')",
            name="last_outcome",
        ),
        UniqueConstraint("asset_id", name="uq_asset_monitors_asset_id"),
        Index("ix_asset_monitors_organization_id", "organization_id"),
        Index("ix_asset_monitors_next_run_at", "next_run_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    # Requests the scheduled assessments, and so receives their notifications.
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    frequency: Mapped[str] = mapped_column(String(20), nullable=False)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Written by `start_due_monitor` (migration 0005) only.
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_outcome: Mapped[str | None] = mapped_column(String(30))
