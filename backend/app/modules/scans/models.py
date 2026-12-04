"""Assessment models: scans, per-group jobs, and the approved scope."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.mixins import TimestampMixin, uuid_pk


class Scan(TimestampMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_scans_id"),
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_scans_asset_id_assets",
        ),
        CheckConstraint("status IN ('queued', 'running', 'completed', 'failed', 'cancelled')", name="status"),
        Index("ix_scans_organization_status", "organization_id", "status"),
        Index("ix_scans_asset_id", "asset_id"),
        Index("ix_scans_organization_created", "organization_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'queued'"))
    configuration: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    observations: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)


class ScanJob(TimestampMixin, Base):
    """One row per check group and hostname; the frontend polls these for progress."""

    __tablename__ = "scan_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_jobs_scan_id_scans",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'skipped', 'not_assessed')",
            name="status",
        ),
        UniqueConstraint("scan_id", "hostname", "check_group", name="uq_scan_jobs_scan_id"),
        Index("ix_scan_jobs_scan_id", "scan_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    check_group: Mapped[str] = mapped_column(String(30), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'queued'"))
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)


class ScanScope(Base):
    """The approved scope of an assessment; the scanner's only allow-list.

    Composite foreign keys make it impossible to include another organization's
    asset, in either direction, or to mismatch the organization column.
    """

    __tablename__ = "scan_scope"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_scan_scope_scan_id_scans",
        ),
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_scan_scope_asset_id_assets",
        ),
        CheckConstraint("role IN ('primary', 'additional')", name="role"),
        UniqueConstraint("scan_id", "hostname", name="uq_scan_scope_scan_id"),
        Index("ix_scan_scope_hostname", "organization_id", "hostname"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
