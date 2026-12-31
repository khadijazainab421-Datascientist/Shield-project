"""Findings and their triage history."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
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


class Finding(TimestampMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", name="uq_findings_id"),
        ForeignKeyConstraint(
            ["last_scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_findings_last_scan_id_scans",
        ),
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            name="fk_findings_asset_id_assets",
        ),
        CheckConstraint("severity IN ('critical', 'high', 'medium', 'low', 'info')", name="severity"),
        CheckConstraint(
            "evidence_status IN ('evidence_confirmed', 'version_indicator', 'informational')",
            name="evidence_status",
        ),
        CheckConstraint(
            "triage_status IN ('open', 'in_progress', 'accepted', 'false_positive', 'resolved')",
            name="triage_status",
        ),
        # Deduplication across assessments: the same observation updates one row.
        UniqueConstraint("organization_id", "asset_id", "fingerprint", name="uq_findings_organization_id"),
        Index("ix_findings_organization_severity", "organization_id", "severity"),
        Index("ix_findings_organization_triage", "organization_id", "triage_status"),
        Index("ix_findings_organization_last_seen", "organization_id", "last_seen_at"),
        Index("ix_findings_asset_id", "asset_id"),
        Index("ix_findings_last_scan_id", "last_scan_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    # The assessment that first observed the finding; kept without a foreign key so
    # that retention can remove old scans without rewriting finding history.
    first_scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    # The most recent assessment that observed it; cascade-deleted with that scan.
    last_scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    rule_id: Mapped[str] = mapped_column(String(20), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(20), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    evidence_status: Mapped[str] = mapped_column(String(30), nullable=False)
    triage_status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'open'"))
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    verification_steps: Mapped[str] = mapped_column(Text, nullable=False)
    references: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    detected_in_latest: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    triage_note: Mapped[str | None] = mapped_column(Text)
    triaged_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FindingEvent(Base):
    __tablename__ = "finding_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["finding_id", "organization_id"],
            ["findings.id", "findings.organization_id"],
            ondelete="CASCADE",
            name="fk_finding_events_finding_id_findings",
        ),
        Index("ix_finding_events_finding_id", "finding_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    previous_status: Mapped[str | None] = mapped_column(String(20))
    new_status: Mapped[str | None] = mapped_column(String(20))
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))
