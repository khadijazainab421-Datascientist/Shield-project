"""Analyses: one request to explain the open findings of one assessment."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, Integer, String, Uuid, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.mixins import TimestampMixin, uuid_pk


class AiAnalysis(TimestampMixin, Base):
    __tablename__ = "ai_analyses"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_ai_analyses_scan_id_scans",
        ),
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            ondelete="CASCADE",
            name="fk_ai_analyses_asset_id_assets",
        ),
        CheckConstraint("status IN ('queued', 'running', 'ready', 'failed')", name="status"),
        Index("ix_ai_analyses_organization_created", "organization_id", "created_at"),
        Index("ix_ai_analyses_scan_id", "scan_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'queued'"))
    error: Mapped[str | None] = mapped_column(String(60))
    # `AnalysisResult` (schemas.py). Titles, severities, and hostnames in it are the findings', not the model's.
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # The model that answered, which may differ from the configured one.
    model: Mapped[str | None] = mapped_column(String(100))
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
