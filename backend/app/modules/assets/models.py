"""Assets, ownership-verification challenges, and detected technology metadata."""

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


class Asset(TimestampMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        # Target of the composite foreign keys that make cross-tenant references impossible.
        UniqueConstraint("id", "organization_id", name="uq_assets_id"),
        CheckConstraint("type IN ('website', 'web_application')", name="type"),
        CheckConstraint("scheme IN ('http', 'https')", name="scheme"),
        CheckConstraint(
            "verification_status IN ('pending_verification', 'verified', 'revoked')", name="verification_status"
        ),
        CheckConstraint(
            "verification_method IS NULL OR verification_method IN ('dns_txt', 'http_file')", name="verification_method"
        ),
        # One origin per organization among assets that are not deleted.
        Index(
            "uq_assets_active_origin",
            "organization_id",
            "hostname",
            "scheme",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_assets_organization_id", "organization_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(30), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    scheme: Mapped[str] = mapped_column(String(5), nullable=False, server_default=text("'https'"))
    notes: Mapped[str | None] = mapped_column(Text)
    verification_status: Mapped[str] = mapped_column(
        String(30), nullable=False, server_default=text("'pending_verification'")
    )
    verification_method: Mapped[str | None] = mapped_column(String(20))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    # Authorization attestation recorded with the asset (plan Section 2.5, item 12).
    attestation_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    attestation_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attestation_ip: Mapped[str | None] = mapped_column(String(45))
    attestation_version: Mapped[str | None] = mapped_column(String(50))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    @property
    def is_scannable(self) -> bool:
        """Whether an assessment may be created for this asset.

        Only a verified asset that is not deleted qualifies. Changing the
        target resets the asset to `pending_verification`, so "unchanged since
        verification" needs no separate check. The rule is enforced where an
        assessment is created; this property is its single definition.
        """
        return self.verification_status == "verified" and self.deleted_at is None


class AssetVerification(TimestampMixin, Base):
    """One ownership challenge. Only the SHA-256 of the token is stored."""

    __tablename__ = "asset_verifications"
    __table_args__ = (
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            ondelete="CASCADE",
            name="fk_asset_verifications_asset_id_assets",
        ),
        CheckConstraint("method IN ('dns_txt', 'http_file')", name="method"),
        CheckConstraint(
            "status IN ('pending', 'verified', 'failed', 'expired', 'superseded', 'cancelled')", name="status"
        ),
        CheckConstraint("attempt_count >= 0", name="attempt_count"),
        # At most one pending challenge per asset.
        Index("uq_asset_verifications_pending", "asset_id", unique=True, postgresql_where=text("status = 'pending'")),
        Index("ix_asset_verifications_org_asset", "organization_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    method: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'pending'"))
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    failure_reason: Mapped[str | None] = mapped_column(String(100))


class AssetComponent(TimestampMixin, Base):
    """Informational technology metadata; never a vulnerability claim in Phase 1."""

    __tablename__ = "asset_components"
    __table_args__ = (
        ForeignKeyConstraint(
            ["asset_id", "organization_id"],
            ["assets.id", "assets.organization_id"],
            ondelete="CASCADE",
            name="fk_asset_components_asset_id_assets",
        ),
        ForeignKeyConstraint(
            ["scan_id", "organization_id"],
            ["scans.id", "scans.organization_id"],
            ondelete="CASCADE",
            name="fk_asset_components_scan_id_scans",
        ),
        UniqueConstraint("organization_id", "asset_id", "category", "name", name="uq_asset_components_organization_id"),
        Index("ix_asset_components_asset_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str | None] = mapped_column(String(60))
    detection_source: Mapped[str] = mapped_column(String(60), nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    current: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
