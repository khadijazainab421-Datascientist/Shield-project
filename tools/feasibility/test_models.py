"""Schema used by the PostgreSQL feasibility spike.

It mirrors the Phase 1 design decisions that the spike has to validate:
UUID primary keys, JSONB evidence, a partial unique index for soft deletes,
composite foreign keys that make cross-tenant references impossible (findings
and the approved scope of an assessment), a CHECK constraint, and an
append-only audit table.
"""
from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID

metadata = MetaData()

organizations = Table(
    "organizations",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")),
    Column("name", String(120), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

assets = Table(
    "assets",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")),
    Column("organization_id", UUID(as_uuid=True), nullable=False),
    Column("host", String(255), nullable=False),
    Column("deleted_at", DateTime(timezone=True)),
    ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
    UniqueConstraint("id", "organization_id", name="uq_assets_id_org"),
    Index(
        "uq_assets_org_host_active",
        "organization_id",
        "host",
        unique=True,
        postgresql_where=text("deleted_at IS NULL"),
    ),
)

findings = Table(
    "findings",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")),
    Column("organization_id", UUID(as_uuid=True), nullable=False),
    Column("asset_id", UUID(as_uuid=True), nullable=False),
    Column("severity", String(16), nullable=False),
    Column("evidence", JSONB, nullable=False),
    ForeignKeyConstraint(
        ["asset_id", "organization_id"],
        ["assets.id", "assets.organization_id"],
        ondelete="CASCADE",
    ),
    CheckConstraint(
        "severity in ('critical','high','medium','low','info')",
        name="ck_findings_severity",
    ),
)

scans = Table(
    "scans",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")),
    Column("organization_id", UUID(as_uuid=True), nullable=False),
    Column("asset_id", UUID(as_uuid=True), nullable=False),
    Column("status", String(32), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
    ForeignKeyConstraint(
        ["asset_id", "organization_id"],
        ["assets.id", "assets.organization_id"],
        ondelete="CASCADE",
    ),
    UniqueConstraint("id", "organization_id", name="uq_scans_id_org"),
)

# The approved scope of an assessment. Both composite foreign keys carry the
# organization, so a scan can only reference assets of its own organization.
scan_scope = Table(
    "scan_scope",
    metadata,
    Column("scan_id", UUID(as_uuid=True), primary_key=True),
    Column("organization_id", UUID(as_uuid=True), nullable=False),
    Column("asset_id", UUID(as_uuid=True), primary_key=True),
    Column("role", String(16), nullable=False),
    Column("hostname", String(255), nullable=False),
    ForeignKeyConstraint(
        ["scan_id", "organization_id"],
        ["scans.id", "scans.organization_id"],
        ondelete="CASCADE",
    ),
    ForeignKeyConstraint(
        ["asset_id", "organization_id"],
        ["assets.id", "assets.organization_id"],
        ondelete="CASCADE",
    ),
    CheckConstraint("role in ('primary','additional')", name="ck_scan_scope_role"),
)

audit_logs = Table(
    "audit_logs",
    metadata,
    Column("id", UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")),
    Column("organization_id", UUID(as_uuid=True)),
    Column("action", String(64), nullable=False),
    Column("meta", JSONB, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)
