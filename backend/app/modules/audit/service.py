"""Audit entries.

Every audited action appends one row to `audit_logs` in the same transaction as
the change it records, so a change cannot be committed without its record. The
table is append-only at the database level (see the migration and
`tests/audit/test_audit_retention.py`).

Metadata is redacted before it is stored and is always JSON-safe.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import insert
from sqlalchemy.orm import Session

from app.core.redaction import redact_mapping
from app.modules.audit.models import AuditLog
from app.modules.organizations.models import Organization


def record(
    session: Session,
    *,
    action: str,
    organization: Organization | None = None,
    organization_id: uuid.UUID | None = None,
    organization_slug: str | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_role: str | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    meta: dict[str, Any] | None = None,
    source: str = "api",
) -> uuid.UUID:
    """Append one audit row and return its id. The caller commits with the rest of its change.

    The row is written with a Core INSERT and an application-generated id on
    purpose. An ORM flush would add `RETURNING` for the database defaults, and
    PostgreSQL applies the SELECT policy to the returned row: a system-level row
    (no organization) is not visible to any tenant, so the insert would be
    refused. `created_at` still comes from the database.

    A row without an organization is a system-level record (a failed sign-in
    for an unknown address, for example). The insert policy allows it; no
    tenant can read it through the API.
    """
    # `organization_id` and `organization_slug` name an organization that no
    # longer exists (the purge of a deleted organization); `organization` is
    # the row itself.
    org_id = organization.id if organization is not None else organization_id
    org_slug = organization.slug if organization is not None else organization_slug
    if org_id is not None:
        # The insert policy requires the tenant context to match the row's organization.
        from app.db.session import set_tenant

        set_tenant(session, org_id)
    entry_id = uuid.uuid4()
    session.execute(
        insert(AuditLog).values(
            id=entry_id,
            organization_id=org_id,
            organization_slug=org_slug,
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            user_agent=user_agent,
            meta=_json_safe(redact_mapping(meta or {})),
            source=source,
        )
    )
    return entry_id


def _json_safe(value: Any) -> dict[str, Any]:
    """Convert UUIDs, datetimes, and other non-JSON values to strings."""
    result: dict[str, Any] = json.loads(json.dumps(value, default=str))
    return result
