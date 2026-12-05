"""Organizations: read, update, deletion request, and the member list.

Every function takes the request's database session and commits exactly once,
at the end, so a change and its audit row are written together.

The tenant context is already set when these functions run: the caller is
authenticated, and `get_current_principal` binds the session to the caller's
organization.
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import AppError, ConflictError
from app.core.pagination import PageParams
from app.core.security import verify_password
from app.db.helpers import rowcount, violates_constraint
from app.modules.audit.service import record
from app.modules.auth.models import User, UserSession
from app.modules.auth.service import PrincipalLike, RequestContext, utcnow
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.scans.models import Scan, ScanScope

# Assessments that have not finished when the owner requests deletion.
ACTIVE_SCAN_STATUSES = ("queued", "running")


def update_organization(
    session: Session,
    *,
    principal: PrincipalLike,
    name: str | None,
    slug: str | None,
    context: RequestContext,
) -> Organization:
    """Change the organization's name, slug, or both. Unchanged values are left alone."""
    organization = principal.organization
    previous: dict[str, str] = {}
    new: dict[str, str] = {}
    if name is not None and name != organization.name:
        previous["name"] = organization.name
        new["name"] = name
        organization.name = name
    if slug is not None and slug != organization.slug:
        previous["slug"] = organization.slug
        new["slug"] = slug
        organization.slug = slug
    if not new:
        return organization

    try:
        with session.begin_nested():
            session.flush()
    except IntegrityError as exc:
        if not violates_constraint(exc, "uq_organizations_slug"):
            raise
        raise ConflictError("That slug is already taken. Please choose another.", details={"field": "slug"}) from exc

    record(
        session,
        action="organization.updated",
        organization=organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="organization",
        resource_id=organization.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"fields": sorted(new), "previous": previous, "new": new},
    )
    session.commit()
    return organization


def request_deletion(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    password: str,
    slug: str,
    context: RequestContext,
) -> None:
    """Confirm the owner's password and slug, then make the organization unusable.

    One transaction revokes every session of every member, cancels assessments
    that have not finished, sets `deletion_requested_at`, and writes the audit
    entry. The purge command (`python -m app.cli organizations purge`) removes
    the data afterwards; audit rows are never removed.
    """
    organization = principal.organization
    user = principal.user
    if not verify_password(user.password_hash, password, settings):
        _record_denial(session, principal=principal, context=context, reason="invalid_password")
        raise AppError("The password is incorrect.", code="invalid_password")
    if slug != organization.slug:
        _record_denial(session, principal=principal, context=context, reason="slug_mismatch")
        raise AppError("The organization slug does not match.", code="slug_mismatch")

    now = utcnow()
    sessions_revoked = rowcount(
        session.execute(
            update(UserSession)
            .where(UserSession.organization_id == organization.id, UserSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )
    )
    scans_cancelled = rowcount(
        session.execute(
            update(Scan)
            .where(Scan.organization_id == organization.id, Scan.status.in_(ACTIVE_SCAN_STATUSES))
            .values(status="cancelled", finished_at=now, cancel_requested_at=now)
        )
    )
    # A cancelled scan no longer holds its hostnames (WP5-B). Nothing is left
    # for the worker to store, and a running worker sees that the scan is over.
    rowcount(
        session.execute(
            update(ScanScope)
            .where(ScanScope.organization_id == organization.id, ScanScope.released_at.is_(None))
            .values(released_at=now)
        )
    )
    organization.deletion_requested_at = now
    record(
        session,
        action="organization.deletion_requested",
        organization=organization,
        actor_user_id=user.id,
        actor_role=principal.role.value,
        resource_type="organization",
        resource_id=organization.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"sessions_revoked": sessions_revoked, "scans_cancelled": scans_cancelled},
    )
    session.commit()


def _record_denial(session: Session, *, principal: PrincipalLike, context: RequestContext, reason: str) -> None:
    record(
        session,
        action="organization.deletion_denied",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="organization",
        resource_id=principal.organization.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"reason": reason},
    )
    session.commit()


def list_members(
    session: Session, *, organization_id: uuid.UUID, params: PageParams
) -> tuple[list[tuple[OrganizationMember, User]], int]:
    """One page of the organization's members and the total number of members."""
    total = int(
        session.scalar(
            select(func.count())
            .select_from(OrganizationMember)
            .where(OrganizationMember.organization_id == organization_id)
        )
        or 0
    )
    statement = (
        select(OrganizationMember, User)
        .join(User, User.id == OrganizationMember.user_id)
        .where(OrganizationMember.organization_id == organization_id)
        .order_by(OrganizationMember.created_at, OrganizationMember.id)
        .limit(params.limit)
        .offset(params.offset)
    )
    rows = [(membership, user) for membership, user in session.execute(statement).all()]
    return rows, total
