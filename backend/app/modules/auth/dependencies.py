"""Dependencies for authenticated routes: the current principal and CSRF protection.

The session cookie carries an opaque 256-bit token; only its SHA-256 is stored.
A request is authenticated when its cookie matches an active session row. The
organization and the role come from the database on every request, never from
the cookie, so a role change or a removed membership takes effect at once.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import get_app_settings
from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.permissions import Role
from app.core.security import constant_time_equals, sha256_hex
from app.db.session import get_db, set_tenant
from app.modules.auth import service
from app.modules.auth.mailer import Mailer, build_mailer
from app.modules.auth.models import User, UserSession
from app.modules.organizations.models import Organization, OrganizationMember

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# `last_seen_at` is written at most once per interval, so a burst of requests
# does not turn into a burst of writes.
TOUCH_INTERVAL_SECONDS = 60

# Reads the interface makes on a timer while a page is merely open (the bell).
# They are authenticated like any other request but are not activity: counting
# them would keep an unattended tab signed in past the idle timeout.
PASSIVE_READS = frozenset({"/api/v1/notifications"})


@dataclass(frozen=True)
class Principal:
    user: User
    session: UserSession
    organization: Organization
    membership: OrganizationMember

    @property
    def role(self) -> Role:
        return Role(self.membership.role)

    @property
    def email_verified(self) -> bool:
        return self.user.email_verified_at is not None


def get_mailer(settings: Settings = Depends(get_app_settings)) -> Mailer:
    return build_mailer(settings)


def get_current_principal(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Principal:
    """Resolve the caller from the session cookie, or raise 401."""
    raw_token = request.cookies.get(settings.SESSION_COOKIE_NAME, "")
    if not raw_token:
        raise UnauthorizedError("Authentication is required.", code="unauthenticated")
    now = service.utcnow()
    user_session = db.scalar(select(UserSession).where(UserSession.token_hash == sha256_hex(raw_token)))
    if user_session is None or not service.session_is_active(user_session, now, settings):
        raise UnauthorizedError("Your session has expired. Please sign in again.", code="unauthenticated")

    # The tenant context is set only now that the session row has told us the
    # organization; every query below is scoped to it by row-level security.
    set_tenant(db, user_session.organization_id)
    membership = db.scalar(
        select(OrganizationMember).where(
            OrganizationMember.user_id == user_session.user_id,
            OrganizationMember.organization_id == user_session.organization_id,
        )
    )
    user = db.get(User, user_session.user_id)
    organization = db.get(Organization, user_session.organization_id)
    if (
        membership is None
        or user is None
        or user.status != "active"
        or organization is None
        or organization.deletion_requested_at is not None
    ):
        raise UnauthorizedError("Your session is no longer valid. Please sign in again.", code="unauthenticated")

    if not (request.method == "GET" and request.url.path in PASSIVE_READS):
        _touch(db, user_session, now)
    return Principal(user=user, session=user_session, organization=organization, membership=membership)


def _touch(db: Session, user_session: UserSession, now: datetime) -> None:
    if (now - user_session.last_seen_at).total_seconds() < TOUCH_INTERVAL_SECONDS:
        return
    user_session.last_seen_at = now
    db.commit()


def require_csrf(request: Request, principal: Principal = Depends(get_current_principal)) -> Principal:
    """Require the session's CSRF token in the `X-CSRF-Token` header on every state-changing request.

    The cookie is `SameSite=Lax`, so a cross-site form post carries no cookie
    at all; the header cannot be set by a cross-site page without a CORS
    preflight the API does not grant.
    """
    if request.method in SAFE_METHODS:
        return principal
    supplied = request.headers.get("X-CSRF-Token", "")
    if not supplied or not constant_time_equals(supplied, principal.session.csrf_token):
        raise ForbiddenError("The CSRF token is missing or invalid.", code="csrf_failed")
    return principal
