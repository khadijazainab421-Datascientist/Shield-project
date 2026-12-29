"""Authentication: registration, sign-in, sessions, email tokens, and passwords.

Every function takes the request's database session and commits exactly once,
at the end, so a change and its audit row are written together. A failed
attempt leaves nothing behind except the audit row that records it.

The application role reads and writes `users`, `sessions`, and `email_tokens`
directly: those tables carry no tenant data. Everything under an organization
needs the tenant context (`app.current_org_id`), which is set as soon as the
organization is known.
"""

from __future__ import annotations

import re
import secrets
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Protocol

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import AppError, ConflictError, NotFoundError, ServiceUnavailableError, UnauthorizedError
from app.core.logging import get_logger
from app.core.permissions import Role
from app.core.security import generate_token, hash_password, sha256_hex, validate_password_policy, verify_password
from app.db.helpers import rowcount, violates_constraint
from app.db.session import set_actor, set_tenant
from app.modules.audit.service import record
from app.modules.auth.mailer import (
    Mailer,
    password_reset_email,
    password_reset_link,
    verification_email,
    verification_link,
)
from app.modules.auth.models import EmailToken, User, UserSession
from app.modules.organizations.models import Organization, OrganizationMember

logger = get_logger("app.auth")

VERIFY_EMAIL = "verify_email"
RESET_PASSWORD = "reset_password"

INVALID_TOKEN_MESSAGE = "This link is invalid or has expired."
INVALID_CREDENTIALS_MESSAGE = "Invalid email or password."
ACCOUNT_INACTIVE_MESSAGE = "This account is not active."
LOCKED_MESSAGE = "Too many failed sign-in attempts. Try again later."

_SLUG_CLEANUP = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class RequestContext:
    ip_address: str | None
    user_agent: str


@dataclass(frozen=True)
class AuthResult:
    user: User
    organization: Organization
    role: Role
    session: UserSession
    session_token: str  # the raw cookie value; only its SHA-256 is stored


class PrincipalLike(Protocol):
    """The signed-in caller, as `app.modules.auth.dependencies.Principal` provides it."""

    @property
    def user(self) -> User: ...

    @property
    def session(self) -> UserSession: ...

    @property
    def organization(self) -> Organization: ...

    @property
    def role(self) -> Role: ...

    @property
    def email_verified(self) -> bool: ...


def utcnow() -> datetime:
    return datetime.now(UTC)


def normalize_email(email: str) -> str:
    return email.strip().lower()


def slugify(value: str) -> str:
    """A slug that satisfies the `organizations.slug` check constraint."""
    ascii_value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii").lower()
    slug = _SLUG_CLEANUP.sub("-", ascii_value).strip("-")[:90].strip("-")
    return slug or "organization"


@lru_cache(maxsize=4)
def _dummy_password_hash(memory_cost: int, time_cost: int, parallelism: int) -> str:
    """A hash with the configured parameters, verified when the account does not exist.

    Without it, a sign-in attempt for an unknown address would return much
    faster than one for a known address and reveal which accounts exist.
    """
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        DATABASE_URL="postgresql+psycopg://x@/x",
        ARGON2_MEMORY_COST=memory_cost,
        ARGON2_TIME_COST=time_cost,
        ARGON2_PARALLELISM=parallelism,
    )
    return hash_password(secrets.token_urlsafe(24), settings)


def _dummy_hash(settings: Settings) -> str:
    return _dummy_password_hash(settings.ARGON2_MEMORY_COST, settings.ARGON2_TIME_COST, settings.ARGON2_PARALLELISM)


# --- Organizations ---------------------------------------------------------------


def create_organization(session: Session, *, name: str) -> Organization:
    """Create an organization with a unique slug and bind the session to it."""
    base = slugify(name)
    organization_id = uuid.uuid4()
    # The row-level security policy on `organizations` checks the id against the
    # tenant context, so the id is generated here rather than by the database.
    set_tenant(session, organization_id)
    for attempt in range(10):
        slug = base if attempt == 0 else f"{base}-{secrets.token_hex(3)}"
        organization = Organization(id=organization_id, name=name, slug=slug)
        try:
            with session.begin_nested():
                session.add(organization)
                session.flush()
        except IntegrityError as exc:
            if not violates_constraint(exc, "uq_organizations_slug"):
                raise
            continue  # the slug is taken; the savepoint rollback removed the failed row
        return organization
    raise ConflictError(
        "That organization name is not available. Please choose another.",
        details={"field": "organization_name"},
    )


# --- Sessions --------------------------------------------------------------------


def create_session(
    session: Session, settings: Settings, *, user: User, organization: Organization, context: RequestContext
) -> tuple[UserSession, str]:
    raw_token = generate_token()
    now = utcnow()
    row = UserSession(
        token_hash=sha256_hex(raw_token),
        csrf_token=secrets.token_urlsafe(32),
        user_id=user.id,
        organization_id=organization.id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(seconds=settings.session_absolute_timeout_seconds),
        ip_address=context.ip_address,
        user_agent=context.user_agent,
    )
    session.add(row)
    session.flush()
    return row, raw_token


def session_is_active(row: UserSession, now: datetime, settings: Settings) -> bool:
    if row.revoked_at is not None or row.expires_at <= now:
        return False
    return (now - row.last_seen_at).total_seconds() <= settings.session_idle_timeout_seconds


def list_sessions(session: Session, settings: Settings, *, user_id: uuid.UUID) -> list[UserSession]:
    now = utcnow()
    idle_cutoff = now - timedelta(seconds=settings.session_idle_timeout_seconds)
    statement = (
        select(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
            UserSession.last_seen_at >= idle_cutoff,
        )
        .order_by(UserSession.last_seen_at.desc())
    )
    return list(session.scalars(statement))


def revoke_session(
    session: Session, *, principal: PrincipalLike, session_id: uuid.UUID, context: RequestContext
) -> bool:
    """Revoke one of the caller's own sessions. Returns True when it is the current one."""
    target = session.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == principal.user.id,
            UserSession.revoked_at.is_(None),
        )
    )
    if target is None:
        raise NotFoundError("Session not found.")
    target.revoked_at = utcnow()
    record(
        session,
        action="auth.session_revoked",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="session",
        resource_id=target.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"current": target.id == principal.session.id},
    )
    session.commit()
    return target.id == principal.session.id


def logout(session: Session, *, principal: PrincipalLike, context: RequestContext) -> None:
    principal.session.revoked_at = utcnow()
    record(
        session,
        action="auth.logout",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="session",
        resource_id=principal.session.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
    )
    session.commit()


# --- Email tokens ----------------------------------------------------------------


def _issue_email_token(session: Session, settings: Settings, mailer: Mailer, *, user: User, purpose: str) -> None:
    """Replace any unused token of this purpose and send the new link."""
    now = utcnow()
    session.execute(
        update(EmailToken)
        .where(EmailToken.user_id == user.id, EmailToken.purpose == purpose, EmailToken.used_at.is_(None))
        .values(used_at=now)
    )
    raw_token = generate_token()
    if purpose == VERIFY_EMAIL:
        expires_at = now + timedelta(hours=settings.EMAIL_TOKEN_TTL_HOURS)
        message = verification_email(
            user.email, verification_link(raw_token, settings), hours=settings.EMAIL_TOKEN_TTL_HOURS
        )
    else:
        expires_at = now + timedelta(minutes=settings.RESET_TOKEN_TTL_MINUTES)
        message = password_reset_email(
            user.email, password_reset_link(raw_token, settings), minutes=settings.RESET_TOKEN_TTL_MINUTES
        )
    session.add(EmailToken(user_id=user.id, purpose=purpose, token_hash=sha256_hex(raw_token), expires_at=expires_at))
    mailer.send(message)


def _consume_email_token(session: Session, raw_token: str, purpose: str) -> EmailToken:
    """Mark a valid token as used and return it, or raise for anything else.

    The conditional UPDATE is what makes the token single use: two concurrent
    requests with the same token cannot both change one row.
    """
    now = utcnow()
    token = session.scalar(
        select(EmailToken).where(
            EmailToken.token_hash == sha256_hex(raw_token),
            EmailToken.purpose == purpose,
            EmailToken.used_at.is_(None),
            EmailToken.expires_at > now,
        )
    )
    if token is None:
        raise AppError(INVALID_TOKEN_MESSAGE, code="invalid_token")
    changed = rowcount(
        session.execute(
            update(EmailToken).where(EmailToken.id == token.id, EmailToken.used_at.is_(None)).values(used_at=now)
        )
    )
    if changed != 1:  # pragma: no cover - lost race with a concurrent request
        raise AppError(INVALID_TOKEN_MESSAGE, code="invalid_token")
    return token


def _organization_for(session: Session, user_id: uuid.UUID) -> Organization | None:
    membership = own_membership(session, user_id)
    if membership is None:
        return None
    set_tenant(session, membership.organization_id)
    return session.get(Organization, membership.organization_id)


def own_membership(session: Session, user_id: uuid.UUID) -> OrganizationMember | None:
    """The user's membership row, read before the tenant context exists (see migration 0002)."""
    set_actor(session, user_id)
    try:
        return session.scalar(select(OrganizationMember).where(OrganizationMember.user_id == user_id))
    finally:
        set_actor(session, None)


# --- Registration and sign-in ------------------------------------------------------


def register(
    session: Session,
    settings: Settings,
    mailer: Mailer,
    *,
    email: str,
    password: str,
    full_name: str,
    organization_name: str,
    context: RequestContext,
) -> AuthResult:
    """Create the user, their organization (as owner), a session, and a verification token."""
    normalized = normalize_email(email)
    validate_password_policy(password, email=normalized, settings=settings)
    if session.scalar(select(User.id).where(func.lower(User.email) == normalized)) is not None:
        raise ConflictError("An account with this email already exists.", details={"field": "email"})
    user = User(email=normalized, password_hash=hash_password(password, settings), full_name=full_name.strip())
    try:
        with session.begin_nested():
            session.add(user)
            session.flush()
    except IntegrityError as exc:
        if not violates_constraint(exc, "uq_users_email_lower"):
            raise
        raise ConflictError("An account with this email already exists.", details={"field": "email"}) from exc

    organization = create_organization(session, name=organization_name.strip())
    session.add(OrganizationMember(organization_id=organization.id, user_id=user.id, role=Role.OWNER.value))
    session.flush()
    user_session, raw_token = create_session(session, settings, user=user, organization=organization, context=context)
    # Sent inside the transaction: if delivery fails, the account is not created.
    try:
        _issue_email_token(session, settings, mailer, user=user, purpose=VERIFY_EMAIL)
    except Exception as exc:
        raise ServiceUnavailableError("The verification email could not be sent. Please try again.") from exc
    record(
        session,
        action="auth.register",
        organization=organization,
        actor_user_id=user.id,
        actor_role=Role.OWNER.value,
        resource_type="user",
        resource_id=user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"session_id": str(user_session.id)},
    )
    session.commit()
    return AuthResult(
        user=user, organization=organization, role=Role.OWNER, session=user_session, session_token=raw_token
    )


def _record_failure(
    session: Session, context: RequestContext, *, email: str, reason: str, user_id: uuid.UUID | None = None
) -> None:
    record(
        session,
        action="auth.login_failed",
        actor_user_id=user_id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"email": email, "reason": reason},
    )
    session.commit()


def verify_credentials(
    session: Session, settings: Settings, *, email: str, password: str, context: RequestContext
) -> User:
    """Check an email and password against the lockout policy.

    Shared by sign-in and by the operator command, so both count failures the
    same way. A failed attempt is committed together with its audit row before
    the error is raised. A successful check resets the user's counters and
    leaves the commit to the caller.
    """
    normalized = normalize_email(email)
    now = utcnow()
    user = session.scalar(select(User).where(func.lower(User.email) == normalized))
    if user is None:
        verify_password(_dummy_hash(settings), password, settings)
        _record_failure(session, context, email=normalized, reason="unknown_account")
        raise UnauthorizedError(INVALID_CREDENTIALS_MESSAGE, code="invalid_credentials")
    if user.status != "active":
        verify_password(user.password_hash, password, settings)
        _record_failure(session, context, email=normalized, reason="account_disabled", user_id=user.id)
        raise UnauthorizedError(ACCOUNT_INACTIVE_MESSAGE, code="account_inactive")
    if user.locked_until is not None and user.locked_until > now:
        _record_failure(session, context, email=normalized, reason="locked", user_id=user.id)
        raise UnauthorizedError(LOCKED_MESSAGE, code="account_locked")
    if not verify_password(user.password_hash, password, settings):
        attempts = user.failed_login_attempts + 1
        locked = attempts >= settings.LOGIN_MAX_FAILED_ATTEMPTS
        # After a lock the counter starts again, so the user gets a fresh set
        # of attempts once the lock expires.
        user.failed_login_attempts = 0 if locked else attempts
        user.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES) if locked else None
        record(
            session,
            action="auth.login_failed",
            actor_user_id=user.id,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            meta={"email": normalized, "reason": "invalid_password", "attempts": attempts, "locked": locked},
        )
        session.commit()
        raise UnauthorizedError(INVALID_CREDENTIALS_MESSAGE, code="invalid_credentials")

    user.failed_login_attempts = 0
    user.locked_until = None
    return user


def authenticate(
    session: Session,
    settings: Settings,
    *,
    email: str,
    password: str,
    context: RequestContext,
    previous_token_hash: str | None = None,
) -> AuthResult:
    """Verify the password and start a new session.

    The caller applies the per-address rate limit before calling this function.
    `previous_token_hash` is the hash of the session cookie the request carried,
    if any: that session is revoked, so signing in always rotates the session.
    """
    user = verify_credentials(session, settings, email=email, password=password, context=context)
    normalized = normalize_email(email)
    now = utcnow()
    membership = own_membership(session, user.id)
    organization = None
    if membership is not None:
        set_tenant(session, membership.organization_id)
        organization = session.get(Organization, membership.organization_id)
    if membership is None or organization is None or organization.deletion_requested_at is not None:
        _record_failure(session, context, email=normalized, reason="no_active_organization", user_id=user.id)
        raise UnauthorizedError(ACCOUNT_INACTIVE_MESSAGE, code="account_inactive")

    if previous_token_hash:
        session.execute(
            update(UserSession)
            .where(
                UserSession.token_hash == previous_token_hash,
                UserSession.user_id == user.id,
                UserSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
    user_session, raw_token = create_session(session, settings, user=user, organization=organization, context=context)
    role = Role(membership.role)
    record(
        session,
        action="auth.login",
        organization=organization,
        actor_user_id=user.id,
        actor_role=role.value,
        resource_type="session",
        resource_id=user_session.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"rotated": bool(previous_token_hash)},
    )
    session.commit()
    return AuthResult(user=user, organization=organization, role=role, session=user_session, session_token=raw_token)


# --- Profile and passwords -----------------------------------------------------------


def update_profile(session: Session, *, principal: PrincipalLike, full_name: str, context: RequestContext) -> None:
    principal.user.full_name = full_name.strip()
    record(
        session,
        action="profile.updated",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="user",
        resource_id=principal.user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"fields": ["full_name"]},
    )
    session.commit()


def change_password(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    current_password: str,
    new_password: str,
    context: RequestContext,
) -> None:
    """Change the password and revoke every other session of the user."""
    user = principal.user
    if not verify_password(user.password_hash, current_password, settings):
        record(
            session,
            action="auth.password_change_failed",
            organization=principal.organization,
            actor_user_id=user.id,
            actor_role=principal.role.value,
            resource_type="user",
            resource_id=user.id,
            ip_address=context.ip_address,
            user_agent=context.user_agent,
            meta={"reason": "invalid_password"},
        )
        session.commit()
        raise AppError("The current password is incorrect.", code="invalid_password")
    if current_password == new_password:
        raise AppError("The new password must be different from the current password.", code="password_unchanged")
    validate_password_policy(new_password, email=user.email, settings=settings)
    now = utcnow()
    user.password_hash = hash_password(new_password, settings)
    user.password_changed_at = now
    session.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user.id,
            UserSession.id != principal.session.id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    record(
        session,
        action="auth.password_changed",
        organization=principal.organization,
        actor_user_id=user.id,
        actor_role=principal.role.value,
        resource_type="user",
        resource_id=user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"other_sessions_revoked": True},
    )
    session.commit()


def request_password_reset(
    session: Session, settings: Settings, mailer: Mailer, *, email: str, context: RequestContext
) -> None:
    """Send a reset link when the address belongs to an active account.

    Nothing is returned to the caller: the endpoint answers the same way for
    every address. A delivery failure is logged and never surfaces, because a
    different answer would reveal that the account exists.
    """
    user = session.scalar(select(User).where(func.lower(User.email) == normalize_email(email)))
    if user is None or user.status != "active":
        return
    try:
        _issue_email_token(session, settings, mailer, user=user, purpose=RESET_PASSWORD)
    except Exception:
        logger.exception("password reset email could not be sent")
        session.rollback()
        return
    record(
        session,
        action="auth.password_reset_requested",
        organization=_organization_for(session, user.id),
        actor_user_id=user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
    )
    session.commit()


def reset_password(
    session: Session, settings: Settings, *, token: str, new_password: str, context: RequestContext
) -> None:
    """Consume a reset token, set the new password, and revoke every session."""
    email_token = _consume_email_token(session, token, RESET_PASSWORD)
    user = session.get(User, email_token.user_id)
    if user is None or user.status != "active":  # pragma: no cover - the token's user is deleted with it
        raise AppError(INVALID_TOKEN_MESSAGE, code="invalid_token")
    validate_password_policy(new_password, email=user.email, settings=settings)
    now = utcnow()
    user.password_hash = hash_password(new_password, settings)
    user.password_changed_at = now
    user.failed_login_attempts = 0
    user.locked_until = None
    session.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    record(
        session,
        action="auth.password_reset",
        organization=_organization_for(session, user.id),
        actor_user_id=user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"sessions_revoked": True},
    )
    session.commit()


# --- Email verification ---------------------------------------------------------------


def verify_email(session: Session, *, token: str, context: RequestContext) -> None:
    email_token = _consume_email_token(session, token, VERIFY_EMAIL)
    user = session.get(User, email_token.user_id)
    if user is None:  # pragma: no cover - the token's user is deleted with it
        raise AppError(INVALID_TOKEN_MESSAGE, code="invalid_token")
    if user.email_verified_at is None:
        user.email_verified_at = utcnow()
    record(
        session,
        action="auth.email_verified",
        organization=_organization_for(session, user.id),
        actor_user_id=user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
    )
    session.commit()


def resend_verification(
    session: Session, settings: Settings, mailer: Mailer, *, email: str, context: RequestContext
) -> None:
    """Send a new verification link when the address belongs to an unverified account.

    Like the password reset, the endpoint answers the same way for every address.
    """
    user = session.scalar(select(User).where(func.lower(User.email) == normalize_email(email)))
    if user is None or user.status != "active" or user.email_verified_at is not None:
        return
    try:
        _issue_email_token(session, settings, mailer, user=user, purpose=VERIFY_EMAIL)
    except Exception:
        logger.exception("verification email could not be sent")
        session.rollback()
        return
    record(
        session,
        action="auth.email_verification_sent",
        organization=_organization_for(session, user.id),
        actor_user_id=user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
    )
    session.commit()


__all__ = [
    "ACCOUNT_INACTIVE_MESSAGE",
    "INVALID_CREDENTIALS_MESSAGE",
    "INVALID_TOKEN_MESSAGE",
    "LOCKED_MESSAGE",
    "RESET_PASSWORD",
    "VERIFY_EMAIL",
    "AuthResult",
    "PrincipalLike",
    "RequestContext",
    "authenticate",
    "change_password",
    "create_organization",
    "create_session",
    "list_sessions",
    "logout",
    "normalize_email",
    "own_membership",
    "register",
    "request_password_reset",
    "resend_verification",
    "reset_password",
    "revoke_session",
    "session_is_active",
    "slugify",
    "update_profile",
    "utcnow",
    "verify_credentials",
    "verify_email",
]
