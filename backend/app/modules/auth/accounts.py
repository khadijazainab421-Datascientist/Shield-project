"""Operator-created user accounts (the `python -m app.cli users create` command).

Registration always creates an organization, so in Phase 1 an account that
belongs to no organization can only be created here. The command is a local
process on the server and is authorized in three layers, like the membership
commands:

1. **Surface.** It is not mounted on any HTTP route and has no listener.
2. **Operator identity.** The operator signs in with an existing account; the
   password is verified with the same code path and lockout policy as sign-in.
   Shell access alone is not authorization.
3. **Permission.** The operator must hold `members.manage` (admin or owner) in
   an organization that is not scheduled for deletion. Creating an account is
   only useful to someone who can add the account to an organization.

The new account has no organization and no membership, so it cannot sign in
until an operator runs `members add`. No password is accepted, generated, or
printed: the account is created with the Argon2id hash of a random secret that
is discarded, and the user sets their own password through the existing
password-reset flow. The email address is not marked verified; the user proves
it with the normal verification link.

Every refusal writes one `user.create_denied` row with its reason; a created
account writes one `user.created` row in the same transaction.
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import NoReturn

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import AppError
from app.core.permissions import Action, Role, allows
from app.core.schemas import DisplayName
from app.core.security import hash_password
from app.db.helpers import violates_constraint
from app.db.session import set_tenant
from app.modules.audit.service import record
from app.modules.auth.models import User
from app.modules.auth.service import RequestContext, normalize_email, own_membership
from app.modules.organizations.models import Organization

DENIAL_MESSAGES: dict[str, str] = {
    "no_membership": "The operator does not belong to an organization.",
    "organization_pending_deletion": "That organization is scheduled for deletion.",
    "insufficient_role": "The operator's role does not allow managing members.",
    "invalid_email": "Enter a valid email address.",
    "invalid_name": "The full name must be between 1 and 200 characters.",
    "already_exists": "An account with this email already exists.",
}

_email_adapter: TypeAdapter[EmailStr] = TypeAdapter(EmailStr)
_name_adapter: TypeAdapter[str] = TypeAdapter(DisplayName)


class UserCreationDenied(AppError):
    """A refused account creation. `details["reason"]` is a key of `DENIAL_MESSAGES`."""

    status_code = 403
    code = "user_creation_denied"


@dataclass(frozen=True)
class PlannedUser:
    """What the command is about to do; shown to the operator for confirmation."""

    organization: Organization
    operator: User
    operator_role: Role
    email: str
    full_name: str | None


@dataclass(frozen=True)
class CreatedUser:
    """A committed account and the id of its audit row."""

    audit_id: uuid.UUID
    plan: PlannedUser
    user: User


def create_unassigned_user(
    session: Session,
    settings: Settings,
    *,
    operator: User,
    email: str,
    full_name: str | None,
    context: RequestContext,
    confirm: Callable[[PlannedUser], bool],
) -> CreatedUser | None:
    """Create one account that belongs to no organization.

    Returns the committed account, or `None` when the operator declines at the
    confirmation prompt (nothing is written in that case).
    """
    operator_membership = own_membership(session, operator.id)
    if operator_membership is None:
        _deny(
            session,
            organization=None,
            operator=operator,
            operator_role=None,
            context=context,
            email=email,
            reason="no_membership",
        )
    set_tenant(session, operator_membership.organization_id)
    organization = session.get(Organization, operator_membership.organization_id)
    operator_role = Role(operator_membership.role)

    def deny(reason: str) -> NoReturn:
        _deny(
            session,
            organization=organization,
            operator=operator,
            operator_role=operator_role,
            context=context,
            email=email,
            reason=reason,
        )

    if organization is None or organization.deletion_requested_at is not None:
        deny("organization_pending_deletion")
    if not allows(operator_role, Action.MEMBERS_MANAGE):
        deny("insufficient_role")

    try:
        normalized = normalize_email(str(_email_adapter.validate_python(email)))
    except ValidationError:
        deny("invalid_email")
    name: str | None = None
    if full_name is not None:
        try:
            name = str(_name_adapter.validate_python(full_name))
        except ValidationError:
            deny("invalid_name")

    if session.scalar(select(User.id).where(func.lower(User.email) == normalized)) is not None:
        deny("already_exists")

    plan = PlannedUser(
        organization=organization,
        operator=operator,
        operator_role=operator_role,
        email=normalized,
        full_name=name,
    )
    if not confirm(plan):
        session.rollback()
        return None

    # The secret is never revealed, so the account has no usable password
    # until the user sets one through the password-reset flow.
    user = User(
        id=uuid.uuid4(),
        email=normalized,
        password_hash=hash_password(secrets.token_urlsafe(32), settings),
        full_name=name,
    )
    try:
        with session.begin_nested():
            session.add(user)
            session.flush()
    except IntegrityError as exc:
        if not violates_constraint(exc, "uq_users_email_lower"):
            raise
        deny("already_exists")

    audit_id = record(
        session,
        action="user.created",
        organization=organization,
        actor_user_id=operator.id,
        actor_role=operator_role.value,
        resource_type="user",
        resource_id=user.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"email": normalized, "organization_assigned": False},
        source="cli",
    )
    session.commit()
    return CreatedUser(audit_id=audit_id, plan=plan, user=user)


def _deny(
    session: Session,
    *,
    organization: Organization | None,
    operator: User,
    operator_role: Role | None,
    context: RequestContext,
    email: str,
    reason: str,
) -> NoReturn:
    """Record the refused attempt and stop. The row is committed before the error is raised."""
    record(
        session,
        action="user.create_denied",
        organization=organization,
        actor_user_id=operator.id,
        actor_role=operator_role.value if operator_role else None,
        resource_type="user",
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"reason": reason, "email": normalize_email(email)[:320]},
        source="cli",
    )
    session.commit()
    raise UserCreationDenied(DENIAL_MESSAGES[reason], details={"reason": reason})


__all__ = [
    "DENIAL_MESSAGES",
    "CreatedUser",
    "PlannedUser",
    "UserCreationDenied",
    "create_unassigned_user",
]
