"""Membership changes made by the operator command (plan Section 5.3, "Role assignment").

No API route calls these functions in Phase 1. The command is a local process
on the server, and it is authorized in three layers:

1. **Surface.** It is not mounted on any HTTP route and has no listener.
2. **Operator identity.** The operator signs in with an existing account; the
   password is verified with the same code path and lockout policy as sign-in.
   Shell access alone is not authorization.
3. **Permission in the target organization.** The operator's role in the
   organization named by `--org` must allow `members.manage`; anything that
   touches the `owner` role additionally requires `members.manage_owner`.

Every check and the write happen in one transaction, and every successful
change writes exactly one audit row in that transaction. A refused attempt
writes one `member.change_denied` row with the reason.

The Phase 4 invitation flow will call `change_member` from an authenticated,
role-checked, CSRF-protected, rate-limited endpoint.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import NoReturn

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import MEMBER_ROLES
from app.core.errors import AppError
from app.core.permissions import Action, Role, allows
from app.db.helpers import rowcount, violates_constraint
from app.db.session import set_tenant
from app.modules.audit.service import record
from app.modules.auth.models import User, UserSession
from app.modules.auth.service import RequestContext, normalize_email, own_membership, utcnow, verify_credentials
from app.modules.organizations.models import Organization, OrganizationMember


class MemberOperation(str, Enum):
    ADD = "add"
    SET_ROLE = "set-role"
    REMOVE = "remove"


AUDIT_ACTIONS: dict[MemberOperation, str] = {
    MemberOperation.ADD: "member.added",
    MemberOperation.SET_ROLE: "member.role_changed",
    MemberOperation.REMOVE: "member.removed",
}

DENIAL_MESSAGES: dict[str, str] = {
    "invalid_role": "The role must be one of: owner, admin, analyst, viewer.",
    "no_membership": "The operator does not belong to an organization.",
    "organization_not_found": "The operator is not a member of that organization.",
    "organization_pending_deletion": "That organization is scheduled for deletion.",
    "insufficient_role": "The operator's role does not allow managing members.",
    "user_not_found": "No user exists with that email address.",
    "already_member": "That user is already a member of the organization.",
    "already_in_an_organization": "That user already belongs to an organization.",
    "not_a_member": "That user is not a member of the organization.",
    "owner_role_requires_owner": "Only an owner may grant, change, or remove the owner role.",
    "last_owner": "The organization must keep at least one owner.",
}


class MemberChangeDenied(AppError):
    """A refused membership change. `details["reason"]` is a key of `DENIAL_MESSAGES`."""

    status_code = 403
    code = "member_change_denied"


@dataclass(frozen=True)
class PlannedChange:
    """What the command is about to do; shown to the operator for confirmation."""

    operation: MemberOperation
    organization: Organization
    operator: User
    operator_role: Role
    target: User
    previous_role: Role | None
    new_role: Role | None


@dataclass(frozen=True)
class MemberChange:
    """A committed change and the id of its audit row."""

    audit_id: uuid.UUID
    plan: PlannedChange


def authenticate_operator(
    session: Session, settings: Settings, *, email: str, password: str, context: RequestContext
) -> User:
    """Verify the operator's password with the same code path and lockout policy as sign-in."""
    user = verify_credentials(session, settings, email=email, password=password, context=context)
    session.commit()  # the reset of the failed-attempt counter
    return user


def change_member(
    session: Session,
    *,
    operator: User,
    operation: MemberOperation,
    organization_slug: str,
    email: str,
    role: str | None,
    context: RequestContext,
    confirm: Callable[[PlannedChange], bool],
) -> MemberChange | None:
    """Check one membership change, ask the operator to confirm it, and apply it.

    Returns the committed change, or `None` when the operator declines at the
    confirmation prompt (nothing is written in that case).
    """
    operator_membership = own_membership(session, operator.id)
    if operator_membership is None:
        _deny(
            session,
            operator=operator,
            operator_role=None,
            context=context,
            reason="no_membership",
            email=email,
            role=role,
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
            reason=reason,
            email=email,
            role=role,
        )

    if organization is None or organization.slug != organization_slug.strip().lower():
        deny("organization_not_found")
    if organization.deletion_requested_at is not None:
        deny("organization_pending_deletion")
    if not allows(operator_role, Action.MEMBERS_MANAGE):
        deny("insufficient_role")

    new_role: Role | None = None
    if operation is not MemberOperation.REMOVE:
        if role is None or role not in MEMBER_ROLES:
            deny("invalid_role")
        new_role = Role(role)

    target = session.scalar(select(User).where(func.lower(User.email) == normalize_email(email)))
    if target is None:
        deny("user_not_found")
    membership = session.scalar(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == organization.id,
            OrganizationMember.user_id == target.id,
        )
    )
    previous_role = Role(membership.role) if membership is not None else None
    if operation is MemberOperation.ADD and membership is not None:
        deny("already_member")
    if operation is not MemberOperation.ADD and membership is None:
        deny("not_a_member")
    if (new_role is Role.OWNER or previous_role is Role.OWNER) and not allows(
        operator_role, Action.MEMBERS_MANAGE_OWNER
    ):
        deny("owner_role_requires_owner")
    if previous_role is Role.OWNER and new_role is not Role.OWNER and _owner_count(session, organization.id) <= 1:
        deny("last_owner")

    plan = PlannedChange(
        operation=operation,
        organization=organization,
        operator=operator,
        operator_role=operator_role,
        target=target,
        previous_role=previous_role,
        new_role=new_role,
    )
    if not confirm(plan):
        session.rollback()
        return None

    meta: dict[str, object] = {
        "target_user_id": str(target.id),
        "target_email": target.email,
        "previous_role": previous_role.value if previous_role else None,
        "new_role": new_role.value if new_role else None,
    }
    if operation is MemberOperation.ADD:
        assert new_role is not None
        # The id is generated here so that the audit row can name the row without a RETURNING clause.
        membership = OrganizationMember(
            id=uuid.uuid4(), organization_id=organization.id, user_id=target.id, role=new_role.value
        )
        try:
            with session.begin_nested():
                session.add(membership)
                session.flush()
        except IntegrityError as exc:
            if not violates_constraint(exc, "uq_organization_members_user_id"):
                raise
            # One organization per user (Phase 1). The row that would break the
            # rule belongs to another organization, which the operator's role
            # does not give them access to, so only the fact is reported.
            deny("already_in_an_organization")
    elif operation is MemberOperation.SET_ROLE:
        assert membership is not None and new_role is not None
        membership.role = new_role.value
        session.flush()
    else:
        assert membership is not None
        session.delete(membership)
        session.flush()
        meta["sessions_revoked"] = rowcount(
            session.execute(
                update(UserSession)
                .where(
                    UserSession.user_id == target.id,
                    UserSession.organization_id == organization.id,
                    UserSession.revoked_at.is_(None),
                )
                .values(revoked_at=utcnow())
            )
        )

    audit_id = record(
        session,
        action=AUDIT_ACTIONS[operation],
        organization=organization,
        actor_user_id=operator.id,
        actor_role=operator_role.value,
        resource_type="organization_member",
        resource_id=membership.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta=meta,
        source="cli",
    )
    session.commit()
    return MemberChange(audit_id=audit_id, plan=plan)


def _owner_count(session: Session, organization_id: uuid.UUID) -> int:
    return int(
        session.scalar(
            select(func.count())
            .select_from(OrganizationMember)
            .where(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.role == Role.OWNER.value,
            )
        )
        or 0
    )


def _deny(
    session: Session,
    *,
    organization: Organization | None = None,
    operator: User,
    operator_role: Role | None,
    context: RequestContext,
    reason: str,
    email: str,
    role: str | None,
) -> NoReturn:
    """Record the refused attempt and stop. The row is committed before the error is raised."""
    record(
        session,
        action="member.change_denied",
        organization=organization,
        actor_user_id=operator.id,
        actor_role=operator_role.value if operator_role else None,
        resource_type="organization_member",
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"reason": reason, "target_email": normalize_email(email), "requested_role": role},
        source="cli",
    )
    session.commit()
    raise MemberChangeDenied(DENIAL_MESSAGES[reason], details={"reason": reason})


__all__ = [
    "AUDIT_ACTIONS",
    "DENIAL_MESSAGES",
    "MemberChange",
    "MemberChangeDenied",
    "MemberOperation",
    "PlannedChange",
    "authenticate_operator",
    "change_member",
]
