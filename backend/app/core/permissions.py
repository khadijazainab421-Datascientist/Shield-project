"""The role permission matrix (plan Section 5.3, owner correction 3).

Permissions are cumulative: `viewer` < `analyst` < `admin` < `owner`. This module
is the only place where a permission is decided. The API declares one required
action per route, and the permission tests are generated from this same map, so
the tests cannot drift from the enforcement.

Personal actions (profile, password, sessions, notifications) are per user and
are not role-gated; every role has them. Reading one's own profile, session
list, or notifications is part of the matching personal action.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import Enum
from typing import TYPE_CHECKING, Any

from fastapi import Depends

from app.core.errors import ForbiddenError

if TYPE_CHECKING:  # pragma: no cover - imports for type checking only
    from fastapi.routing import APIRoute

    from app.modules.auth.dependencies import Principal


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"
    OWNER = "owner"

    @property
    def rank(self) -> int:
        return _ROLE_RANK[self]


_ROLE_RANK: dict[Role, int] = {
    Role.VIEWER: 1,
    Role.ANALYST: 2,
    Role.ADMIN: 3,
    Role.OWNER: 4,
}


class Action(str, Enum):
    # Read (viewer)
    ORGANIZATION_READ = "organization.read"
    MEMBERS_READ = "members.read"
    ASSET_READ = "asset.read"
    VERIFICATION_READ = "verification.read"
    COMPONENT_READ = "component.read"
    SCAN_READ = "scan.read"
    FINDING_READ = "finding.read"
    REPORT_READ = "report.read"
    DASHBOARD_READ = "dashboard.read"
    MONITOR_READ = "monitor.read"
    ANALYSIS_READ = "analysis.read"
    REPORT_DOWNLOAD = "report.download"
    # Personal (viewer; not role-gated in practice)
    PROFILE_UPDATE = "profile.update"
    PASSWORD_CHANGE = "password.change"
    SESSION_REVOKE = "session.revoke"
    NOTIFICATION_UPDATE = "notification.update"
    # Analyst
    ASSET_CREATE = "asset.create"
    ASSET_VERIFY = "asset.verify"
    SCAN_CREATE = "scan.create"
    SCAN_CANCEL = "scan.cancel"
    FINDING_TRIAGE = "finding.triage"
    REPORT_CREATE = "report.create"
    MONITOR_MANAGE = "monitor.manage"
    ANALYSIS_CREATE = "analysis.create"
    # Admin
    ASSET_UPDATE = "asset.update"
    ASSET_DELETE = "asset.delete"
    AUDIT_READ = "audit.read"
    MEMBERS_MANAGE = "members.manage"
    # Owner
    MEMBERS_MANAGE_OWNER = "members.manage_owner"
    ORGANIZATION_UPDATE = "organization.update"
    ORGANIZATION_DELETE = "organization.delete"


MINIMUM_ROLE: dict[Action, Role] = {
    Action.ORGANIZATION_READ: Role.VIEWER,
    Action.MEMBERS_READ: Role.VIEWER,
    Action.ASSET_READ: Role.VIEWER,
    Action.VERIFICATION_READ: Role.VIEWER,
    Action.COMPONENT_READ: Role.VIEWER,
    Action.SCAN_READ: Role.VIEWER,
    Action.FINDING_READ: Role.VIEWER,
    Action.REPORT_READ: Role.VIEWER,
    Action.DASHBOARD_READ: Role.VIEWER,
    Action.MONITOR_READ: Role.VIEWER,
    Action.ANALYSIS_READ: Role.VIEWER,
    Action.REPORT_DOWNLOAD: Role.VIEWER,
    Action.PROFILE_UPDATE: Role.VIEWER,
    Action.PASSWORD_CHANGE: Role.VIEWER,
    Action.SESSION_REVOKE: Role.VIEWER,
    Action.NOTIFICATION_UPDATE: Role.VIEWER,
    Action.ASSET_CREATE: Role.ANALYST,
    Action.ASSET_VERIFY: Role.ANALYST,
    Action.SCAN_CREATE: Role.ANALYST,
    Action.SCAN_CANCEL: Role.ANALYST,
    Action.FINDING_TRIAGE: Role.ANALYST,
    Action.REPORT_CREATE: Role.ANALYST,
    Action.MONITOR_MANAGE: Role.ANALYST,
    Action.ANALYSIS_CREATE: Role.ANALYST,
    Action.ASSET_UPDATE: Role.ADMIN,
    Action.ASSET_DELETE: Role.ADMIN,
    Action.AUDIT_READ: Role.ADMIN,
    Action.MEMBERS_MANAGE: Role.ADMIN,
    Action.MEMBERS_MANAGE_OWNER: Role.OWNER,
    Action.ORGANIZATION_UPDATE: Role.OWNER,
    Action.ORGANIZATION_DELETE: Role.OWNER,
}

# Routes that need no session. Listed explicitly so that the route inventory test
# can prove that every other route declares an action.
PUBLIC_ROUTES: frozenset[str] = frozenset(
    {
        "GET /",
        "GET /health/live",
        "GET /health/ready",
        "POST /auth/register",
        "POST /auth/login",
        "POST /auth/verify-email",
        "POST /auth/resend-verification",
        "POST /auth/forgot-password",
        "POST /auth/reset-password",
    }
)


def allows(role: Role, action: Action) -> bool:
    """Default deny: an action that is not in the matrix is denied for every role."""
    minimum = MINIMUM_ROLE.get(action)
    if minimum is None:
        return False
    return role.rank >= minimum.rank


def permissions_for(role: Role) -> list[str]:
    """The action codes a role may perform; read by the frontend for presentation."""
    return sorted(action.value for action in Action if allows(role, action))


def require(action: Action) -> Callable[..., Any]:
    """Dependency that enforces one action of the matrix.

    Every authenticated route declares exactly one action with this dependency;
    no endpoint contains its own role check.
    """
    from app.modules.auth.dependencies import get_current_principal

    def dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if not allows(principal.role, action):
            minimum = MINIMUM_ROLE.get(action)
            raise ForbiddenError(
                "You do not have permission to perform this action.",
                details={"action": action.value, "required_role": minimum.value if minimum else None},
            )
        return principal

    dependency.required_action = action  # type: ignore[attr-defined]
    return dependency


def protected(
    action: Action,
    *,
    summary: str,
    description: str = "",
    csrf: bool = False,
    status_code: int = 200,
    response_model: Any = None,
) -> dict[str, Any]:
    """Keyword arguments for a route that requires one action.

    The route's OpenAPI description states the minimum role, so the
    documentation cannot drift from the matrix. Pass `csrf=True` for every
    state-changing route (POST, PATCH, PUT, DELETE).
    """
    from app.modules.auth.dependencies import require_csrf

    minimum = MINIMUM_ROLE[action]
    note = f"Requires the `{minimum.value}` role or higher."
    text = f"{description.strip()}\n\n{note}" if description.strip() else note
    dependencies: list[Any] = [Depends(require(action))]
    if csrf:
        dependencies.append(Depends(require_csrf))
    arguments: dict[str, Any] = {
        "dependencies": dependencies,
        "summary": summary,
        "description": text,
        "status_code": status_code,
    }
    if response_model is not None:
        arguments["response_model"] = response_model
    return arguments


def declared_action(route: APIRoute) -> Action | None:
    """The action a route declares through `require(action)`, or None."""
    for dependant in route.dependant.dependencies:
        action = getattr(dependant.call, "required_action", None)
        if isinstance(action, Action):
            return action
    return None
