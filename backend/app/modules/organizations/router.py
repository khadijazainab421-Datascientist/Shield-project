"""Organization routes (plan Section 5.5).

`/current` always means the caller's own organization; no route takes another
organization's id. Membership changes are not exposed through the API in
Phase 1: they are made with the operator command
(`python -m app.cli members add|set-role|remove`).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import client_address, get_app_settings, get_limiter, user_agent
from app.core.pagination import Page, PageParams
from app.core.permissions import Action, Role, protected
from app.core.rate_limit import RateLimiter, enforce
from app.core.schemas import MessageOut
from app.db.session import get_db
from app.modules.auth.cookies import clear_session_cookies
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.auth.service import RequestContext
from app.modules.organizations import service
from app.modules.organizations.models import Organization
from app.modules.organizations.schemas import (
    DeleteOrganizationRequest,
    MemberOut,
    OrganizationOut,
    UpdateOrganizationRequest,
)

router = APIRouter(prefix="/api/v1/organizations", tags=["organizations"])

DELETION_MESSAGE = "The organization is scheduled for deletion. Every member has been signed out."


def _context(request: Request, settings: Settings) -> RequestContext:
    return RequestContext(ip_address=client_address(request, settings), user_agent=user_agent(request))


def _organization_out(organization: Organization) -> OrganizationOut:
    return OrganizationOut(
        id=organization.id,
        name=organization.name,
        slug=organization.slug,
        created_at=organization.created_at,
        updated_at=organization.updated_at,
    )


@router.get(
    "/current",
    response_model=OrganizationOut,
    **protected(Action.ORGANIZATION_READ, summary="The caller's organization"),
)
def current(principal: Principal = Depends(get_current_principal)) -> OrganizationOut:
    return _organization_out(principal.organization)


@router.patch(
    "/current",
    response_model=OrganizationOut,
    **protected(Action.ORGANIZATION_UPDATE, summary="Update the organization", csrf=True),
)
def update_current(
    payload: UpdateOrganizationRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> OrganizationOut:
    """Change the name, the slug, or both. At least one of them is required."""
    organization = service.update_organization(
        db,
        principal=principal,
        name=payload.name,
        slug=payload.slug,
        context=_context(request, settings),
    )
    return _organization_out(organization)


@router.delete(
    "/current",
    response_model=MessageOut,
    **protected(
        Action.ORGANIZATION_DELETE,
        summary="Request deletion of the organization",
        description=(
            "The owner confirms with the current password and the organization slug. "
            "Every member is signed out at once, unfinished assessments are cancelled, and the "
            "organization's data is removed by `python -m app.cli organizations purge`. "
            "Audit records are kept for the retention period and are not visible in the product "
            "after the deletion."
        ),
        csrf=True,
        status_code=202,
    ),
)
def delete_current(
    payload: DeleteOrganizationRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> MessageOut:
    enforce(
        limiter,
        bucket="organization-delete",
        identifier=str(principal.user.id),
        limit=settings.ORGANIZATION_DELETE_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )
    service.request_deletion(
        db,
        settings,
        principal=principal,
        password=payload.password,
        slug=payload.slug,
        context=_context(request, settings),
    )
    clear_session_cookies(response, settings)
    return MessageOut(message=DELETION_MESSAGE)


@router.get(
    "/current/members",
    response_model=Page[MemberOut],
    **protected(Action.MEMBERS_READ, summary="List the organization's members"),
)
def members(
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Page[MemberOut]:
    """Read-only in Phase 1: roles are assigned by an administrator from the server."""
    rows, total = service.list_members(db, organization_id=principal.organization.id, params=params)
    return Page[MemberOut](
        items=[
            MemberOut(
                user_id=user.id,
                email=user.email,
                full_name=user.full_name,
                role=Role(membership.role),
                joined_at=membership.created_at,
            )
            for membership, user in rows
        ],
        total=total,
        limit=params.limit,
        offset=params.offset,
    )
