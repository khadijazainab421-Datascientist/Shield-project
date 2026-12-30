"""The infrastructure route. It reads stored assessments and contacts no target."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.pagination import Page, PageParams
from app.core.permissions import Action, protected
from app.db.session import get_db
from app.modules.auth.dependencies import Principal, get_current_principal
from app.modules.infrastructure import service
from app.modules.infrastructure.schemas import InfrastructureHostOut

router = APIRouter(prefix="/api/v1/infrastructure", tags=["infrastructure"])


@router.get(
    "",
    response_model=Page[InfrastructureHostOut],
    **protected(
        Action.COMPONENT_READ,
        summary="List the servers behind the organization's assets",
        description=(
            "Every asset by hostname, with the addresses, the state of ports 80 and 443, the certificate, and the TLS "
            "versions that its latest completed assessment saw, what changed since the one before, and the "
            "technologies detected now."
        ),
    ),
)
def list_infrastructure(
    params: PageParams = Depends(),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> Page[InfrastructureHostOut]:
    hosts, total = service.list_hosts(db, organization_id=principal.organization.id, params=params)
    return Page[InfrastructureHostOut](items=hosts, total=total, limit=params.limit, offset=params.offset)
