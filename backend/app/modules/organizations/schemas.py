"""Request and response models for the organizations API.

Every model is a module-level class: with postponed annotations a model
defined inside a function cannot be resolved from the endpoint's globals.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Self

from pydantic import BaseModel, Field, model_validator

from app.core.permissions import Role
from app.core.schemas import DisplayName, Slug, StrictModel


class OrganizationOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime
    updated_at: datetime


class UpdateOrganizationRequest(StrictModel):
    name: DisplayName | None = None
    slug: Slug | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if self.name is None and self.slug is None:
            raise ValueError("Provide a name, a slug, or both.")
        return self


class DeleteOrganizationRequest(StrictModel):
    """The owner's confirmation: the current password and the typed slug."""

    password: str = Field(min_length=1, max_length=256)
    slug: Slug


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str | None
    role: Role
    joined_at: datetime
