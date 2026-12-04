"""Request and response models for the authentication API.

Every model is a module-level class: with postponed annotations a model
defined inside a function cannot be resolved from the endpoint's globals.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints

from app.core.permissions import Role

# Display names: surrounding whitespace is removed before the length is checked,
# so a name made of spaces is refused. Passwords are never stripped.
DisplayName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterRequest(StrictModel):
    email: EmailStr
    # The policy (length, common passwords, email substring) is applied by the
    # service so that the caller receives one specific message.
    password: str = Field(min_length=1, max_length=256)
    full_name: DisplayName
    organization_name: DisplayName


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class EmailRequest(StrictModel):
    email: EmailStr


class TokenRequest(StrictModel):
    token: str = Field(min_length=16, max_length=256)


class ResetPasswordRequest(StrictModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class UpdateProfileRequest(StrictModel):
    full_name: DisplayName


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str | None
    email_verified: bool
    created_at: datetime


class OrganizationOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    current: bool


class MeOut(BaseModel):
    """The signed-in user, their organization and role, and the session's CSRF token."""

    user: UserOut
    organization: OrganizationOut
    role: Role
    permissions: list[str]
    session_id: uuid.UUID
    csrf_token: str


class SessionListOut(BaseModel):
    items: list[SessionOut]


class MessageOut(BaseModel):
    message: str
