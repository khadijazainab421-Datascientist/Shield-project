"""Request and response models for the authentication API.

Every model is a module-level class: with postponed annotations a model
defined inside a function cannot be resolved from the endpoint's globals.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from app.core.permissions import Role
from app.core.schemas import DisplayName, MessageOut, StrictModel
from app.modules.organizations.schemas import OrganizationOut

__all__ = [
    "ChangePasswordRequest",
    "DisplayName",
    "EmailRequest",
    "LoginRequest",
    "MeOut",
    "MessageOut",
    "OrganizationOut",
    "RegisterRequest",
    "ResetPasswordRequest",
    "SessionListOut",
    "SessionOut",
    "StrictModel",
    "TokenRequest",
    "UpdateProfileRequest",
    "UserOut",
]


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
