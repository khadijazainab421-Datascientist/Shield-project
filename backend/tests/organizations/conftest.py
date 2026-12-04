"""Fixtures for the organizations and members tests.

The client talks to the real application against the test PostgreSQL and Redis.
Members with a given role are arranged directly in the database, because the
only supported way to create a second member is the operator command, which has
its own tests.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi import FastAPI
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import get_limiter
from app.core.security import hash_password
from app.modules.auth.models import User
from app.modules.organizations.models import Organization
from tests.conftest import UnlimitedLimiter
from tests.support.factories import create_membership, create_user, unique_email
from tests.support.http import STRONG_PASSWORD

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def _no_rate_limit(app: FastAPI) -> None:
    """Rate limiting has its own tests; elsewhere it would only make tests order-dependent."""
    app.dependency_overrides[get_limiter] = lambda: UnlimitedLimiter()


@pytest.fixture()
def add_member(admin_session: Session, settings: Settings) -> Callable[..., User]:
    """Create a user who can sign in, with a membership in an organization."""

    def factory(
        organization_id: uuid.UUID | str,
        role: str,
        *,
        email: str | None = None,
        full_name: str = "Member",
    ) -> User:
        user = create_user(
            admin_session,
            email or unique_email(role),
            full_name=full_name,
            password_hash=hash_password(STRONG_PASSWORD, settings),
        )
        organization = admin_session.get(Organization, organization_id)
        assert organization is not None
        create_membership(admin_session, organization, user, role=role)
        # Committed, so the application can see the new member and nothing this
        # session still holds open can block a request.
        admin_session.commit()
        return user

    return factory


@pytest.fixture()
def add_user(admin_session: Session, settings: Settings) -> Callable[..., User]:
    """Create a user who can sign in and belongs to no organization."""

    def factory(*, email: str | None = None, full_name: str = "User") -> User:
        user = create_user(
            admin_session,
            email or unique_email("user"),
            full_name=full_name,
            password_hash=hash_password(STRONG_PASSWORD, settings),
        )
        admin_session.commit()
        return user

    return factory
