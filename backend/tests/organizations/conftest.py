"""Fixtures for the organizations and members tests.

The client talks to the real application against the test PostgreSQL and Redis.
Members with a given role are arranged directly in the database (`add_member`
in `tests/conftest.py`), because the only supported way to create a second
member is the operator command, which has its own tests.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI

from app.core.dependencies import get_limiter
from tests.conftest import UnlimitedLimiter

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def _no_rate_limit(app: FastAPI) -> None:
    """Rate limiting has its own tests; elsewhere it would only make tests order-dependent."""
    app.dependency_overrides[get_limiter] = lambda: UnlimitedLimiter()
