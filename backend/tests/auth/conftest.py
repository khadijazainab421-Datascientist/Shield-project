"""Fixtures for the authentication API tests.

The client talks to the real application against the test PostgreSQL and
Redis; only the mailer is replaced, by one that records messages in memory.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.dependencies import get_limiter
from app.core.rate_limit import RateLimitResult
from app.main import create_app
from app.modules.auth.dependencies import get_mailer
from tests.support.mailer import RecordingMailer

pytestmark = pytest.mark.integration


class UnlimitedLimiter:
    """Stands in for the rate limiter where a test is about a different control."""

    def hit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        return RateLimitResult(allowed=True, remaining=limit, retry_after=0)


@pytest.fixture()
def mailer() -> RecordingMailer:
    return RecordingMailer()


@pytest.fixture()
def client(settings: Settings, clean_db: None, clean_redis: None, mailer: RecordingMailer) -> Iterator[TestClient]:
    app = create_app(settings)
    app.dependency_overrides[get_mailer] = lambda: mailer
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def unlimited_client(client: TestClient) -> TestClient:
    """The same client with rate limiting switched off."""
    client.app.dependency_overrides[get_limiter] = lambda: UnlimitedLimiter()  # type: ignore[attr-defined]
    return client
