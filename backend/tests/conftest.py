"""Shared fixtures.

Every test that touches PostgreSQL or Redis depends on `services`, which starts
them once per session, migrates the schema, and exports the application
settings. Tests that write to the database depend on `clean_db` (directly or
through `admin_session`), so each one starts from an empty schema.

`client` talks to the real application against the test PostgreSQL and Redis;
only the mailer is replaced, by one that records messages in memory.
"""

from __future__ import annotations

import ssl
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
import redis
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.dependencies import get_limiter
from app.core.rate_limit import RateLimitResult
from app.core.security import hash_password
from app.main import create_app
from app.modules.assets.probes import get_file_fetcher, get_txt_resolver
from app.modules.auth.dependencies import get_mailer
from app.modules.auth.models import User
from app.modules.organizations.models import Organization
from tests.support.factories import create_membership, create_user, unique_email
from tests.support.fixture_server import FixtureServer
from tests.support.http import STRONG_PASSWORD
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeFileFetcher, FakeTxtResolver
from tests.support.services import Services, start, stop, truncate_all
from tests.support.worker import RecordingDispatcher, use_dispatcher, worker_tasks


class UnlimitedLimiter:
    """Stands in for the rate limiter where a test is about a different control."""

    def hit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        return RateLimitResult(allowed=True, remaining=limit, retry_after=0)


@pytest.fixture(scope="session")
def services() -> Iterator[Services]:
    instance = start()
    try:
        yield instance
    finally:
        stop(instance)


@pytest.fixture(scope="session")
def settings(services: Services) -> Settings:
    return get_settings()


@pytest.fixture()
def clean_db(services: Services) -> Iterator[None]:
    truncate_all(services.admin_url)
    yield


@pytest.fixture()
def clean_redis(services: Services) -> Iterator[None]:
    """Empty the rate-limit counters. The test Redis instance belongs to this run."""
    redis.Redis.from_url(services.redis_url).flushdb()
    yield


@pytest.fixture(scope="session")
def admin_engine(services: Services) -> Iterator[Engine]:
    """Superuser engine: it bypasses row-level security, so use it only for setup and inspection."""
    engine = create_engine(services.admin_url, pool_pre_ping=True)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def admin_session(admin_engine: Engine, clean_db: None) -> Iterator[Session]:
    factory = sessionmaker(bind=admin_engine, autoflush=False, expire_on_commit=False)
    session = factory()
    try:
        yield session
    finally:
        session.rollback()
        session.close()


@pytest.fixture()
def mailer() -> RecordingMailer:
    return RecordingMailer()


@pytest.fixture()
def app(settings: Settings, mailer: RecordingMailer) -> FastAPI:
    application = create_app(settings)
    application.dependency_overrides[get_mailer] = lambda: mailer
    return application


@pytest.fixture()
def client(app: FastAPI, clean_db: None, clean_redis: None) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def unlimited_client(client: TestClient) -> TestClient:
    """The same client with rate limiting switched off."""
    client.app.dependency_overrides[get_limiter] = lambda: UnlimitedLimiter()  # type: ignore[attr-defined]
    return client


@pytest.fixture()
def add_member(admin_session: Session, settings: Settings) -> Callable[..., User]:
    """Create a user who can sign in, with a membership in an organization.

    Members are arranged directly in the database: the only supported way to
    create a second member is the operator command, which has its own tests.
    """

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


@pytest.fixture()
def resolver() -> FakeTxtResolver:
    """Stands in for the DNS TXT lookup."""
    return FakeTxtResolver()


@pytest.fixture()
def fetcher() -> FakeFileFetcher:
    """Stands in for the HTTPS file fetch."""
    return FakeFileFetcher()


def use_fake_probes(app: FastAPI, resolver: FakeTxtResolver, fetcher: FakeFileFetcher) -> None:
    app.dependency_overrides[get_txt_resolver] = lambda: resolver
    app.dependency_overrides[get_file_fetcher] = lambda: fetcher


@pytest.fixture()
def api(client: TestClient, resolver: FakeTxtResolver, fetcher: FakeFileFetcher) -> TestClient:
    """The real application with the two ownership probes replaced and rate limiting off."""
    use_fake_probes(client.app, resolver, fetcher)
    client.app.dependency_overrides[get_limiter] = lambda: UnlimitedLimiter()
    return client


@pytest.fixture()
def limited_api(client: TestClient, resolver: FakeTxtResolver, fetcher: FakeFileFetcher) -> TestClient:
    """The same application with the real rate limiter."""
    use_fake_probes(client.app, resolver, fetcher)
    return client


@pytest.fixture(scope="session")
def tasks() -> Any:
    """The `app.worker.tasks` module.

    Imported here, not by the test modules: loading it builds the Celery
    application from the settings that `services` exports when the session starts.
    """
    return worker_tasks()


@pytest.fixture()
def dispatcher() -> RecordingDispatcher:
    """Stands in for the broker: a created scan is recorded, not published."""
    return RecordingDispatcher()


@pytest.fixture()
def scans_api(api: TestClient, dispatcher: RecordingDispatcher) -> TestClient:
    """The real application with the ownership probes and the broker replaced, and rate limiting off."""
    use_dispatcher(api.app, dispatcher)
    return api


@pytest.fixture()
def limited_scans_api(limited_api: TestClient, dispatcher: RecordingDispatcher) -> TestClient:
    """The same application with the real rate limiter."""
    use_dispatcher(limited_api.app, dispatcher)
    return limited_api


@pytest.fixture()
def make_client(app: FastAPI) -> Iterator[Callable[[], TestClient]]:
    """A new client with its own cookie jar, for a second signed-in user."""

    def factory() -> TestClient:
        test_client = TestClient(app)
        clients.append(test_client)
        return test_client

    clients: list[TestClient] = []
    yield factory
    for test_client in clients:
        test_client.close()


@pytest.fixture()
def start_server() -> Iterator[Callable[..., FixtureServer]]:
    """Start local fixture servers (HTTP or HTTPS) and stop them when the test ends."""
    servers: list[FixtureServer] = []

    def factory(*, ssl_context: ssl.SSLContext | None = None) -> FixtureServer:
        server = FixtureServer(ssl_context=ssl_context).start()
        servers.append(server)
        return server

    yield factory
    for server in servers:
        server.stop()
