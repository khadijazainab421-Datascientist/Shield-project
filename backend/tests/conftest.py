"""Shared fixtures.

Every test that touches PostgreSQL or Redis depends on `services`, which starts
them once per session, migrates the schema, and exports the application
settings. Tests that write to the database depend on `clean_db` (directly or
through `admin_session`), so each one starts from an empty schema.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
import redis
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from tests.support.services import Services, start, stop, truncate_all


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
