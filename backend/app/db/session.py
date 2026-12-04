"""Database session management and the tenant context.

Every tenant table is protected by PostgreSQL row-level security as defense in
depth (plan Section 5.7). The policy compares `organization_id` with the
transaction-local setting `app.current_org_id`. The setting is applied when a
transaction begins (`after_begin`) and is therefore re-applied after every
commit, and it disappears when the transaction ends, so a pooled connection can
never carry one organization's context into another request.

Application-level scoping remains the primary control; this is the second layer.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.constants import ACTOR_SETTING, TENANT_SETTING

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_engine_url: str | None = None

_SET_CONFIG = text("SELECT set_config(:name, :value, true)")


@event.listens_for(Session, "after_begin")
def _apply_transaction_settings(session: Session, transaction: object, connection: object) -> None:
    organization_id = session.info.get("organization_id")
    if organization_id:
        connection.execute(_SET_CONFIG, {"name": TENANT_SETTING, "value": str(organization_id)})  # type: ignore[attr-defined]
    user_id = session.info.get("user_id")
    if user_id:
        connection.execute(_SET_CONFIG, {"name": ACTOR_SETTING, "value": str(user_id)})  # type: ignore[attr-defined]


def build_engine(url: str, settings: Settings) -> Engine:
    return create_engine(
        url,
        pool_size=settings.DB_POOL_SIZE,
        max_overflow=settings.DB_MAX_OVERFLOW,
        pool_pre_ping=True,
        pool_timeout=30,
        echo=settings.DB_ECHO,
    )


def get_engine(settings: Settings | None = None) -> Engine:
    global _engine, _session_factory, _engine_url
    settings = settings or get_settings()
    if _engine is None or _engine_url != settings.DATABASE_URL:
        if _engine is not None:
            _engine.dispose()
        _engine = build_engine(settings.DATABASE_URL, settings)
        _session_factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
        _engine_url = settings.DATABASE_URL
    return _engine


def get_session_factory(settings: Settings | None = None) -> sessionmaker[Session]:
    get_engine(settings)
    assert _session_factory is not None
    return _session_factory


def reset_engine() -> None:
    """Dispose the engine and forget the factory (used by tests)."""
    global _engine, _session_factory, _engine_url
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
    _engine_url = None


def set_tenant(session: Session, organization_id: UUID | str) -> None:
    """Bind the session to one organization for every transaction it runs."""
    session.info["organization_id"] = str(organization_id)
    if session.in_transaction():
        session.execute(_SET_CONFIG, {"name": TENANT_SETTING, "value": str(organization_id)})


def clear_tenant(session: Session) -> None:
    session.info.pop("organization_id", None)


def set_actor(session: Session, user_id: UUID | str | None) -> None:
    """Let the session read the user's own membership rows before the organization is known.

    Sign-in verifies the password first and only then looks for the user's
    organization, so it cannot set the tenant context yet. The setting is
    transaction-local and is removed again as soon as the organization is known.
    """
    if user_id is None:
        session.info.pop("user_id", None)
        if session.in_transaction():
            # An empty value reads as NULL in the policy; the transaction no
            # longer identifies a user.
            session.execute(_SET_CONFIG, {"name": ACTOR_SETTING, "value": ""})
        return
    session.info["user_id"] = str(user_id)
    if session.in_transaction():
        session.execute(_SET_CONFIG, {"name": ACTOR_SETTING, "value": str(user_id)})


def get_db() -> Iterator[Session]:
    """FastAPI dependency: one session per request, closed afterwards."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


@contextmanager
def session_scope(organization_id: UUID | str | None = None) -> Iterator[Session]:
    """Session for workers and CLI commands; commits on success."""
    session = get_session_factory()()
    try:
        if organization_id is not None:
            set_tenant(session, organization_id)
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@contextmanager
def admin_session_scope(url: str) -> Iterator[Session]:
    """Session on a non-application connection (migrations, bootstrap, retention)."""
    engine = create_engine(url, pool_pre_ping=True)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
        engine.dispose()
