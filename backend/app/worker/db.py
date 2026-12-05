"""The worker's own database engine (WP5-B).

The worker never uses the application's connection. It connects as
`cybershield_worker`, a role that may read and write only the assessment tables
and may never delete a row (migration 0003). Row-level security applies to that
role exactly as it does to the API, so every transaction here names the one
organization it works for through `worker_session_scope`.

The engine is built lazily from `WORKER_DATABASE_URL`. A worker process that
starts without that setting raises `WorkerMisconfigured` instead of falling back
to the application credentials.

Every model is imported here. The worker writes `findings` and `scans`, which
carry foreign keys to `users`; the unit of work sorts the tables of a flush by
those foreign keys, and it fails with `NoReferencedTableError` when the target
table was never imported into the metadata. The API imports every model through
`app.main`; a worker process imports only what it needs, so it does it here.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import Engine
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.db import models  # noqa: F401  (registers every table; see below)
from app.db.session import build_engine, set_tenant

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_engine_url: str | None = None


class WorkerMisconfigured(RuntimeError):
    """The worker has no database connection of its own."""


def worker_database_url(settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    if not settings.WORKER_DATABASE_URL:
        raise WorkerMisconfigured(
            "WORKER_DATABASE_URL is required: the assessment worker connects as its own "
            "restricted database role and never as the application role"
        )
    return settings.WORKER_DATABASE_URL


def get_worker_engine(settings: Settings | None = None) -> Engine:
    global _engine, _session_factory, _engine_url
    settings = settings or get_settings()
    url = worker_database_url(settings)
    if _engine is None or _engine_url != url:
        if _engine is not None:
            _engine.dispose()
        _engine = build_engine(url, settings)
        _session_factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
        _engine_url = url
    return _engine


def get_worker_session_factory(settings: Settings | None = None) -> sessionmaker[Session]:
    get_worker_engine(settings)
    assert _session_factory is not None
    return _session_factory


def reset_worker_engine() -> None:
    """Dispose the worker's engine and forget the factory (used by tests)."""
    global _engine, _session_factory, _engine_url
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
    _engine_url = None


@contextmanager
def worker_session_scope(organization_id: UUID | str) -> Iterator[Session]:
    """One transaction bound to one organization; commits on success, rolls back on error."""
    session = get_worker_session_factory()()
    try:
        set_tenant(session, organization_id)
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def is_transient_database_error(exc: BaseException) -> bool:
    """True for a database failure that a later attempt may succeed past.

    Connection failures, a dropped connection, a deadlock, and a serialization
    failure are transient. A constraint violation is not: retrying it would fail
    the same way again.
    """
    if isinstance(exc, (OperationalError, InterfaceError)):
        return True
    return isinstance(exc, DBAPIError) and bool(exc.connection_invalidated)
