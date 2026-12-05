"""Alembic environment.

The database URL comes from the application settings (`MIGRATION_DATABASE_URL`,
falling back to `DATABASE_URL`), never from `alembic.ini` (plan F2). A URL with
percent-encoded characters is escaped for configparser here.
"""

from __future__ import annotations

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.core.config import get_settings
from app.db import models  # noqa: F401  (imports every model)
from app.db.base import Base

config = context.config
settings = get_settings()
url = settings.MIGRATION_DATABASE_URL or settings.DATABASE_URL
if not url:
    raise RuntimeError("MIGRATION_DATABASE_URL or DATABASE_URL must be set to run migrations")
config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
