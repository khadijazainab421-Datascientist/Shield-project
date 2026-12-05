"""Real PostgreSQL and Redis for the test suite.

Two modes:

* **CI** — `CYBERSHIELD_TEST_ADMIN_URL` (a superuser connection to an empty
  database) and `CYBERSHIELD_TEST_REDIS_URL` are set; the service containers are
  used as they are.
* **Local** — `tools/dev_services.py` starts pgserver's PostgreSQL and the
  `redis-server` binary bundled with redislite in a temporary directory.

In both modes the four database roles are created (the application, the
assessment worker, the purge identity, and the retention identity), the schema
is migrated to head, and the application settings are exported to the
environment so that `get_settings()` returns the test configuration.

Nothing in this module is imported by the application.
"""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import warnings
from dataclasses import dataclass
from pathlib import Path

warnings.filterwarnings("ignore", category=RuntimeWarning)  # platformdirs: XDG_RUNTIME_DIR

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from sqlalchemy import create_engine, text  # noqa: E402

from app.core.constants import APP_ROLE, RETENTION_ROLE, WORKER_ROLE  # noqa: E402
from tools.dev_services import (  # noqa: E402
    role_url,
    start_postgres,
    start_redis,
    stop_postgres,
    stop_process,
)

TEST_DATABASE = "cybershield_test"
ADMIN_URL_ENV = "CYBERSHIELD_TEST_ADMIN_URL"
REDIS_URL_ENV = "CYBERSHIELD_TEST_REDIS_URL"

# Tables that are never emptied between tests.
PRESERVED_TABLES = ("alembic_version", "retention_policy")


@dataclass(frozen=True)
class Services:
    """Connection details and the directories the test run may write to."""

    admin_url: str
    database_url: str
    retention_url: str
    worker_url: str
    redis_url: str
    app_password: str
    retention_password: str
    worker_password: str
    state_dir: Path
    outbox_dir: Path
    reports_dir: Path
    pgdata: Path | None = None
    redis_process: subprocess.Popen[bytes] | None = None
    work_dir: Path | None = None

    @property
    def started_locally(self) -> bool:
        return self.work_dir is not None


def start() -> Services:
    """Start (or adopt) the services, bootstrap the roles, and migrate to head."""
    from app.db.bootstrap import bootstrap_roles

    admin_url = os.environ.get(ADMIN_URL_ENV, "").strip()
    redis_url = os.environ.get(REDIS_URL_ENV, "").strip()
    work_dir: Path | None = None
    pgdata: Path | None = None
    redis_process: subprocess.Popen[bytes] | None = None

    if admin_url:
        if not redis_url:
            raise RuntimeError(f"{REDIS_URL_ENV} is required when {ADMIN_URL_ENV} is set")
        state_dir = Path(tempfile.mkdtemp(prefix="cybershield-test-state-"))
    else:
        work_dir = Path(tempfile.mkdtemp(prefix="cybershield-test-"))
        state_dir = work_dir / "state"
        state_dir.mkdir()
        postgres = start_postgres(work_dir, database=TEST_DATABASE)
        redis = start_redis(work_dir)
        admin_url = postgres.database_url
        redis_url = redis.url
        pgdata = postgres.pgdata
        redis_process = redis.process

    outbox_dir = state_dir / "outbox"
    reports_dir = state_dir / "reports"
    outbox_dir.mkdir()
    reports_dir.mkdir()

    app_password = secrets.token_urlsafe(24)
    retention_password = secrets.token_urlsafe(24)
    worker_password = secrets.token_urlsafe(24)
    bootstrap_roles(
        admin_url,
        app_password=app_password,
        retention_password=retention_password,
        worker_password=worker_password,
    )

    services = Services(
        admin_url=admin_url,
        database_url=role_url(admin_url, APP_ROLE, app_password),
        retention_url=role_url(admin_url, RETENTION_ROLE, retention_password),
        worker_url=role_url(admin_url, WORKER_ROLE, worker_password),
        redis_url=redis_url,
        app_password=app_password,
        retention_password=retention_password,
        worker_password=worker_password,
        state_dir=state_dir,
        outbox_dir=outbox_dir,
        reports_dir=reports_dir,
        pgdata=pgdata,
        redis_process=redis_process,
        work_dir=work_dir,
    )
    export_settings(services)
    upgrade_schema()
    return services


def export_settings(services: Services) -> None:
    """Make `get_settings()` return the test configuration and drop cached state."""
    from app.core.config import get_settings
    from app.core.rate_limit import reset_rate_limiter
    from app.db.session import reset_engine
    from app.worker.db import reset_worker_engine

    os.environ.update(
        {
            "APP_ENV": "test",
            "APP_BASE_URL": "http://testserver",
            "DATABASE_URL": services.database_url,
            "MIGRATION_DATABASE_URL": services.admin_url,
            "RETENTION_DATABASE_URL": services.retention_url,
            "WORKER_DATABASE_URL": services.worker_url,
            "DB_APP_PASSWORD": services.app_password,
            "DB_RETENTION_PASSWORD": services.retention_password,
            "DB_WORKER_PASSWORD": services.worker_password,
            "REDIS_URL": services.redis_url,
            "RATE_LIMIT_BACKEND": "redis",
            "COOKIE_SECURE": "false",
            "MAIL_TRANSPORT": "outbox",
            "OUTBOX_DIR": str(services.outbox_dir),
            "REPORT_STORAGE_DIR": str(services.reports_dir),
            # Scanner tests assess a local fixture server; the production
            # validator refuses this setting (plan Section 5.8).
            "EGRESS_ALLOW_LOOPBACK_FOR_TESTS": "true",
            "LOG_LEVEL": "WARNING",
            "LOG_JSON": "false",
            # The lowest Argon2id cost the configuration allows. Tests exercise
            # the real algorithm; only the work factor is reduced. Production
            # uses the defaults (64 MiB, 3 iterations, 4 lanes).
            "ARGON2_MEMORY_COST": "8192",
            "ARGON2_TIME_COST": "1",
            "ARGON2_PARALLELISM": "1",
        }
    )
    get_settings.cache_clear()
    reset_engine()
    reset_worker_engine()
    reset_rate_limiter()


def upgrade_schema() -> None:
    """Apply every migration to the test database (settings are already exported)."""
    from alembic import command
    from alembic.config import Config

    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(BACKEND_ROOT))
    command.upgrade(config, "head")


def stop(services: Services) -> None:
    """Release cached state and stop whatever this process started."""
    from app.core.config import get_settings
    from app.core.rate_limit import reset_rate_limiter
    from app.db.session import reset_engine
    from app.worker.db import reset_worker_engine

    reset_engine()
    reset_worker_engine()
    reset_rate_limiter()
    get_settings.cache_clear()
    if services.redis_process is not None:
        stop_process(services.redis_process)
    if services.pgdata is not None:
        stop_postgres(None, services.pgdata)
    for directory in (services.work_dir, services.state_dir):
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)


def truncate_all(admin_url: str) -> None:
    """Empty every application table.

    The audit triggers refuse TRUNCATE for every role, so the superuser
    connection turns trigger firing off for the duration of the statement. This
    is test cleanup, not application behaviour.
    """
    engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            kept = ", ".join(f"'{name}'" for name in PRESERVED_TABLES)
            rows = connection.execute(
                text(f"SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename NOT IN ({kept})")
            )
            tables = [f'"{row[0]}"' for row in rows]
            connection.execute(text("SET session_replication_role = 'replica'"))
            connection.execute(text(f"TRUNCATE TABLE {', '.join(tables)} RESTART IDENTITY CASCADE"))
            connection.execute(text("SET session_replication_role = 'origin'"))
    finally:
        engine.dispose()


def run_alembic(arguments: list[str], database_url: str) -> subprocess.CompletedProcess[str]:
    """Run the Alembic command line against `database_url` in a separate process."""
    env = dict(os.environ)
    env["APP_ENV"] = "test"
    env["DATABASE_URL"] = database_url
    env["MIGRATION_DATABASE_URL"] = database_url
    return subprocess.run(
        [sys.executable, "-m", "alembic", *arguments],
        cwd=BACKEND_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
