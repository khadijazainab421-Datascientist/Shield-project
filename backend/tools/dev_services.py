"""Development-only local services.

Starts PostgreSQL through `pgserver` and Redis through the `redis-server` binary
bundled with `redislite`, as a normal standalone server (plan F10). This module
is development and test tooling: the application and the production images never
import it, and they never import `pgserver` or `redislite` (F5).

Usage (from `backend/`):

    python tools/dev_services.py up      # start both, bootstrap roles, migrate, write .env.development
    python tools/dev_services.py status
    python tools/dev_services.py down
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

warnings.filterwarnings("ignore", category=RuntimeWarning)  # platformdirs: XDG_RUNTIME_DIR

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
DEV_DATA = BACKEND_ROOT / ".dev-data"
ENV_FILE = BACKEND_ROOT / ".env.development"
STATE_FILE = DEV_DATA / "state.json"
DATABASE_NAME = "cybershield"


@dataclass(frozen=True)
class PostgresInfo:
    pgdata: Path
    admin_url: str
    database_url: str
    server: object


@dataclass(frozen=True)
class RedisInfo:
    port: int
    password: str
    url: str
    process: subprocess.Popen[bytes]
    conf: Path


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def redis_server_binary() -> str:
    override = os.environ.get("REDIS_SERVER")
    if override:
        return override
    sibling = Path(sys.executable).with_name("redis-server")
    if sibling.exists():
        return str(sibling)
    import redislite

    return str(Path(redislite.__file__).parent / "bin" / "redis-server")


def stop_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:  # pragma: no cover - defensive
        proc.kill()


def start_redis(
    work: Path, *, port: int | None = None, password: str | None = None, appendonly: bool = False
) -> RedisInfo:
    """Start a loopback Redis server with a password and wait until it answers PING."""
    import redis

    work.mkdir(parents=True, exist_ok=True)
    port = port or free_port()
    password = password or secrets.token_urlsafe(24)
    data = work / "redis-data"
    data.mkdir(exist_ok=True)
    conf = work / "redis.conf"
    save_setting = '""' if appendonly else "900 1"
    conf.write_text(
        f"bind 127.0.0.1\n"
        f"port {port}\n"
        f"dir {data}\n"
        f"dbfilename dump.rdb\n"
        f"save {save_setting}\n"
        f"appendonly {'yes' if appendonly else 'no'}\n"
        f"appendfsync everysec\n"
        f"protected-mode yes\n"
        f"requirepass {password}\n"
        f"logfile {work / 'redis.log'}\n"
        f"pidfile {work / 'redis.pid'}\n"
    )
    conf.chmod(0o600)
    proc = subprocess.Popen(
        [redis_server_binary(), str(conf)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(150):
        try:
            if redis.Redis(host="127.0.0.1", port=port, password=password).ping():
                return RedisInfo(
                    port=port,
                    password=password,
                    url=f"redis://:{password}@127.0.0.1:{port}/0",
                    process=proc,
                    conf=conf,
                )
        except Exception:
            time.sleep(0.1)
    stop_process(proc)
    raise RuntimeError(f"redis did not start; see {conf}")


def _command(name: str) -> Callable[..., str]:
    """Return the pgserver wrapper for a bundled PostgreSQL binary.

    The wrapper prepends `-D <pgdata>` to the argument list, so options such as
    `-w` and `-o` stay in the positional list, and it accepts `subprocess.run`
    keyword arguments such as `timeout`. It raises `subprocess.CalledProcessError`
    on failure.
    """
    from pgserver._commands import create_command_function

    return cast("Callable[..., str]", create_command_function(name))


def _pg_ctl(args: list[str], pgdata: Path, **kwargs: Any) -> str:
    return _command("pg_ctl")(args, pgdata=pgdata, **kwargs)


def postgres_is_running(pgdata: Path) -> bool:
    if not (pgdata / "postmaster.pid").exists():
        return False
    try:
        _pg_ctl(["status"], pgdata)
        return True
    except Exception:
        return False


def start_postgres(work: Path, *, database: str = DATABASE_NAME) -> PostgresInfo:
    """Start the PostgreSQL bundled with pgserver and create the application database.

    The server is started directly with `pg_ctl` (plan F5) as a detached process
    with TCP disabled and a Unix socket in the data directory, so it outlives the
    process that started it and can be stopped by `stop_postgres`.
    """
    from sqlalchemy import URL, create_engine, text

    initdb = _command("initdb")

    work.mkdir(parents=True, exist_ok=True)
    pgdata = work / "pgdata"
    if not (pgdata / "PG_VERSION").exists():
        pgdata.mkdir(parents=True, exist_ok=True)
        initdb(["--auth=trust", "--auth-local=trust", "--encoding=utf8", "-U", "postgres"], pgdata=pgdata)
    if not postgres_is_running(pgdata):
        _pg_ctl(
            ["-w", "-o", '-h ""', "-o", f"-k {pgdata}", "-l", str(pgdata / "log"), "start"],
            pgdata,
            timeout=60,
        )
    admin_url = URL.create("postgresql+psycopg", username="postgres", database="postgres", query={"host": str(pgdata)})
    engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            exists = conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :name"), {"name": database}).scalar()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{database}"'))
    finally:
        engine.dispose()
    database_url = admin_url.set(database=database)
    return PostgresInfo(
        pgdata=pgdata,
        admin_url=admin_url.render_as_string(hide_password=False),
        database_url=database_url.render_as_string(hide_password=False),
        server=None,
    )


def stop_postgres(server: object | None, pgdata: Path | None = None) -> None:
    """Stop a server started by `start_postgres`."""
    if pgdata is None and server is not None:
        pgdata = Path(getattr(server, "pgdata", ""))
    if pgdata is not None and (pgdata / "postmaster.pid").exists():
        with contextlib.suppress(Exception):  # best effort: the server may already be down
            _pg_ctl(["-w", "stop"], pgdata, timeout=60)


def role_url(database_url: str, role: str, password: str = "") -> str:
    from sqlalchemy.engine import make_url

    url = make_url(database_url).set(username=role)
    if password:
        url = url.set(password=password)
    return url.render_as_string(hide_password=False)


def _write_env(
    database_url: str, redis_url: str, app_password: str, retention_password: str, worker_password: str = ""
) -> None:
    lines = [
        "# Generated by tools/dev_services.py. Development only; git-ignored.",
        "APP_ENV=development",
        "APP_BASE_URL=http://localhost:3000",
        f"DATABASE_URL={role_url(database_url, 'cybershield_app', app_password)}",
        f"MIGRATION_DATABASE_URL={database_url}",
        f"RETENTION_DATABASE_URL={role_url(database_url, 'audit_retention', retention_password)}",
        f"WORKER_DATABASE_URL={role_url(database_url, 'cybershield_worker', worker_password)}",
        f"DB_APP_PASSWORD={app_password}",
        f"DB_RETENTION_PASSWORD={retention_password}",
        f"DB_WORKER_PASSWORD={worker_password}",
        f"REDIS_URL={redis_url}",
        "RATE_LIMIT_BACKEND=redis",
        "COOKIE_SECURE=false",
        "MAIL_TRANSPORT=outbox",
    ]
    ENV_FILE.write_text("\n".join(lines) + "\n")
    ENV_FILE.chmod(0o600)


def _stop_recorded_redis(pid: int) -> None:
    """Stop the Redis server of an earlier run and wait for it to end.

    After a restart of the machine the recorded id can belong to another
    process, which is left alone.
    """
    process = Path(f"/proc/{pid}")

    def is_redis() -> bool:
        try:
            return "redis" in (process / "comm").read_text() and "State:\tZ" not in (process / "status").read_text()
        except OSError:
            return False

    if not is_redis():
        return
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, 15)
    for _ in range(100):
        if not is_redis():
            return
        time.sleep(0.1)


def command_up(_: argparse.Namespace) -> int:
    from alembic import command
    from alembic.config import Config

    from app.db.bootstrap import bootstrap_roles

    DEV_DATA.mkdir(parents=True, exist_ok=True)
    postgres = start_postgres(DEV_DATA)
    if STATE_FILE.exists():
        # Two servers must never write the same append-only files.
        _stop_recorded_redis(int(json.loads(STATE_FILE.read_text())["redis_pid"]))
    # Append-only persistence, so that a queued assessment survives a restart of
    # the broker (plan F7).
    redis = start_redis(DEV_DATA, appendonly=True)
    app_password = secrets.token_urlsafe(24)
    retention_password = secrets.token_urlsafe(24)
    worker_password = secrets.token_urlsafe(24)
    bootstrap_roles(
        postgres.database_url,
        app_password=app_password,
        retention_password=retention_password,
        worker_password=worker_password,
    )
    _write_env(postgres.database_url, redis.url, app_password, retention_password, worker_password)
    os.environ["MIGRATION_DATABASE_URL"] = postgres.database_url
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    command.upgrade(config, "head")
    STATE_FILE.write_text(
        json.dumps({"pgdata": str(postgres.pgdata), "redis_pid": redis.process.pid, "redis_port": redis.port})
    )
    print(f"PostgreSQL running; database '{DATABASE_NAME}' migrated to head.")
    print(f"Redis running on 127.0.0.1:{redis.port}.")
    print(f"Wrote {ENV_FILE.relative_to(BACKEND_ROOT.parent)}.")
    print("Start the API with:  uvicorn app.main:app --reload --port 8000 --timeout-keep-alive 65")
    print(
        "Start the worker with:  celery -A app.worker.celery_app:celery_app worker "
        "-Q scans,maintenance,reports,ai --concurrency 1"
    )
    return 0


def command_down(_: argparse.Namespace) -> int:
    if not STATE_FILE.exists():
        print("No local services are recorded as running.")
        return 0
    state = json.loads(STATE_FILE.read_text())
    pgdata = Path(state["pgdata"])
    stop_postgres(None, pgdata)
    _stop_recorded_redis(int(state["redis_pid"]))
    STATE_FILE.unlink(missing_ok=True)
    print("Stopped PostgreSQL and Redis.")
    return 0


def command_status(_: argparse.Namespace) -> int:
    if not STATE_FILE.exists():
        print("No local services are recorded as running.")
        return 0
    state = json.loads(STATE_FILE.read_text())
    pg_running = (Path(state["pgdata"]) / "postmaster.pid").exists()
    redis_running = Path(f"/proc/{state['redis_pid']}").exists()
    print(f"PostgreSQL: {'running' if pg_running else 'stopped'}")
    print(f"Redis: {'running' if redis_running else 'stopped'} (port {state['redis_port']})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CyberShield development services")
    parser.add_argument("command", choices=["up", "down", "status"])
    args = parser.parse_args(argv)
    return {"up": command_up, "down": command_down, "status": command_status}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
