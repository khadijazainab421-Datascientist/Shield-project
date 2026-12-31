"""The development services helper (WP0).

`tools/dev_services.py` starts pgserver's PostgreSQL and the `redis-server`
binary bundled with redislite. These tests start and stop real servers in
temporary directories; they never touch the development services that may be
running alongside the suite.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
from pathlib import Path

import pytest
import redis
from sqlalchemy import create_engine, text

from app.db.bootstrap import bootstrap_roles
from tools import dev_services
from tools.dev_services import free_port, start_postgres, start_redis, stop_postgres, stop_process

pytestmark = pytest.mark.integration


def test_postgres_starts_on_a_unix_socket_and_stops(tmp_path: Path) -> None:
    info = start_postgres(tmp_path)
    try:
        assert (info.pgdata / "postmaster.pid").exists()
        engine = create_engine(info.database_url)
        try:
            with engine.connect() as connection:
                version = connection.execute(text("SELECT version()")).scalar_one()
                listen_addresses = connection.execute(text("SHOW listen_addresses")).scalar_one()
                current_database = connection.execute(text("SELECT current_database()")).scalar_one()
        finally:
            engine.dispose()
        assert version.startswith("PostgreSQL 16")
        assert listen_addresses == ""  # TCP is disabled; the socket lives in the data directory
        assert current_database == dev_services.DATABASE_NAME
    finally:
        stop_postgres(None, info.pgdata)
    assert not (info.pgdata / "postmaster.pid").exists()


def test_postgres_data_survives_a_restart(tmp_path: Path) -> None:
    info = start_postgres(tmp_path)
    engine = create_engine(info.database_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE probe (id integer PRIMARY KEY, note text)"))
            connection.execute(text("INSERT INTO probe VALUES (1, 'persist')"))
    finally:
        engine.dispose()
    stop_postgres(None, info.pgdata)

    again = start_postgres(tmp_path)
    engine = create_engine(again.database_url)
    try:
        with engine.connect() as connection:
            note = connection.execute(text("SELECT note FROM probe WHERE id = 1")).scalar_one()
    finally:
        engine.dispose()
        stop_postgres(None, again.pgdata)
    assert note == "persist"


def test_bootstrap_roles_is_idempotent(tmp_path: Path) -> None:
    info = start_postgres(tmp_path)
    try:
        first = bootstrap_roles(
            info.database_url,
            app_password="app-secret",
            retention_password="retention-secret",
            worker_password="worker-secret",
        )
        assert set(first) <= {"cybershield_app", "audit_purger", "audit_retention", "cybershield_worker"}
        second = bootstrap_roles(
            info.database_url,
            app_password="app-secret",
            retention_password="retention-secret",
            worker_password="worker-secret",
        )
        assert second == []
        engine = create_engine(dev_services.role_url(info.database_url, "cybershield_app", "app-secret"))
        try:
            with engine.connect() as connection:
                assert connection.execute(text("SELECT current_user")).scalar_one() == "cybershield_app"
        finally:
            engine.dispose()
    finally:
        stop_postgres(None, info.pgdata)


def test_redis_requires_a_password_and_binds_to_loopback(tmp_path: Path) -> None:
    info = start_redis(tmp_path)
    try:
        assert redis.Redis(host="127.0.0.1", port=info.port, password=info.password).ping() is True
        with pytest.raises(redis.exceptions.AuthenticationError):
            redis.Redis(host="127.0.0.1", port=info.port).ping()
        with pytest.raises(redis.exceptions.AuthenticationError):
            redis.Redis(host="127.0.0.1", port=info.port, password="wrong").ping()

        configuration = info.conf.read_text()
        assert "bind 127.0.0.1" in configuration
        assert "protected-mode yes" in configuration
        assert f"requirepass {info.password}" in configuration
        assert stat.S_IMODE(info.conf.stat().st_mode) == 0o600
    finally:
        stop_process(info.process)
    assert info.process.poll() is not None


def test_redis_data_survives_a_graceful_restart(tmp_path: Path) -> None:
    port = free_port()
    password = secrets.token_urlsafe(24)
    info = start_redis(tmp_path, port=port, password=password)
    redis.Redis(host="127.0.0.1", port=port, password=password).set("durable", "yes")
    stop_process(info.process)

    again = start_redis(tmp_path, port=port, password=password)
    try:
        assert redis.Redis(host="127.0.0.1", port=port, password=password).get("durable") == b"yes"
    finally:
        stop_process(again.process)


def test_environment_file_is_written_with_owner_only_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env.development"
    monkeypatch.setattr(dev_services, "ENV_FILE", env_file)
    database_url = "postgresql+psycopg://postgres@/cybershield?host=/tmp/socket"

    dev_services._write_env(
        database_url, "redis://:redis-secret@127.0.0.1:1234/0", "app-secret", "retention-secret", "worker-secret"
    )

    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    content = env_file.read_text()
    assert "DATABASE_URL=postgresql+psycopg://cybershield_app:app-secret@/cybershield?host=" in content
    assert "RETENTION_DATABASE_URL=postgresql+psycopg://audit_retention:retention-secret@/cybershield?host=" in content
    assert "WORKER_DATABASE_URL=postgresql+psycopg://cybershield_worker:worker-secret@/cybershield?host=" in content
    assert "DB_WORKER_PASSWORD=worker-secret" in content
    assert "MIGRATION_DATABASE_URL=postgresql+psycopg://postgres@/cybershield?host=" in content
    assert "REDIS_URL=redis://:redis-secret@127.0.0.1:1234/0" in content
    assert "MAIL_TRANSPORT=outbox" in content
    assert "COOKIE_SECURE=false" in content


def test_status_reports_what_is_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(dev_services, "STATE_FILE", state_file)

    assert dev_services.command_status(None) == 0  # type: ignore[arg-type]
    assert "No local services are recorded as running." in capsys.readouterr().out

    state_file.write_text(json.dumps({"pgdata": str(tmp_path / "pgdata"), "redis_pid": os.getpid(), "redis_port": 1}))
    assert dev_services.command_status(None) == 0  # type: ignore[arg-type]
    output = capsys.readouterr().out
    assert "PostgreSQL: stopped" in output
    assert "Redis: running (port 1)" in output


def test_down_is_safe_when_nothing_is_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(dev_services, "STATE_FILE", state_file)
    state_file.write_text(json.dumps({"pgdata": str(tmp_path / "pgdata"), "redis_pid": 999_999_999, "redis_port": 1}))

    assert dev_services.command_down(None) == 0  # type: ignore[arg-type]
    assert "Stopped PostgreSQL and Redis." in capsys.readouterr().out
    assert not state_file.exists()


def test_only_a_recorded_process_that_is_redis_is_stopped(tmp_path: Path) -> None:
    server = start_redis(tmp_path)
    try:
        dev_services._stop_recorded_redis(os.getpid())  # an id that another program has by now
        dev_services._stop_recorded_redis(server.process.pid)
        assert server.process.wait(timeout=5) is not None
    finally:
        stop_process(server.process)
