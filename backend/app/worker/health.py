"""Container health probe for the worker and beat processes.

    python -m app.worker.health worker
    python -m app.worker.health beat [--schedule PATH]

The workers run with Celery's remote control disabled, so `celery inspect ping`
cannot be used. This probe answers a narrower question: can a process with this
configuration reach what it needs? For `worker` that is the broker and the
database as the worker role; for `beat` it is the broker and, when a schedule
file is named, a schedule that beat has written recently. A worker process that
exits is restarted by the container's restart policy. A worker that is alive but
stuck is not detected here: the stale-scan sweep and the task time limits cover it.

The output names the failed dependency and never prints a connection string.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Sequence
from pathlib import Path

import redis
from sqlalchemy import text

from app.core.config import Settings, get_settings

# Beat writes its schedule every three minutes.
SCHEDULE_MAX_AGE_SECONDS = 600.0


def broker_ok(settings: Settings) -> bool:
    if not settings.broker_url:
        return False
    try:
        with redis.Redis.from_url(settings.broker_url, socket_connect_timeout=2, socket_timeout=2) as client:
            return bool(client.ping())
    except redis.RedisError:
        return False


def database_ok(settings: Settings) -> bool:
    from app.worker.db import get_worker_engine

    try:
        with get_worker_engine(settings).connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def schedule_ok(path: Path, *, now: float | None = None) -> bool:
    """Whether beat wrote its schedule recently (the backend may add a suffix to the name)."""
    try:
        written = [entry.stat().st_mtime for entry in path.parent.glob(f"{path.name}*")]
    except OSError:
        return False
    return bool(written) and (now if now is not None else time.time()) - max(written) <= SCHEDULE_MAX_AGE_SECONDS


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.worker.health")
    parser.add_argument("process", choices=("worker", "beat"))
    parser.add_argument("--schedule", type=Path, default=None, help="Beat's schedule file")
    arguments = parser.parse_args(argv)

    settings = get_settings()
    failed: list[str] = []
    if not broker_ok(settings):
        failed.append("broker")
    if arguments.process == "worker" and not database_ok(settings):
        failed.append("database")
    if arguments.process == "beat" and arguments.schedule is not None and not schedule_ok(arguments.schedule):
        failed.append("schedule")
    if failed:
        print("unhealthy: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
