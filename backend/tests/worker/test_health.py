"""The container health probe of the worker and beat processes."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.core.config import get_settings
from app.worker import health


def test_worker_is_healthy_when_broker_and_database_answer(capsys: pytest.CaptureFixture[str]) -> None:
    assert health.main(["worker"]) == 0
    assert capsys.readouterr().out.strip() == "ok"


def test_unreachable_dependencies_are_named_without_credentials(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    broken = get_settings().model_copy(
        update={
            "CELERY_BROKER_URL": "redis://:broker-secret@127.0.0.1:1/0",
            "REDIS_URL": "redis://:broker-secret@127.0.0.1:1/0",
            "WORKER_DATABASE_URL": "postgresql+psycopg://cybershield_worker:db-secret@127.0.0.1:1/none",
        }
    )
    monkeypatch.setattr(health, "get_settings", lambda: broken)
    assert health.main(["worker"]) == 1
    captured = capsys.readouterr()
    assert captured.err.strip() == "unhealthy: broker, database"
    assert "secret" not in captured.out + captured.err


def test_beat_needs_a_recent_schedule(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    schedule = tmp_path / "beat-schedule"
    assert health.main(["beat", "--schedule", str(schedule)]) == 1
    assert "schedule" in capsys.readouterr().err

    written = tmp_path / "beat-schedule.db"  # some backends add a suffix
    written.write_bytes(b"")
    assert health.main(["beat", "--schedule", str(schedule)]) == 0

    old = written.stat().st_mtime - health.SCHEDULE_MAX_AGE_SECONDS - 60
    os.utime(written, (old, old))
    assert health.main(["beat", "--schedule", str(schedule)]) == 1
