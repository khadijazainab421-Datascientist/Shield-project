"""Progress and liveness of a running scan (WP5-B).

`ScanProgressSink` is the scanner's `ProgressSink`: it stores every check
group's state in `scan_jobs` so that the API can show progress, and it doubles
as the cancellation check the runner polls between groups.

`ScanHeartbeat` keeps `scans.heartbeat_at` fresh while a single check group is
running. Without it a long group (a DNS group may take a minute or more) would
look like a lost worker to the periodic reconciliation.

Both are best effort. A progress write that fails is logged and does not stop
the assessment: the completion transaction writes the authoritative job states
from the result, and the completion gate decides whether anything is stored at
all. The reconciliation reads the heartbeat, so a worker that cannot write for
long enough is treated as lost, which is the safe direction.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.logging import get_logger
from app.db.helpers import rowcount
from app.db.session import set_tenant
from app.modules.scans.models import Scan
from app.modules.scans.persistence import ScanPlan, record_job_result, record_job_started
from app.scanner.models import JobResult
from app.worker.db import get_worker_session_factory

logger = get_logger("app.worker.progress")


class ScanProgressSink:
    """Stores job transitions and answers "should the assessment stop?"."""

    def __init__(
        self,
        plan: ScanPlan,
        *,
        factory: Callable[[], sessionmaker[Session]] = get_worker_session_factory,
    ) -> None:
        self._plan = plan
        self._factory = factory

    # -- the scanner's ProgressSink interface -------------------------------------

    def started(self, host: str, group: str) -> None:
        self._best_effort("job start", lambda session: record_job_started(session, self._plan, host, group))
        self.heartbeat()

    def update(self, job: JobResult) -> None:
        self._best_effort("job result", lambda session: record_job_result(session, self._plan, job))
        self.heartbeat()

    # -- cancellation and liveness -------------------------------------------------

    def cancel_requested(self) -> bool:
        """True when the scan must stop: a cancellation was requested, or it is no longer running.

        A database failure is not a cancellation: the assessment continues and
        the completion gate makes the final decision.
        """
        try:
            with self._session() as session:
                row = session.execute(
                    select(Scan.status, Scan.cancel_requested_at).where(Scan.id == self._plan.scan_id)
                ).one_or_none()
        except SQLAlchemyError as exc:
            logger.warning("could not read the scan state: %s", exc)
            return False
        if row is None:
            return True
        status, cancel_requested_at = row
        return status != "running" or cancel_requested_at is not None

    def heartbeat(self) -> bool:
        """Record that the worker holding this scan is alive."""
        try:
            with self._session() as session:
                changed = rowcount(
                    session.execute(
                        update(Scan)
                        .where(
                            Scan.id == self._plan.scan_id,
                            Scan.organization_id == self._plan.organization_id,
                            Scan.status == "running",
                        )
                        .values(heartbeat_at=func.now())
                    )
                )
        except SQLAlchemyError as exc:
            logger.warning("could not record the scan heartbeat: %s", exc)
            return False
        return changed == 1

    # -- internals -------------------------------------------------------------------

    def _session(self) -> _Session:
        return _Session(self._factory()(), self._plan.organization_id)

    def _best_effort(self, what: str, action: Callable[[Session], Any]) -> None:
        try:
            with self._session() as session:
                action(session)
        except SQLAlchemyError as exc:
            logger.warning("could not store the %s of scan %s: %s", what, self._plan.scan_id, exc)


class _Session:
    """A short transaction bound to the scan's organization."""

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        self._session = session
        self._organization_id = organization_id

    def __enter__(self) -> Session:
        set_tenant(self._session, self._organization_id)
        return self._session

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        try:
            if exc_type is None:
                self._session.commit()
            else:
                self._session.rollback()
        finally:
            self._session.close()


class ScanHeartbeat:
    """A daemon thread that refreshes the scan heartbeat while a check group runs."""

    def __init__(self, sink: ScanProgressSink, *, interval_seconds: float) -> None:
        self._sink = sink
        self._interval = max(0.05, float(interval_seconds))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.beats = 0

    def start(self) -> None:
        if self._thread is not None:  # pragma: no cover - start is called once
            return
        self._thread = threading.Thread(target=self._run, name=f"scan-heartbeat-{id(self)}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=max(1.0, self._interval * 2))

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self._sink.heartbeat()
            self.beats += 1


__all__ = ["ScanHeartbeat", "ScanProgressSink"]
