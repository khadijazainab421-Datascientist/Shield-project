"""The assessment task and the stale-scan reconciliation (WP5-B).

`run_scan` is the only code that starts an assessment. It runs in four steps:

1. **Claim.** One conditional update moves the scan from `queued` to `running`
   and records the first heartbeat. A redelivered message, a duplicate
   publication, or a scan that was cancelled meanwhile changes no row, and the
   task returns without touching the network. A transient database failure
   before the claim is retried; nothing has been probed at that point.
2. **Re-verify.** The approved scope is read from `scan_scope`, and every asset
   behind it must still be verified, not deleted, and still carry the hostname
   that was approved. Otherwise the scan fails without a single request.
3. **Assess.** The WP5-A runner runs with the worker's resolver, egress policy,
   and budgets. Progress and the heartbeat are written as it goes, and the
   cancellation flag is polled between check groups.
4. **Store.** One transaction locks the scan row, checks that it is still
   running with no cancellation request, and only then writes the findings,
   the components, the summary, the audit entry, and the notification. A
   cancellation that arrived first wins: the scan is stored as cancelled and
   nothing else is written.

A worker that dies after the claim is never re-run against the target. The
message may be redelivered, but the claim gate refuses it, and
`reconcile_stale_scans` fails the scan once its heartbeat is too old.
"""

from __future__ import annotations

import random
import ssl
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from celery import Task
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import case, func, select, text, update
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.constants import (
    RECONCILE_SCANS_TASK,
    RUN_SCAN_TASK,
    SCAN_ERROR_ASSET_NOT_SCANNABLE,
    SCAN_ERROR_INTERNAL,
    SCAN_ERROR_TIME_LIMIT,
    SCAN_ERROR_WORKER_LOST,
    SCAN_ERROR_WORKER_UNAVAILABLE,
)
from app.core.logging import get_logger
from app.db.helpers import rowcount
from app.modules.assets.models import Asset
from app.modules.audit.service import record
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan, ScanScope
from app.modules.scans.persistence import (
    PersistenceCounts,
    ScanPlan,
    ScanTarget,
    build_observations,
    build_summary,
    finish_unfinished_jobs,
    notify,
    persist_result,
    release_scope,
    sync_jobs,
)
from app.scanner.egress.client import ConnectFn, default_connect
from app.scanner.egress.policy import AddressPolicy, EgressPolicy
from app.scanner.egress.resolver import DnsResolver, Resolver
from app.scanner.errors import EgressDenied, ScanCancelled, ScannerError
from app.scanner.models import Budgets, ScanResult, Scope, Target
from app.scanner.runner import run_assessment
from app.worker.celery_app import (
    BrokerUnavailable,
    celery_app,
    clear_dispatched,
    dispatch_marker_present,
    enqueue_scan,
)
from app.worker.db import (
    get_worker_session_factory,
    is_transient_database_error,
    worker_session_scope,
)
from app.worker.progress import ScanHeartbeat, ScanProgressSink

logger = get_logger("app.worker.tasks")

OUTCOME_COMPLETED = "completed"
OUTCOME_CANCELLED = "cancelled"
OUTCOME_FAILED = "failed"
OUTCOME_SKIPPED = "skipped"

WORKER_ACTOR_ROLE = "worker"
WORKER_SOURCE = "worker"
# How often the completion transaction is retried after a transient database
# failure. Only the store step is retried: the target is never probed again.
PERSIST_ATTEMPTS = 3
PERSIST_RETRY_SECONDS = 0.2

_SETTINGS = get_settings()


class TransientScanError(RuntimeError):
    """A database failure before the scan was claimed; a later attempt may succeed."""


@dataclass(frozen=True)
class ScannerDependencies:
    """Everything the runner needs from the outside world, injected for tests."""

    resolver: Resolver
    connect: ConnectFn = default_connect
    ssl_context: ssl.SSLContext | None = None
    tls_ca_data: str | None = None
    policy: EgressPolicy | None = None


@dataclass(frozen=True)
class Claim:
    """The outcome of the claim step."""

    plan: ScanPlan | None
    asset_error: str | None = None


@dataclass(frozen=True)
class StaleCandidate:
    organization_id: uuid.UUID
    scan_id: uuid.UUID
    status: str


@dataclass(frozen=True)
class ReconcileReport:
    examined: int = 0
    failed: int = 0
    requeued: int = 0


def default_dependencies(settings: Settings) -> ScannerDependencies:
    """The production dependencies: the system resolver and the production egress policy."""
    return ScannerDependencies(
        resolver=DnsResolver(),
        policy=EgressPolicy(addresses=AddressPolicy(allow_loopback=settings.EGRESS_ALLOW_LOOPBACK_FOR_TESTS)),
    )


def assessment_budgets(settings: Settings) -> Budgets:
    """The scanner budgets, from the configured limits."""
    return Budgets(
        connect_timeout=settings.SCAN_CONNECT_TIMEOUT_SECONDS,
        read_timeout=settings.SCAN_READ_TIMEOUT_SECONDS,
        max_body_bytes=settings.SCAN_MAX_BODY_BYTES,
        max_decompressed_bytes=settings.SCAN_MAX_BODY_BYTES,
        max_redirects=settings.SCAN_MAX_REDIRECTS,
        total_seconds=float(settings.SCAN_BASE_TIMEOUT_SECONDS),
        extra_host_seconds=float(settings.SCAN_EXTRA_HOST_TIMEOUT_SECONDS),
    )


# ------------------------------------------------------------------ claim


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _lock_scan(session: Session, scan_id: uuid.UUID, organization_id: uuid.UUID) -> Scan | None:
    """Read the scan row and hold its lock until the transaction ends."""
    return session.execute(
        select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization_id).with_for_update()
    ).scalar_one_or_none()


def _read_plan(session: Session, scan_id: uuid.UUID, organization_id: uuid.UUID) -> ScanPlan | None:
    """Build the plan from the scan row and the approved scope, primary hostname first."""
    row = session.execute(
        select(Scan.requested_by_user_id, Organization.slug)
        .join(Organization, Organization.id == Scan.organization_id)
        .where(Scan.id == scan_id, Scan.organization_id == organization_id)
    ).one_or_none()
    if row is None:
        return None
    scope = session.execute(
        select(ScanScope.asset_id, ScanScope.hostname)
        .where(ScanScope.scan_id == scan_id, ScanScope.organization_id == organization_id)
        .order_by(case((ScanScope.role == "primary", 0), else_=1), ScanScope.asset_id)
    ).all()
    return ScanPlan(
        scan_id=scan_id,
        organization_id=organization_id,
        organization_slug=row.slug,
        requested_by_user_id=row.requested_by_user_id,
        targets=tuple(ScanTarget(asset_id=asset_id, hostname=hostname) for asset_id, hostname in scope),
    )


def _unscannable_reason(session: Session, plan: ScanPlan) -> str | None:
    """Re-verify every asset behind the approved scope, immediately before scanning."""
    if not plan.targets:
        return SCAN_ERROR_ASSET_NOT_SCANNABLE
    assets = {
        asset.id: asset
        for asset in session.scalars(select(Asset).where(Asset.id.in_([target.asset_id for target in plan.targets])))
    }
    for target in plan.targets:
        asset = assets.get(target.asset_id)
        if (
            asset is None
            or asset.deleted_at is not None
            or asset.verification_status != "verified"
            or asset.hostname != target.hostname
        ):
            return SCAN_ERROR_ASSET_NOT_SCANNABLE
    return None


def claim_scan(scan_id: uuid.UUID, organization_id: uuid.UUID) -> Claim:
    """Move a queued scan to `running` and read its approved scope.

    Returns `Claim(plan=None)` when the scan is not queued: a duplicate or
    redelivered message, a cancelled scan, or an id that does not exist.
    """
    try:
        with worker_session_scope(organization_id) as session:
            claimed = rowcount(
                session.execute(
                    update(Scan)
                    .where(
                        Scan.id == scan_id,
                        Scan.organization_id == organization_id,
                        Scan.status == "queued",
                        Scan.cancel_requested_at.is_(None),
                    )
                    .values(
                        status="running",
                        started_at=func.now(),
                        heartbeat_at=func.now(),
                        updated_at=func.now(),
                    )
                )
            )
            if not claimed:
                return Claim(plan=None)
            plan = _read_plan(session, scan_id, organization_id)
            if plan is None:  # pragma: no cover - the row was just updated in this transaction
                return Claim(plan=None)
            return Claim(plan=plan, asset_error=_unscannable_reason(session, plan))
    except Exception as exc:
        if is_transient_database_error(exc):
            raise TransientScanError("the scan could not be claimed") from exc
        raise


# ------------------------------------------------------------------ endings


def _audit(
    session: Session,
    plan: ScanPlan,
    *,
    action: str,
    meta: dict[str, Any],
) -> None:
    record(
        session,
        action=action,
        organization_id=plan.organization_id,
        organization_slug=plan.organization_slug,
        actor_user_id=None,
        actor_role=WORKER_ACTOR_ROLE,
        resource_type="scan",
        resource_id=plan.scan_id,
        meta=meta,
        source=WORKER_SOURCE,
    )


def _end_cancelled(session: Session, plan: ScanPlan, scan: Scan) -> None:
    scan.status = OUTCOME_CANCELLED
    scan.finished_at = _utc_now()
    scan.error = None
    finish_unfinished_jobs(session, plan, error="cancelled")
    release_scope(session, scan_id=plan.scan_id, organization_id=plan.organization_id)
    _audit(session, plan, action="scan.cancelled", meta={"reason": "cancel_requested", "stage": "worker"})
    notify(
        session,
        plan,
        kind="scan_cancelled",
        title="Assessment cancelled",
        body=f"The assessment of {plan.primary_hostname} was cancelled.",
        payload={"scan_id": plan.scan_id, "status": OUTCOME_CANCELLED},
    )


def _end_failed(session: Session, plan: ScanPlan, scan: Scan, *, error: str) -> None:
    scan.status = OUTCOME_FAILED
    scan.finished_at = _utc_now()
    scan.error = error
    finish_unfinished_jobs(session, plan, error=error)
    release_scope(session, scan_id=plan.scan_id, organization_id=plan.organization_id)
    _audit(session, plan, action="scan.failed", meta={"reason": error})
    notify(
        session,
        plan,
        kind="scan_failed",
        title="Assessment failed",
        body=f"The assessment of {plan.primary_hostname} could not be completed ({error}).",
        payload={"scan_id": plan.scan_id, "status": OUTCOME_FAILED, "error": error},
    )


def abort_scan(plan: ScanPlan, *, error: str | None) -> str | None:
    """End a running scan without storing a result.

    `error=None` means the assessment was cancelled. A cancellation request
    that arrived while the assessment ran wins over any other reason.
    Returns the new status, or `None` when the scan was no longer running.
    """
    with worker_session_scope(plan.organization_id) as session:
        scan = _lock_scan(session, plan.scan_id, plan.organization_id)
        if scan is None or scan.status != "running":
            return None
        if error is None or scan.cancel_requested_at is not None:
            _end_cancelled(session, plan, scan)
            return OUTCOME_CANCELLED
        _end_failed(session, plan, scan, error=error)
        return OUTCOME_FAILED


def fail_queued_scan(scan_id: uuid.UUID, organization_id: uuid.UUID, *, error: str) -> bool:
    """Fail a scan that never started, so that it does not wait for a worker forever."""
    with worker_session_scope(organization_id) as session:
        scan = _lock_scan(session, scan_id, organization_id)
        if scan is None or scan.status != "queued":
            return False
        plan = _read_plan(session, scan_id, organization_id)
        if plan is None:  # pragma: no cover - the row is locked in this transaction
            return False
        _end_failed(session, plan, scan, error=error)
        return True


def _complete_once(plan: ScanPlan, result: ScanResult) -> str:
    with worker_session_scope(plan.organization_id) as session:
        scan = _lock_scan(session, plan.scan_id, plan.organization_id)
        if scan is None or scan.status != "running":
            # The reconciliation already failed it, or it was cancelled by the
            # organization deletion. Nothing is stored.
            return OUTCOME_SKIPPED
        if scan.cancel_requested_at is not None:
            _end_cancelled(session, plan, scan)
            return OUTCOME_CANCELLED
        counts = persist_result(session, plan, result)
        sync_jobs(session, plan, result)
        scan.status = OUTCOME_COMPLETED
        scan.finished_at = _utc_now()
        scan.heartbeat_at = _utc_now()
        scan.error = None
        scan.summary = build_summary(result, counts)
        scan.observations = build_observations(result)
        release_scope(session, scan_id=plan.scan_id, organization_id=plan.organization_id)
        _audit(
            session,
            plan,
            action="scan.completed",
            meta={
                "findings": counts.findings_total,
                "findings_new": counts.findings_new,
                "findings_reopened": counts.findings_reopened,
                "components": counts.components,
                "hostnames": list(plan.hostnames),
                "truncated_by_deadline": result.truncated_by_deadline,
            },
        )
        payload = {
            "scan_id": plan.scan_id,
            "status": OUTCOME_COMPLETED,
            "findings": counts.findings_total,
            "posture_score": scan.summary["posture_score"],
        }
        if scan.configuration.get("trigger") == "schedule":
            _notify_changes(session, plan, counts, payload)
        else:
            notify(
                session,
                plan,
                kind="scan_completed",
                title="Assessment completed",
                body=(
                    f"The assessment of {plan.primary_hostname} finished with "
                    f"{counts.findings_total} finding{'s' if counts.findings_total != 1 else ''}."
                ),
                payload=payload,
            )
        _notify_new_critical_findings(session, plan)
        return OUTCOME_COMPLETED


def _notify_changes(session: Session, plan: ScanPlan, counts: PersistenceCounts, payload: dict[str, Any]) -> None:
    """A scheduled assessment is announced only when it differs from the one before it."""
    changes = {
        "new": counts.findings_new,
        "detected again": counts.findings_returned,
        "no longer detected": counts.findings_absent,
    }
    parts = [f"{count} {label}" for label, count in changes.items() if count]
    if not parts:
        return
    notify(
        session,
        plan,
        kind="monitor_changes",
        title="Changes detected",
        body=f"Findings of {plan.primary_hostname} since the last assessment: {', '.join(parts)}.",
        payload=payload,
    )


def _notify_new_critical_findings(session: Session, plan: ScanPlan) -> None:
    """One further notification when this assessment is the first to report a critical finding."""
    findings = session.execute(
        select(Finding.id, Finding.title)
        .where(
            Finding.organization_id == plan.organization_id,
            Finding.first_scan_id == plan.scan_id,
            Finding.severity == "critical",
        )
        .order_by(Finding.title)
    ).all()
    if not findings:
        return
    payload: dict[str, Any] = {"scan_id": plan.scan_id, "critical_findings": len(findings)}
    if len(findings) == 1:
        payload["finding_id"] = findings[0].id
        title, body = "New critical finding", f"{plan.primary_hostname}: {findings[0].title}."
    else:
        title = "New critical findings"
        body = f"The assessment of {plan.primary_hostname} reported {len(findings)} new critical findings."
    notify(session, plan, kind="critical_finding", title=title, body=body, payload=payload)


def complete_scan(plan: ScanPlan, result: ScanResult) -> str:
    """Store the result of a finished assessment, retrying only the store step."""
    for attempt in range(1, PERSIST_ATTEMPTS + 1):
        try:
            return _complete_once(plan, result)
        except Exception as exc:
            if attempt == PERSIST_ATTEMPTS or not is_transient_database_error(exc):
                raise
            logger.warning(
                "storing the result of scan %s failed (attempt %s of %s): %s",
                plan.scan_id,
                attempt,
                PERSIST_ATTEMPTS,
                exc,
            )
            time.sleep(PERSIST_RETRY_SECONDS * attempt)
    raise AssertionError("unreachable")  # pragma: no cover


# ------------------------------------------------------------------ the assessment


def execute_scan(
    scan_id: uuid.UUID,
    organization_id: uuid.UUID,
    *,
    settings: Settings | None = None,
    dependencies: ScannerDependencies | None = None,
) -> str:
    """Run one scan to its end. Returns the outcome; never raises for a scan-level failure."""
    settings = settings or get_settings()
    dependencies = dependencies or default_dependencies(settings)
    claim = claim_scan(scan_id, organization_id)
    if claim.plan is None:
        logger.info("scan %s is not queued; nothing to do", scan_id)
        return OUTCOME_SKIPPED
    plan = claim.plan
    if claim.asset_error is not None:
        logger.warning("scan %s refused: %s", scan_id, claim.asset_error)
        abort_scan(plan, error=claim.asset_error)
        return OUTCOME_FAILED

    clear_dispatched(plan.scan_id, settings=settings)
    sink = ScanProgressSink(plan)
    heartbeat = ScanHeartbeat(sink, interval_seconds=settings.SCAN_HEARTBEAT_INTERVAL_SECONDS)
    heartbeat.start()
    try:
        result = run_assessment(
            [Target(hostname) for hostname in plan.hostnames],
            scope=Scope(plan.hostnames),
            resolver=dependencies.resolver,
            budgets=assessment_budgets(settings),
            policy=dependencies.policy,
            connect=dependencies.connect,
            ssl_context=dependencies.ssl_context,
            tls_ca_data=dependencies.tls_ca_data,
            progress=sink,
            cancel=sink.cancel_requested,
        )
    except ScanCancelled:
        abort_scan(plan, error=None)
        return OUTCOME_CANCELLED
    except EgressDenied as exc:
        logger.warning("scan %s refused by the egress policy: %s", scan_id, exc.reason)
        abort_scan(plan, error=f"egress_denied:{exc.reason}")
        return OUTCOME_FAILED
    except ScannerError as exc:
        logger.warning("scan %s could not run: %s", scan_id, exc.reason)
        abort_scan(plan, error=exc.reason)
        return OUTCOME_FAILED
    except SoftTimeLimitExceeded:
        logger.warning("scan %s exceeded its time limit", scan_id)
        abort_scan(plan, error=SCAN_ERROR_TIME_LIMIT)
        return OUTCOME_FAILED
    except Exception:
        logger.exception("scan %s failed unexpectedly", scan_id)
        try:
            abort_scan(plan, error=SCAN_ERROR_INTERNAL)
        except Exception:  # pragma: no cover - the reconciliation fails the scan later
            logger.exception("scan %s could not be marked as failed", scan_id)
        raise
    finally:
        heartbeat.stop()
    try:
        return complete_scan(plan, result)
    except Exception:
        # The assessment is over and the target is never probed again, but the
        # result could not be stored. End the scan now instead of leaving it
        # `running` until the reconciliation mistakes it for a lost worker.
        logger.exception("scan %s could not be stored", scan_id)
        try:
            abort_scan(plan, error=SCAN_ERROR_INTERNAL)
        except Exception:  # pragma: no cover - the reconciliation fails the scan later
            logger.exception("scan %s could not be marked as failed", scan_id)
        raise


def retry_delay(settings: Settings, retries: int) -> float:
    """Exponential backoff with jitter, so that workers do not retry in lockstep."""
    base = float(settings.SCAN_TASK_RETRY_DELAY_SECONDS)
    return base * (2.0**retries) + random.uniform(0.0, base)


# ------------------------------------------------------------------ reconciliation


def _stale_candidates(settings: Settings) -> list[StaleCandidate]:
    """Scans that need attention, across organizations.

    The worker role cannot read another organization's rows, so the candidate
    list comes from `stale_scan_candidates`, a narrow SECURITY DEFINER function
    that returns identifiers only. Every candidate is then re-checked inside
    its own tenant transaction, so correctness never depends on the function.
    """
    session = get_worker_session_factory()()
    try:
        rows = session.execute(
            text(
                "SELECT organization_id, scan_id, status "
                "FROM stale_scan_candidates(:seconds) ORDER BY organization_id, scan_id"
            ),
            {"seconds": settings.SCAN_STALE_AFTER_SECONDS},
        ).all()
    finally:
        session.rollback()
        session.close()
    return [StaleCandidate(organization_id=row[0], scan_id=row[1], status=row[2]) for row in rows]


def _fail_stale_scan(candidate: StaleCandidate, settings: Settings) -> bool:
    with worker_session_scope(candidate.organization_id) as session:
        row = session.execute(
            select(Scan, func.now()).where(Scan.id == candidate.scan_id).with_for_update()
        ).one_or_none()
        if row is None:
            return False
        scan, now = row
        if scan.status != "running":
            return False
        last_seen = scan.heartbeat_at or scan.started_at or scan.created_at
        if last_seen >= now - timedelta(seconds=settings.SCAN_STALE_AFTER_SECONDS):
            return False  # the worker is alive: it heartbeats between check groups
        plan = _read_plan(session, candidate.scan_id, candidate.organization_id)
        if plan is None:  # pragma: no cover - the row is locked in this transaction
            return False
        _end_failed(session, plan, scan, error=SCAN_ERROR_WORKER_LOST)
        return True


def reconcile_stale_scans(
    *,
    settings: Settings | None = None,
    enqueue: Callable[..., str] | None = None,
) -> ReconcileReport:
    """Fail scans whose worker was lost and re-publish queued scans the broker lost.

    A running scan with an old heartbeat is marked failed; its target is not
    probed again. A queued scan whose message is no longer believed to be in
    the queue is published again; a duplicate delivery is refused by the claim
    gate, so this cannot start a second assessment of the same scan.
    """
    settings = settings or get_settings()
    enqueue = enqueue or enqueue_scan
    report = ReconcileReport()
    for candidate in _stale_candidates(settings):
        if candidate.status == "running":
            failed = _fail_stale_scan(candidate, settings)
            report = ReconcileReport(
                examined=report.examined + 1, failed=report.failed + int(failed), requeued=report.requeued
            )
            continue
        if dispatch_marker_present(candidate.scan_id, settings=settings):
            continue
        enqueue(candidate.scan_id, candidate.organization_id, settings=settings)
        report = ReconcileReport(examined=report.examined + 1, failed=report.failed, requeued=report.requeued + 1)
    return report


# ------------------------------------------------------------------ Celery tasks


@celery_app.task(  # type: ignore[untyped-decorator]  # Celery ships no type information
    bind=True,
    name=RUN_SCAN_TASK,
    acks_late=True,
    reject_on_worker_lost=True,
    soft_time_limit=_SETTINGS.SCAN_SOFT_TIME_LIMIT_SECONDS,
    time_limit=_SETTINGS.SCAN_HARD_TIME_LIMIT_SECONDS,
)
def run_scan(self: Task, scan_id: str, organization_id: str) -> str:
    """Assess one scan. Idempotent: a redelivered message finds nothing to claim."""
    settings = get_settings()
    identifiers = (uuid.UUID(scan_id), uuid.UUID(organization_id))
    try:
        return execute_scan(*identifiers, settings=settings)
    except TransientScanError as exc:
        if self.request.retries >= settings.SCAN_TASK_MAX_RETRIES:
            logger.error("scan %s could not be claimed after %s attempts", scan_id, self.request.retries)
            fail_queued_scan(*identifiers, error=SCAN_ERROR_WORKER_UNAVAILABLE)
            raise
        # `retry` publishes a new message and raises; `from None` keeps the
        # chain short because the original database error is already the cause.
        raise self.retry(
            exc=exc,
            countdown=retry_delay(settings, self.request.retries),
            max_retries=settings.SCAN_TASK_MAX_RETRIES,
        ) from None


@celery_app.task(name=RECONCILE_SCANS_TASK, acks_late=True)  # type: ignore[untyped-decorator]  # Celery ships no type information
def reconcile_stale_scans_task() -> dict[str, int]:
    """The periodic sweep. Returns the counts so that the worker log shows what it did."""
    try:
        report = reconcile_stale_scans()
    except BrokerUnavailable:  # pragma: no cover - the next sweep tries again
        logger.warning("the stale-scan reconciliation could not publish to the broker")
        raise
    logger.info("stale-scan reconciliation", extra={"task": RECONCILE_SCANS_TASK, **asdict(report)})
    return asdict(report)


__all__ = [
    "OUTCOME_CANCELLED",
    "OUTCOME_COMPLETED",
    "OUTCOME_FAILED",
    "OUTCOME_SKIPPED",
    "Claim",
    "ReconcileReport",
    "ScannerDependencies",
    "StaleCandidate",
    "TransientScanError",
    "abort_scan",
    "assessment_budgets",
    "claim_scan",
    "complete_scan",
    "default_dependencies",
    "execute_scan",
    "fail_queued_scan",
    "reconcile_stale_scans",
    "reconcile_stale_scans_task",
    "retry_delay",
    "run_scan",
]
