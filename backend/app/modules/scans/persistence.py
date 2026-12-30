"""Storing what an assessment found (WP5-B).

Everything here runs inside the worker's tenant-scoped transaction and is
called only from the completion path, after the scan row has been locked and
its state checked. A cancelled or failed scan therefore stores no finding and
no component: there is no code path that writes one outside `persist_result`,
and `persist_result` is only reached for a scan that is still `running` with no
cancellation request.

Deduplication: one row per `(organization, asset, fingerprint)`, where the
fingerprint is the SHA-256 of `rule id | hostname | discriminator`. A finding
that a later assessment sees again is updated in place. A finding marked as a
false positive is reopened when its evidence changed, because the decision was
made about different evidence. A finding whose rule was assessed and did not
fire is marked `detected_in_latest = false`; a rule that could not be assessed
leaves its findings untouched, because absence of evidence is not evidence of
absence.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, cast

from sqlalchemy import select, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.constants import (
    MAX_SCAN_OBSERVATIONS,
    MAX_SCAN_OBSERVATIONS_BYTES,
    TERMINAL_JOB_STATUSES,
)
from app.core.security import sha256_hex
from app.db.helpers import rowcount
from app.modules.assets.models import AssetComponent
from app.modules.findings.models import Finding, FindingEvent
from app.modules.notifications.models import Notification
from app.modules.scans.models import ScanJob, ScanScope
from app.scanner.checks import GROUP_ORDER
from app.scanner.models import HostResult, JobResult, ScanResult
from app.scanner.posture import posture_score
from app.scanner.rules import get_rule

SEVERITIES = ("critical", "high", "medium", "low", "info")
COMPONENT_GROUP = "metadata"
REOPENED_NOTE = "The evidence changed in a later assessment."


@dataclass(frozen=True)
class ScanTarget:
    """One approved hostname and the asset it belongs to."""

    asset_id: uuid.UUID
    hostname: str


@dataclass(frozen=True)
class ScanPlan:
    """What the worker needs to run one scan, read from the approved scope."""

    scan_id: uuid.UUID
    organization_id: uuid.UUID
    organization_slug: str
    requested_by_user_id: uuid.UUID | None
    targets: tuple[ScanTarget, ...]

    @property
    def hostnames(self) -> tuple[str, ...]:
        return tuple(target.hostname for target in self.targets)

    @property
    def primary_hostname(self) -> str:
        """The hostname of the asset the scan was started for; a scope without targets has none."""
        return self.targets[0].hostname if self.targets else ""

    def asset_for(self, hostname: str) -> uuid.UUID | None:
        for target in self.targets:
            if target.hostname == hostname:
                return target.asset_id
        return None


@dataclass(frozen=True)
class PersistenceCounts:
    findings_new: int = 0
    findings_updated: int = 0
    findings_reopened: int = 0
    findings_returned: int = 0
    findings_absent: int = 0
    components: int = 0

    @property
    def findings_total(self) -> int:
        return self.findings_new + self.findings_updated


# ------------------------------------------------------------------ helpers


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _json_default(value: Any) -> Any:
    """How a value JSON does not know becomes JSON: a timestamp stays ISO 8601."""
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def json_safe(value: Any) -> Any:
    """A copy of `value` with only JSON types (UUIDs and datetimes become strings)."""
    return json.loads(json.dumps(value, default=_json_default))


def fingerprint(rule_id: str, hostname: str, discriminator: str) -> str:
    """The deduplication key of one observation."""
    return sha256_hex(f"{rule_id}|{hostname}|{discriminator}")


def evidence_hash(evidence: dict[str, Any]) -> str:
    """A stable hash of the stored evidence, used to notice a changed observation."""
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return sha256_hex(canonical)


def references(rule_id: str) -> list[dict[str, str]]:
    return [{"name": reference.name, "url": reference.url} for reference in get_rule(rule_id).references]


def host_was_assessed(host: HostResult) -> bool:
    """True when at least one check group of the hostname ran to completion."""
    return any(job.status == "completed" for job in host.jobs)


def _assessed_rules(host: HostResult) -> set[str] | None:
    """The rules whose absence in this result is evidence of absence.

    `None` means "every rule in the catalog": the hostname was assessed and
    nothing was recorded as not assessed. An empty set means that no rule of
    the hostname was assessed, so no finding may be marked as absent.
    """
    if not host_was_assessed(host):
        return set()
    unassessed = {rule_id for entry in host.not_assessed for rule_id in entry.rules}
    return None if not unassessed else _all_rule_ids() - unassessed


def _all_rule_ids() -> set[str]:
    from app.scanner.rules import all_rules

    return {rule.id for rule in all_rules()}


# ------------------------------------------------------------------ scan jobs


def create_jobs(session: Session, *, scan_id: uuid.UUID, organization_id: uuid.UUID, hostnames: tuple[str, ...]) -> int:
    """Write the planned job rows (one per hostname and check group) as `queued`."""
    now = _utc_now()
    rows = [
        {
            "id": uuid.uuid4(),
            "organization_id": organization_id,
            "scan_id": scan_id,
            "hostname": hostname,
            "check_group": group,
            "status": "queued",
            "attempt": 0,
            "created_at": now,
            "updated_at": now,
        }
        for hostname in hostnames
        for group in GROUP_ORDER
    ]
    session.execute(pg_insert(ScanJob), rows)
    return len(rows)


def _upsert_jobs(session: Session, plan: ScanPlan, rows: list[dict[str, Any]], *, started: bool) -> None:
    for row in rows:
        statement = pg_insert(ScanJob).values(
            id=uuid.uuid4(),
            organization_id=plan.organization_id,
            scan_id=plan.scan_id,
            attempt=1 if started else 0,
            **row,
        )
        if started:
            statement = statement.on_conflict_do_update(
                constraint="uq_scan_jobs_scan_id",
                set_={
                    "status": "running",
                    "attempt": ScanJob.attempt + 1,
                    "started_at": row["started_at"],
                    "finished_at": None,
                    "duration_ms": None,
                    "error": None,
                    "updated_at": row["updated_at"],
                },
            )
        else:
            statement = statement.on_conflict_do_update(
                constraint="uq_scan_jobs_scan_id",
                set_={
                    "status": row["status"],
                    "finished_at": row["finished_at"],
                    "duration_ms": row["duration_ms"],
                    "error": row["error"],
                    "updated_at": row["updated_at"],
                },
            )
        session.execute(statement)


def record_job_started(session: Session, plan: ScanPlan, host: str, group: str) -> None:
    """Mark one check group as running."""
    now = _utc_now()
    _upsert_jobs(
        session, plan, [{"hostname": host, "check_group": group, "started_at": now, "updated_at": now}], started=True
    )


def record_job_result(session: Session, plan: ScanPlan, job: JobResult) -> None:
    """Store the outcome of one check group."""
    now = _utc_now()
    _upsert_jobs(
        session,
        plan,
        [
            {
                "hostname": job.host,
                "check_group": job.check_group,
                "status": job.status,
                "finished_at": now,
                "duration_ms": job.duration_ms,
                "error": job.error,
                "updated_at": now,
            }
        ],
        started=False,
    )


def sync_jobs(session: Session, plan: ScanPlan, result: ScanResult) -> None:
    """Write the final state of every job from the assessment result."""
    for host in result.hosts:
        for job in host.jobs:
            record_job_result(session, plan, job)


def finish_unfinished_jobs(session: Session, plan: ScanPlan, *, error: str) -> int:
    """Close every job that never reached a terminal state (a scan that was stopped)."""
    return rowcount(
        session.execute(
            update(ScanJob)
            .where(
                ScanJob.scan_id == plan.scan_id,
                ScanJob.organization_id == plan.organization_id,
                ScanJob.status.notin_(TERMINAL_JOB_STATUSES),
            )
            .values(status="skipped", error=error, finished_at=_utc_now(), updated_at=_utc_now())
        )
    )


# ------------------------------------------------------------------ the scope


def release_scope(session: Session, *, scan_id: uuid.UUID, organization_id: uuid.UUID) -> int:
    """Release the hostnames the scan holds, so that a new scan may use them."""
    return rowcount(
        session.execute(
            update(ScanScope)
            .where(
                ScanScope.scan_id == scan_id,
                ScanScope.organization_id == organization_id,
                ScanScope.released_at.is_(None),
            )
            .values(released_at=_utc_now())
        )
    )


# ------------------------------------------------------------------ notifications


def notify_user(
    session: Session,
    *,
    organization_id: uuid.UUID,
    user_id: uuid.UUID | None,
    kind: str,
    title: str,
    body: str,
    payload: dict[str, Any],
) -> None:
    """Add one notification for one user. A missing user (deleted account) gets none."""
    if user_id is None:
        return
    session.execute(
        pg_insert(Notification).values(
            id=uuid.uuid4(),
            organization_id=organization_id,
            user_id=user_id,
            type=kind,
            title=title,
            body=body,
            payload=json_safe(payload),
            created_at=_utc_now(),
        )
    )


def notify(
    session: Session,
    plan: ScanPlan,
    *,
    kind: str,
    title: str,
    body: str,
    payload: dict[str, Any],
) -> None:
    """Tell the user who requested the scan what happened."""
    notify_user(
        session,
        organization_id=plan.organization_id,
        user_id=plan.requested_by_user_id,
        kind=kind,
        title=title,
        body=body,
        payload=payload,
    )


# ------------------------------------------------------------------ results


def build_summary(result: ScanResult, counts: PersistenceCounts) -> dict[str, Any]:
    """The stored summary of one assessment: what ran, what was found, and the posture score."""
    by_severity = dict.fromkeys(SEVERITIES, 0)
    for host in result.hosts:
        for candidate in host.findings:
            severity = get_rule(candidate.rule_id).severity
            by_severity[severity] = by_severity.get(severity, 0) + 1
    summary = {
        "rule_catalog_version": result.rule_catalog_version,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "duration_ms": result.duration_ms,
        "truncated_by_deadline": result.truncated_by_deadline,
        "requests": {
            "http": result.http_requests,
            "tls": result.tls_handshakes,
            "dns": result.dns_queries,
        },
        "hosts": [
            {
                "hostname": host.hostname,
                "assessed": host_was_assessed(host),
                "https_available": host.https_available,
                "final_url": host.final_url,
                "findings": len(host.findings),
                "not_assessed": len(host.not_assessed),
            }
            for host in result.hosts
        ],
        "findings": {
            "total": counts.findings_total,
            "new": counts.findings_new,
            "updated": counts.findings_updated,
            "reopened": counts.findings_reopened,
            # Against the assessment before this one: detected again, and not detected any more.
            "returned": counts.findings_returned,
            "absent": counts.findings_absent,
            "by_severity": by_severity,
        },
        "components": counts.components,
        "posture_score": posture_score(by_severity),
    }
    return cast("dict[str, Any]", json_safe(summary))


def build_observations(result: ScanResult) -> list[Any]:
    """The observations and the not-assessed records of one assessment, bounded."""
    items: list[Any] = []
    size = 0
    dropped = 0
    for host in result.hosts:
        entries: list[dict[str, Any]] = [
            {"host": host.hostname, "kind": "observation", "detail": {"kind": item.kind, **item.detail}}
            for item in host.observations
        ]
        entries.extend(
            {
                "host": host.hostname,
                "kind": "not_assessed",
                "detail": {"check_group": entry.check_group, "reason": entry.reason, "rules": list(entry.rules)},
            }
            for entry in host.not_assessed
        )
        for entry in entries:
            encoded = json.dumps(json_safe(entry), default=str)
            if len(items) >= MAX_SCAN_OBSERVATIONS or size + len(encoded) > MAX_SCAN_OBSERVATIONS_BYTES:
                dropped += 1
                continue
            items.append(json_safe(entry))
            size += len(encoded)
    if dropped:
        items.append({"host": None, "kind": "truncated", "detail": {"dropped": dropped}})
    return items


def persist_result(session: Session, plan: ScanPlan, result: ScanResult) -> PersistenceCounts:
    """Store the findings and components of a completed assessment.

    The caller holds the lock on the scan row and has checked that the scan is
    still running with no cancellation request; the transaction commits with
    that lock held, so nothing here can outlive a cancellation.
    """
    new = updated = reopened = returned = absent = components = 0
    now = _utc_now()
    for host in result.hosts:
        asset_id = plan.asset_for(host.hostname)
        if asset_id is None:  # pragma: no cover - the runner only reports approved hostnames
            continue
        assessed = _assessed_rules(host)
        seen = {fingerprint(item.rule_id, host.hostname, item.discriminator) for item in host.findings}
        added, changed, opened, back = _persist_findings(session, plan, asset_id, host, now)
        new += added
        updated += changed
        reopened += opened
        returned += back
        if assessed is None or assessed:
            absent += _mark_findings_absent(session, plan, asset_id, assessed, seen)
        components += _persist_components(session, plan, asset_id, host, now)
    return PersistenceCounts(
        findings_new=new,
        findings_updated=updated,
        findings_reopened=reopened,
        findings_returned=returned,
        findings_absent=absent,
        components=components,
    )


def _persist_findings(
    session: Session,
    plan: ScanPlan,
    asset_id: uuid.UUID,
    host: HostResult,
    now: datetime,
) -> tuple[int, int, int, int]:
    existing = {
        finding.fingerprint: finding
        for finding in session.scalars(
            select(Finding)
            .where(Finding.organization_id == plan.organization_id, Finding.asset_id == asset_id)
            .with_for_update()
        )
    }
    new = updated = reopened = returned = 0
    for candidate in host.findings:
        rule = get_rule(candidate.rule_id)
        key = fingerprint(candidate.rule_id, host.hostname, candidate.discriminator)
        evidence = json_safe(candidate.evidence)
        digest = evidence_hash(evidence)
        row = existing.get(key)
        if row is None:
            row = Finding(
                organization_id=plan.organization_id,
                asset_id=asset_id,
                first_scan_id=plan.scan_id,
                last_scan_id=plan.scan_id,
                rule_id=rule.id,
                rule_version=rule.version,
                severity=rule.severity,
                evidence_status=rule.evidence_status,
                triage_status="open",
                title=rule.title,
                description=rule.description,
                evidence=evidence,
                remediation=rule.remediation,
                verification_steps=rule.verification_steps,
                references=references(rule.id),
                fingerprint=key,
                evidence_hash=digest,
                first_seen_at=now,
                last_seen_at=now,
                detected_in_latest=True,
            )
            session.add(row)
            existing[key] = row
            new += 1
            continue
        was_false_positive = row.triage_status == "false_positive"
        previous_hash = row.evidence_hash
        row.last_scan_id = plan.scan_id
        row.last_seen_at = now
        returned += int(not row.detected_in_latest)
        row.detected_in_latest = True
        row.rule_version = rule.version
        row.severity = rule.severity
        row.evidence_status = rule.evidence_status
        row.title = rule.title
        row.description = rule.description
        row.evidence = evidence
        row.remediation = rule.remediation
        row.verification_steps = rule.verification_steps
        row.references = references(rule.id)
        row.evidence_hash = digest
        updated += 1
        if was_false_positive and previous_hash != digest:
            _reopen(session, plan, row, now)
            reopened += 1
    session.flush()
    return new, updated, reopened, returned


def _reopen(session: Session, plan: ScanPlan, row: Finding, now: datetime) -> None:
    """A false positive whose evidence changed is open again, and the change is recorded."""
    previous = row.triage_status
    row.triage_status = "open"
    row.triage_note = None
    row.triaged_by_user_id = None
    row.triaged_at = None
    session.add(
        FindingEvent(
            id=uuid.uuid4(),
            organization_id=plan.organization_id,
            finding_id=row.id,
            actor_user_id=None,
            event_type="evidence_changed",
            previous_status=previous,
            new_status="open",
            note=REOPENED_NOTE,
            created_at=now,
        )
    )


def _mark_findings_absent(
    session: Session,
    plan: ScanPlan,
    asset_id: uuid.UUID,
    assessed: set[str] | None,
    seen: set[str],
) -> int:
    """Mark the findings whose rule was assessed and did not fire as not detected in the latest scan.

    Returns how many the previous assessment had still detected.
    """
    statement = update(Finding).where(
        Finding.organization_id == plan.organization_id,
        Finding.asset_id == asset_id,
        Finding.detected_in_latest.is_(True),
    )
    if seen:
        statement = statement.where(Finding.fingerprint.notin_(seen))
    if assessed is not None:  # a non-empty set: the rules that were assessed
        statement = statement.where(Finding.rule_id.in_(sorted(assessed)))
    return rowcount(session.execute(statement.values(detected_in_latest=False, updated_at=_utc_now())))


def _persist_components(
    session: Session,
    plan: ScanPlan,
    asset_id: uuid.UUID,
    host: HostResult,
    now: datetime,
) -> int:
    if not any(job.check_group == COMPONENT_GROUP and job.status == "completed" for job in host.jobs):
        # The technology metadata could not be read: nothing is known to have changed.
        return 0
    existing = {
        (component.category, component.name): component
        for component in session.scalars(
            select(AssetComponent)
            .where(AssetComponent.organization_id == plan.organization_id, AssetComponent.asset_id == asset_id)
            .with_for_update()
        )
    }
    seen: set[tuple[str, str]] = set()
    for candidate in host.components:
        key = (candidate.category, candidate.name)
        seen.add(key)
        row = existing.get(key)
        evidence = json_safe(candidate.evidence)
        if row is None:
            row = AssetComponent(
                organization_id=plan.organization_id,
                asset_id=asset_id,
                scan_id=plan.scan_id,
                category=candidate.category,
                name=candidate.name,
                version=candidate.version,
                detection_source=candidate.detection_source,
                evidence=evidence,
                first_seen_at=now,
                last_seen_at=now,
                current=True,
            )
            session.add(row)
            existing[key] = row
            continue
        row.scan_id = plan.scan_id
        row.version = candidate.version
        row.detection_source = candidate.detection_source
        row.evidence = evidence
        row.last_seen_at = now
        row.current = True
    session.flush()
    statement = update(AssetComponent).where(
        AssetComponent.organization_id == plan.organization_id,
        AssetComponent.asset_id == asset_id,
        AssetComponent.current.is_(True),
    )
    if seen:
        statement = statement.where(tuple_(AssetComponent.category, AssetComponent.name).notin_(sorted(seen)))
    session.execute(statement.values(current=False, updated_at=_utc_now()))
    return len(seen)


__all__ = [
    "COMPONENT_GROUP",
    "PersistenceCounts",
    "ScanPlan",
    "ScanTarget",
    "build_observations",
    "build_summary",
    "create_jobs",
    "evidence_hash",
    "fingerprint",
    "finish_unfinished_jobs",
    "host_was_assessed",
    "json_safe",
    "notify",
    "notify_user",
    "persist_result",
    "record_job_result",
    "record_job_started",
    "release_scope",
    "sync_jobs",
]
