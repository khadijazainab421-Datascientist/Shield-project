"""What one report prints, read from the database (WP9).

`collect_document` runs inside the worker's tenant-scoped transaction and reads
only what the report shows: the assessment and what it recorded, its approved
scope with the assets behind it, the check groups that ran, the findings whose
most recent observation is the assessment, and the technologies the assessment
detected.

Nothing here is estimated and nothing is recalculated: the posture score is the
one stored with the assessment (decision D2), the counts are the ones the
assessment recorded, and the evidence is the stored evidence. The findings are
the rows `GET /scans/{id}/findings` lists (decision D3): a finding that a later
assessment observed again is not listed here.

The result is a `ReportDocument`, a plain value that `app.modules.reports.pdf`
turns into the PDF without touching the database.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import case, select
from sqlalchemy.orm import Session

from app.core.constants import SEVERITIES
from app.modules.assets.models import Asset, AssetComponent
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization
from app.modules.reports.models import Report
from app.modules.reports.pdf import AssessmentSummary, FindingEntry, HostEntry, ReportDocument
from app.modules.scans.models import Scan, ScanJob, ScanScope
from app.scanner.checks import GROUP_ORDER

# The order of the findings section: the most severe first, as in `GET /scans/{id}/findings`.
_SEVERITY_RANK = {severity: rank for rank, severity in enumerate(SEVERITIES)}
_GROUP_RANK = {group: rank for rank, group in enumerate(GROUP_ORDER)}
# The request counters of the stored summary, with the labels the report prints.
_REQUEST_LABELS = (("HTTP requests", "http"), ("TLS handshakes", "tls"), ("DNS queries", "dns"))


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _count(value: Any) -> int:
    """A non-negative counter of the stored summary; anything else counts zero."""
    return max(0, int(value)) if isinstance(value, int) and not isinstance(value, bool) else 0


def _optional_int(value: Any) -> int | None:
    return int(value) if isinstance(value, int) and not isinstance(value, bool) else None


def _optional_text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _observations(observations: Any) -> tuple[tuple[tuple[str, str, str], ...], int | None]:
    """The not-assessed records and the number of observations that were not stored."""
    not_assessed: list[tuple[str, str, str]] = []
    dropped = 0
    if isinstance(observations, list):
        for entry in observations:
            if not isinstance(entry, dict):
                continue
            detail = _mapping(entry.get("detail"))
            if entry.get("kind") == "not_assessed":
                not_assessed.append(
                    (
                        str(entry.get("host") or "the assessment"),
                        str(detail.get("check_group") or "a check"),
                        str(detail.get("reason") or "no reason was recorded"),
                    )
                )
            elif entry.get("kind") == "truncated":
                dropped += _count(detail.get("dropped"))
    return tuple(not_assessed), dropped or None


def _assessment(scan: Scan) -> AssessmentSummary:
    """The stored summary of the assessment, exactly as the worker wrote it."""
    summary = _mapping(scan.summary)
    findings = _mapping(summary.get("findings"))
    by_severity = findings.get("by_severity")
    recorded_by_severity = (
        tuple((severity, _count(by_severity.get(severity))) for severity in SEVERITIES)
        if isinstance(by_severity, dict)
        else None
    )
    requests = _mapping(summary.get("requests"))
    not_assessed, truncated = _observations(scan.observations)
    deadline = summary.get("truncated_by_deadline")
    return AssessmentSummary(
        scan_id=scan.id,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        duration_ms=_optional_int(summary.get("duration_ms")),
        rule_catalog_version=_optional_text(summary.get("rule_catalog_version")),
        truncated_by_deadline=deadline if isinstance(deadline, bool) else None,
        requests=tuple((label, _count(requests.get(key))) for label, key in _REQUEST_LABELS),
        posture_score=_optional_int(summary.get("posture_score")),
        recorded_total=_optional_int(findings.get("total")),
        recorded_by_severity=recorded_by_severity,
        not_assessed=not_assessed,
        observations_truncated=truncated,
    )


def _scheme(final_url: str | None, fallback: str) -> str:
    """The scheme the hostname was assessed with: the final URL's, else the asset's current one."""
    if final_url:
        scheme = urlsplit(final_url).scheme.lower()
        if scheme in {"http", "https"}:
            return scheme
    return fallback


def _hosts(session: Session, scan: Scan, organization_id: uuid.UUID, summary: dict[str, Any]) -> tuple[HostEntry, ...]:
    """Every hostname of the approved scope, primary first, with its jobs and technologies."""
    jobs: dict[str, list[tuple[str, str]]] = {}
    for hostname, group, status in session.execute(
        select(ScanJob.hostname, ScanJob.check_group, ScanJob.status).where(
            ScanJob.scan_id == scan.id, ScanJob.organization_id == organization_id
        )
    ).all():
        jobs.setdefault(hostname, []).append((group, status))
    for entries in jobs.values():
        entries.sort(key=lambda entry: (_GROUP_RANK.get(entry[0], len(GROUP_ORDER)), entry[0]))

    components: dict[str, list[tuple[str, str, str, str]]] = {}
    for hostname, category, name, version, source in session.execute(
        select(
            Asset.hostname,
            AssetComponent.category,
            AssetComponent.name,
            AssetComponent.version,
            AssetComponent.detection_source,
        )
        .join(Asset, Asset.id == AssetComponent.asset_id)
        .where(AssetComponent.scan_id == scan.id, AssetComponent.organization_id == organization_id)
        # Byte order, whatever the database collation, so the order is the same everywhere.
        .order_by(AssetComponent.category.collate("C"), AssetComponent.name.collate("C"), AssetComponent.id)
    ).all():
        components.setdefault(hostname, []).append((category, name, version or "", source))

    stored_hosts = summary.get("hosts")
    stored = {
        str(item.get("hostname")): item
        for item in (stored_hosts if isinstance(stored_hosts, list) else [])
        if isinstance(item, dict) and item.get("hostname") is not None
    }
    rows = session.execute(
        select(ScanScope, Asset)
        .join(Asset, Asset.id == ScanScope.asset_id)
        .where(ScanScope.scan_id == scan.id, ScanScope.organization_id == organization_id)
        .order_by(case((ScanScope.role == "primary", 0), else_=1), ScanScope.hostname)
    ).all()

    hosts: list[HostEntry] = []
    for scope, asset in rows:
        host_summary = _mapping(stored.get(scope.hostname))
        final_url = _optional_text(host_summary.get("final_url"))
        assessed = host_summary.get("assessed")
        host_jobs = tuple(jobs.get(scope.hostname, ()))
        hosts.append(
            HostEntry(
                hostname=scope.hostname,
                role=scope.role,
                asset_name=asset.name,
                asset_type=asset.type,
                scheme=_scheme(final_url, asset.scheme),
                asset_deleted=asset.deleted_at is not None,
                final_url=final_url,
                assessed=(
                    assessed
                    if isinstance(assessed, bool)
                    else any(status == "completed" for _group, status in host_jobs)
                ),
                jobs=host_jobs,
                components=tuple(components.get(scope.hostname, ())),
            )
        )
    return tuple(hosts)


def _references(items: Any) -> tuple[tuple[str, str], ...]:
    """The stored references as `(name, url)` pairs; an entry of another shape is printed as it is stored."""
    if not isinstance(items, list):
        return ()
    result: list[tuple[str, str]] = []
    for item in items:
        if isinstance(item, dict):
            name, url = item.get("name"), item.get("url")
            if isinstance(name, str) or isinstance(url, str):
                result.append((str(name or ""), str(url or "")))
                continue
        result.append((json.dumps(item, ensure_ascii=False, default=str), ""))
    return tuple(result)


def _findings(session: Session, scan: Scan, organization_id: uuid.UUID) -> tuple[FindingEntry, ...]:
    """The findings whose most recent observation is this assessment, most severe first."""
    rows = session.execute(
        select(Finding, Asset.hostname)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(
            Finding.organization_id == organization_id,
            Finding.last_scan_id == scan.id,
            Asset.organization_id == organization_id,
        )
        .order_by(case(_SEVERITY_RANK, value=Finding.severity), Finding.last_seen_at.desc(), Finding.id)
    ).all()
    return tuple(
        FindingEntry(
            rule_id=finding.rule_id,
            rule_version=finding.rule_version,
            title=finding.title,
            severity=finding.severity,
            evidence_status=finding.evidence_status,
            triage_status=finding.triage_status,
            hostname=hostname,
            description=finding.description,
            evidence=finding.evidence,
            remediation=finding.remediation,
            verification_steps=finding.verification_steps,
            references=_references(finding.references),
            first_seen_at=finding.first_seen_at,
            last_seen_at=finding.last_seen_at,
        )
        for finding, hostname in rows
    )


def collect_document(
    session: Session,
    *,
    organization_id: uuid.UUID,
    report: Report,
    generated_at: datetime,
) -> ReportDocument | None:
    """Everything the report of `report` prints, or `None` when its assessment is not completed.

    `None` means there is nothing to report: the assessment row is gone (the
    organization or the asset was purged) or it is not in the `completed`
    state. The caller records the report as failed.
    """
    scan = session.scalar(select(Scan).where(Scan.id == report.scan_id, Scan.organization_id == organization_id))
    if scan is None or scan.status != "completed":
        return None
    organization = session.get(Organization, organization_id)
    summary = _mapping(scan.summary)
    return ReportDocument(
        report_id=report.id,
        organization_name=organization.name if organization is not None else "",
        generated_at=generated_at,
        assessment=_assessment(scan),
        hosts=_hosts(session, scan, organization_id, summary),
        findings=_findings(session, scan, organization_id),
    )


__all__ = ["collect_document"]
