"""Storing what an assessment found (WP5-B, plan Sections 5.3 and 5.7).

The functions under test are the only way a finding or a component is written.
They run in the worker's tenant-scoped transaction, so the tests do too.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.constants import MAX_SCAN_OBSERVATIONS, MAX_SCAN_OBSERVATIONS_BYTES, SCAN_JOB_GROUPS
from app.core.security import sha256_hex
from app.modules.assets.models import AssetComponent
from app.modules.findings.models import Finding, FindingEvent
from app.modules.notifications.models import Notification
from app.modules.scans.models import ScanJob
from app.modules.scans.persistence import (
    PersistenceCounts,
    ScanPlan,
    ScanTarget,
    build_observations,
    build_summary,
    evidence_hash,
    fingerprint,
    finish_unfinished_jobs,
    json_safe,
    notify,
    notify_user,
    persist_result,
    record_job_result,
    record_job_started,
)
from app.scanner.checks import GROUP_ORDER
from app.scanner.models import (
    ComponentCandidate,
    FindingCandidate,
    HostResult,
    JobResult,
    NotAssessed,
    Observation,
    ScanResult,
)
from app.scanner.rules import CATALOG_VERSION, get_rule
from app.worker.db import worker_session_scope
from tests.support.factories import now
from tests.support.mailer import RecordingMailer
from tests.support.probes import FakeTxtResolver
from tests.support.worker import ArrangedScan, arrange_scan

pytestmark = pytest.mark.integration

STARTED = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
FINISHED = STARTED + timedelta(seconds=20)


def _plan(arranged: ArrangedScan) -> ScanPlan:
    return ScanPlan(
        scan_id=arranged.scan_id,
        organization_id=arranged.organization_id,
        organization_slug="scan-org",
        requested_by_user_id=arranged.user_id,
        targets=tuple(
            ScanTarget(asset_id=uuid.UUID(asset["id"]), hostname=asset["hostname"]) for asset in arranged.assets
        ),
    )


def _finding(rule_id: str, *, discriminator: str = "", evidence: dict[str, Any] | None = None) -> FindingCandidate:
    return FindingCandidate(
        rule_id=rule_id,
        host="example.com",
        discriminator=discriminator,
        evidence=evidence if evidence is not None else {"header": "strict-transport-security", "present": False},
    )


def _component(name: str, *, category: str = "web_server", version: str | None = "1.25.3") -> ComponentCandidate:
    return ComponentCandidate(
        host="example.com",
        category=category,
        name=name,
        version=version,
        detection_source="server_header",
        evidence={"value": f"{name}/{version}"},
    )


def _result(
    *,
    hostname: str = "example.com",
    findings: Sequence[FindingCandidate] = (),
    components: Sequence[ComponentCandidate] = (),
    jobs: Sequence[JobResult] | None = None,
    not_assessed: Sequence[NotAssessed] = (),
    observations: Sequence[Observation] = (),
    truncated: bool = False,
) -> ScanResult:
    host = HostResult(
        hostname=hostname,
        assessed_url=f"https://{hostname}/",
        final_url=f"https://{hostname}/",
        https_available=True,
    )
    host.findings.extend(findings)
    host.components.extend(components)
    host.not_assessed.extend(not_assessed)
    host.observations.extend(observations)
    host.jobs.extend(
        jobs if jobs is not None else [JobResult(hostname, group, "completed", 12) for group in GROUP_ORDER]
    )
    return ScanResult(
        hosts=[host],
        rule_catalog_version=CATALOG_VERSION,
        started_at=STARTED,
        finished_at=FINISHED,
        duration_ms=20_000,
        http_requests=3,
        tls_handshakes=2,
        dns_queries=5,
        truncated_by_deadline=truncated,
    )


def _findings(admin_session: Session, asset_id: object) -> list[Finding]:
    admin_session.expire_all()
    return list(admin_session.scalars(select(Finding).where(Finding.asset_id == asset_id).order_by(Finding.rule_id)))


def _components(admin_session: Session, asset_id: object) -> list[AssetComponent]:
    admin_session.expire_all()
    return list(
        admin_session.scalars(
            select(AssetComponent)
            .where(AssetComponent.asset_id == asset_id)
            # Byte order, whatever the database collation: `ORDER BY name` alone follows
            # the cluster locale, and CI's PostgreSQL is initialised with `en_US.utf8`,
            # where "nginx" sorts before "WordPress".
            .order_by(AssetComponent.name.collate("C"))
        )
    )


# ------------------------------------------------------------------ keys


def test_the_fingerprint_names_the_rule_the_hostname_and_the_discriminator() -> None:
    value = fingerprint("HTTP-003", "example.com", "")
    assert value == sha256_hex("HTTP-003|example.com|")
    assert len(value) == 64
    assert fingerprint("HTTP-003", "example.com", "") == value
    assert fingerprint("HTTP-004", "example.com", "") != value
    assert fingerprint("HTTP-003", "www.example.com", "") != value
    assert fingerprint("HTTP-003", "example.com", "cookie=session") != value


def test_the_evidence_hash_ignores_key_order_and_notices_a_change() -> None:
    first = evidence_hash({"a": 1, "b": [1, 2], "c": {"x": True}})
    assert first == evidence_hash({"c": {"x": True}, "b": [1, 2], "a": 1})
    assert first != evidence_hash({"a": 1, "b": [2, 1], "c": {"x": True}})
    assert first != evidence_hash({"a": 1, "b": [1, 2], "c": {"x": False}})


def test_json_safe_keeps_only_json_types() -> None:
    value = json_safe({"id": uuid.UUID(int=1), "at": STARTED, "nested": [{"id": uuid.UUID(int=2)}]})
    assert value == {
        "id": "00000000-0000-0000-0000-000000000001",
        "at": "2026-12-03T12:00:00+00:00",
        "nested": [{"id": "00000000-0000-0000-0000-000000000002"}],
    }


# ------------------------------------------------------------------ findings


def test_a_first_assessment_stores_its_findings_with_the_rule_texts(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)
    result = _result(findings=[_finding("HTTP-003"), _finding("HDR-001")])

    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, result)
    assert counts == PersistenceCounts(findings_new=2, findings_updated=0, findings_reopened=0, components=0)

    rows = _findings(admin_session, arranged.assets[0]["id"])
    assert [row.rule_id for row in rows] == ["HDR-001", "HTTP-003"]
    for row in rows:
        catalog = get_rule(row.rule_id)
        assert row.title == catalog.title
        assert row.description == catalog.description
        assert row.remediation == catalog.remediation
        assert row.verification_steps == catalog.verification_steps
        assert row.severity == catalog.severity
        assert row.evidence_status == catalog.evidence_status
        assert row.rule_version == catalog.version
        assert row.references == [{"name": item.name, "url": item.url} for item in catalog.references]
        assert row.organization_id == arranged.organization_id
        assert row.first_scan_id == arranged.scan_id
        assert row.last_scan_id == arranged.scan_id
        assert row.triage_status == "open"
        assert row.detected_in_latest is True
        assert row.fingerprint == fingerprint(row.rule_id, "example.com", "")
        assert row.evidence_hash == evidence_hash(row.evidence)


def test_the_same_observation_updates_one_row(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)
    result = _result(findings=[_finding("HTTP-003")])

    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, result)
    first = _findings(admin_session, arranged.assets[0]["id"])[0]
    first_seen, identifier = first.first_seen_at, first.id

    # A second assessment, with the same observation and different evidence.
    again = _result(findings=[_finding("HTTP-003", evidence={"header": "strict-transport-security", "max_age": 0})])
    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, again)
    assert counts.findings_new == 0
    assert counts.findings_updated == 1

    rows = _findings(admin_session, arranged.assets[0]["id"])
    assert len(rows) == 1
    assert rows[0].id == identifier
    assert rows[0].first_seen_at == first_seen
    assert rows[0].last_seen_at >= first_seen
    assert rows[0].evidence == {"header": "strict-transport-security", "max_age": 0}
    assert rows[0].detected_in_latest is True


def test_a_false_positive_is_reopened_only_when_the_evidence_changed(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)
    result = _result(findings=[_finding("HTTP-003")])
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, result)

    admin_session.execute(
        update(Finding)
        .where(Finding.asset_id == arranged.assets[0]["id"])
        .values(triage_status="false_positive", triage_note="Not applicable", triaged_at=now())
    )
    admin_session.commit()

    # The same evidence again: the decision stands, and no event is written.
    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, result)
    assert counts.findings_reopened == 0
    assert _findings(admin_session, arranged.assets[0]["id"])[0].triage_status == "false_positive"
    assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 0

    # Different evidence: the decision was about something else, so the finding is open again.
    changed = _result(
        findings=[_finding("HTTP-003", evidence={"header": "strict-transport-security", "present": True})]
    )
    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, changed)
    assert counts.findings_reopened == 1

    row = _findings(admin_session, arranged.assets[0]["id"])[0]
    assert row.triage_status == "open"
    assert row.triage_note is None
    assert row.triaged_at is None
    event = admin_session.scalar(select(FindingEvent))
    assert event is not None
    assert event.event_type == "evidence_changed"
    assert event.previous_status == "false_positive"
    assert event.new_status == "open"
    assert event.actor_user_id is None
    assert event.finding_id == row.id


def test_a_finding_whose_rule_was_assessed_and_did_not_fire_is_not_detected_in_the_latest_scan(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)
    asset_id = arranged.assets[0]["id"]
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result(findings=[_finding("HTTP-003"), _finding("HDR-001")]))
    assert all(row.detected_in_latest for row in _findings(admin_session, asset_id))

    # Every group completed and nothing fired: both rules were assessed.
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result())
    assert [row.detected_in_latest for row in _findings(admin_session, asset_id)] == [False, False]

    # Seen again, then a run in which the headers group could not run: the rule
    # was not assessed, so absence of evidence is not evidence of absence.
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result(findings=[_finding("HTTP-003"), _finding("HDR-001")]))
    headers_rules = tuple(rule_id for group in ("headers",) for rule_id in _group_rules(group))
    not_assessed = [NotAssessed("example.com", "headers", "https_unavailable", headers_rules)]
    jobs = [
        JobResult("example.com", group, "not_assessed" if group == "headers" else "completed") for group in GROUP_ORDER
    ]
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result(jobs=jobs, not_assessed=not_assessed))
    assert [row.detected_in_latest for row in _findings(admin_session, asset_id)] == [True, True]

    # One rule of the group could not be judged; the others were assessed.
    partial = [NotAssessed("example.com", "headers", "header_blocked", ("HDR-001",))]
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result(not_assessed=partial))
    assert [row.detected_in_latest for row in _findings(admin_session, asset_id)] == [True, False]


def _group_rules(group: str) -> tuple[str, ...]:
    from app.scanner.checks import CHECKS

    return tuple(CHECKS[group].rules)


def test_a_hostname_that_was_not_assessed_leaves_its_findings_alone(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)
    asset_id = arranged.assets[0]["id"]
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result(findings=[_finding("HTTP-003")]))

    # The name did not resolve: every group is "not assessed".
    jobs = [
        JobResult("example.com", group, "not_assessed", error="resolution_failed:nxdomain") for group in GROUP_ORDER
    ]
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result(jobs=jobs))
    assert _findings(admin_session, asset_id)[0].detected_in_latest is True


# ------------------------------------------------------------------ components


def test_components_are_replaced_by_what_the_latest_assessment_saw(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    """Rows are read in byte order of their names, on a `C` and on a locale database alike."""
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)
    asset_id = arranged.assets[0]["id"]
    nginx = _component("nginx")
    wordpress = _component("WordPress", category="cms", version="6.4.1")

    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, _result(components=[nginx, wordpress]))
    assert counts.components == 2
    rows = _components(admin_session, asset_id)
    assert [(row.category, row.name, row.version, row.current) for row in rows] == [
        ("cms", "WordPress", "6.4.1", True),
        ("web_server", "nginx", "1.25.3", True),
    ]
    assert all(row.scan_id == arranged.scan_id for row in rows)
    first_seen = {row.name: row.first_seen_at for row in rows}

    # The next assessment sees the web server only.
    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, _result(components=[nginx]))
    assert counts.components == 1
    rows = _components(admin_session, asset_id)
    assert [(row.name, row.current) for row in rows] == [("WordPress", False), ("nginx", True)]
    assert rows[1].first_seen_at == first_seen["nginx"]

    # An assessment that sees no component at all retires the ones that were known.
    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, _result(components=[]))
    assert counts.components == 0
    assert [(row.name, row.current) for row in _components(admin_session, asset_id)] == [
        ("WordPress", False),
        ("nginx", False),
    ]

    # Seen again, and then a run in which the metadata group could not run:
    # nothing is known to have changed, so nothing is retired.
    with worker_session_scope(arranged.organization_id) as session:
        persist_result(session, plan, _result(components=[nginx]))
    blind = [
        JobResult("example.com", group, "not_assessed" if group == "metadata" else "completed") for group in GROUP_ORDER
    ]
    with worker_session_scope(arranged.organization_id) as session:
        counts = persist_result(session, plan, _result(components=[wordpress], jobs=blind))
    assert counts.components == 0
    assert [(row.name, row.current) for row in _components(admin_session, asset_id)] == [
        ("WordPress", False),
        ("nginx", True),
    ]


# ------------------------------------------------------------------ summary and observations


def test_the_summary_reports_what_ran_and_what_was_found() -> None:
    result = _result(
        findings=[_finding("HTTP-003"), _finding("HDR-001"), _finding("HDR-008")],
        components=[_component("nginx")],
        observations=[Observation("example.com", "redirect", {"hops": 1})],
        not_assessed=[NotAssessed("example.com", "dns", "resolver_unavailable", ("DNS-001",))],
        truncated=True,
    )
    counts = PersistenceCounts(findings_new=3, findings_updated=0, findings_reopened=0, components=1)

    summary = build_summary(result, counts)
    assert summary["rule_catalog_version"] == CATALOG_VERSION
    assert summary["started_at"] == "2026-12-03T12:00:00+00:00"
    assert summary["finished_at"] == "2026-12-03T12:00:20+00:00"
    assert summary["duration_ms"] == 20_000
    assert summary["truncated_by_deadline"] is True
    assert summary["requests"] == {"http": 3, "tls": 2, "dns": 5}
    assert summary["hosts"] == [
        {
            "hostname": "example.com",
            "assessed": True,
            "https_available": True,
            "final_url": "https://example.com/",
            "findings": 3,
            "not_assessed": 1,
        }
    ]
    assert summary["findings"] == {
        "total": 3,
        "new": 3,
        "updated": 0,
        "reopened": 0,
        "returned": 0,
        "absent": 0,
        "by_severity": {"critical": 0, "high": 0, "medium": 2, "low": 0, "info": 1},
    }
    assert summary["components"] == 1
    assert 0 <= summary["posture_score"] <= 100

    # A host whose groups never completed is reported as not assessed.
    failed = _result(jobs=[JobResult("example.com", group, "not_assessed") for group in GROUP_ORDER])
    assert build_summary(failed, PersistenceCounts())["hosts"][0]["assessed"] is False


def test_the_observations_carry_what_was_seen_and_what_was_not_assessed() -> None:
    result = _result(
        observations=[Observation("example.com", "redirect", {"hops": 1, "final": "https://example.com/"})],
        not_assessed=[NotAssessed("example.com", "dns", "resolver_unavailable", ("DNS-001", "DNS-004"))],
    )
    assert build_observations(result) == [
        {
            "host": "example.com",
            "kind": "observation",
            "detail": {"kind": "redirect", "hops": 1, "final": "https://example.com/"},
        },
        {
            "host": "example.com",
            "kind": "not_assessed",
            "detail": {
                "check_group": "dns",
                "reason": "resolver_unavailable",
                "rules": ["DNS-001", "DNS-004"],
            },
        },
    ]


def test_the_observations_are_bounded_in_number_and_in_size() -> None:
    many = _result(
        observations=[Observation("example.com", "note", {"n": index}) for index in range(MAX_SCAN_OBSERVATIONS + 25)]
    )
    items = build_observations(many)
    assert len(items) == MAX_SCAN_OBSERVATIONS + 1
    assert items[-1] == {"host": None, "kind": "truncated", "detail": {"dropped": 25}}

    large = _result(observations=[Observation("example.com", "note", {"text": "x" * 4096}) for _ in range(200)])
    bounded = build_observations(large)
    assert len(bounded) < 200
    assert bounded[-1]["kind"] == "truncated"
    assert sum(len(str(item)) for item in bounded) < MAX_SCAN_OBSERVATIONS_BYTES + 8192


# ------------------------------------------------------------------ jobs and notifications


def test_job_transitions_are_written_by_scan_hostname_and_group(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)

    with worker_session_scope(arranged.organization_id) as session:
        record_job_started(session, plan, "example.com", "https")
        record_job_result(session, plan, JobResult("example.com", "https", "completed", 41))
        # A group the API did not plan (the scope changed between the two) is inserted.
        record_job_started(session, plan, "example.com", "extra")
        record_job_result(session, plan, JobResult("example.com", "extra", "failed", 3, error="scanner_error"))

    admin_session.expire_all()
    jobs = {
        job.check_group: job
        for job in admin_session.scalars(select(ScanJob).where(ScanJob.scan_id == arranged.scan_id))
    }
    assert len(jobs) == len(SCAN_JOB_GROUPS) + 1
    https = jobs["https"]
    assert https.status == "completed"
    assert https.attempt == 1
    assert https.started_at is not None
    assert https.finished_at is not None
    assert https.duration_ms == 41
    assert https.error is None
    extra = jobs["extra"]
    assert extra.status == "failed" and extra.attempt == 1 and extra.error == "scanner_error"
    assert jobs["tls"].status == "queued" and jobs["tls"].attempt == 0

    # A stopped scan closes every job that never reached a terminal state.
    with worker_session_scope(arranged.organization_id) as session:
        closed = finish_unfinished_jobs(session, plan, error="cancelled")
    assert closed == len(SCAN_JOB_GROUPS) - 1  # everything but the completed group
    admin_session.expire_all()
    jobs = {
        job.check_group: job
        for job in admin_session.scalars(select(ScanJob).where(ScanJob.scan_id == arranged.scan_id))
    }
    assert {job.status for job in jobs.values()} == {"completed", "failed", "skipped"}
    assert jobs["tls"].error == "cancelled"
    assert jobs["https"].error is None


def test_a_notification_is_written_for_the_requester_only(
    scans_api: TestClient,
    mailer: RecordingMailer,
    resolver: FakeTxtResolver,
    admin_session: Session,
) -> None:
    arranged = arrange_scan(scans_api, mailer, resolver)
    plan = _plan(arranged)

    with worker_session_scope(arranged.organization_id) as session:
        notify(session, plan, kind="scan_completed", title="Done", body="Body", payload={"scan_id": plan.scan_id})
        notify_user(
            session,
            organization_id=arranged.organization_id,
            user_id=None,
            kind="scan_completed",
            title="Nobody",
            body="Body",
            payload={},
        )

    admin_session.expire_all()
    rows = list(admin_session.scalars(select(Notification).where(Notification.type == "scan_completed")))
    assert len(rows) == 1
    assert rows[0].user_id == arranged.user_id
    assert rows[0].organization_id == arranged.organization_id
    assert rows[0].title == "Done"
    assert rows[0].payload == {"scan_id": str(arranged.scan_id)}
    assert rows[0].read_at is None
