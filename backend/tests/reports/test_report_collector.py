"""What one report prints, read from the database (WP9, plan Section 5.3).

`collect_document` runs as the worker role inside the organization's tenant
context, exactly as it does in the task. Every assertion is about what the
document holds and what it leaves out: the stored summary as the assessment
wrote it, the approved scope, the check groups, the technologies of this
assessment, and the findings whose most recent observation is this assessment.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.reports import collector
from app.modules.reports.collector import collect_document
from app.modules.reports.models import Report
from app.modules.reports.pdf import ReportDocument
from app.modules.scans.models import Scan
from app.scanner.checks import GROUP_ORDER
from app.worker.db import worker_session_scope
from tests.reports.conftest import (
    add_asset,
    add_finding,
    add_job,
    add_report,
    add_scan,
    arrange_rows,
    stored_summary,
)
from tests.support.factories import add_scope, create_asset_component, now

pytestmark = pytest.mark.integration

MOMENT = datetime(2026, 12, 10, 14, 3, 22, tzinfo=UTC)

COUNTED = {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}


def _collect(
    admin_session: Session, organization_id: uuid.UUID, report: Report, moment: datetime = MOMENT
) -> ReportDocument | None:
    """The document as the worker reads it: the worker role, the tenant context, one transaction."""
    with worker_session_scope(organization_id) as session:
        row = session.get(Report, report.id)
        assert row is not None, "the report is not visible to the worker role"
        return collect_document(session, organization_id=organization_id, report=row, generated_at=moment)


# ------------------------------------------------------------------ the whole document


def test_a_completed_assessment_is_read_as_the_worker_role(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    organization = arranged.organization
    primary = add_asset(admin_session, organization, hostname="example.com")
    additional = add_asset(admin_session, organization, hostname="www.example.com")
    scan = add_scan(
        admin_session,
        organization,
        primary,
        summary=stored_summary(
            hosts=[
                {
                    "hostname": "example.com",
                    "assessed": True,
                    "https_available": True,
                    "final_url": "https://example.com/",
                    "findings": 1,
                    "not_assessed": [],
                },
                {
                    "hostname": "www.example.com",
                    "assessed": False,
                    "https_available": False,
                    "final_url": None,
                    "findings": 1,
                    "not_assessed": [],
                },
            ]
        ),
        requested_by=arranged.user_id,
        observations=[
            {
                "host": "example.com",
                "kind": "not_assessed",
                "detail": {
                    "check_group": "cookies",
                    "reason": "the landing page could not be fetched",
                    "rules": ["COOKIE-001"],
                },
            },
            {"host": "example.com", "kind": "truncated", "detail": {"dropped": 2}},
        ],
    )
    add_scope(admin_session, scan, additional, role="additional")
    admin_session.commit()
    # The jobs are stored in no particular order; the report prints them in the order of the check groups.
    for group in ("dns", "tls", "https"):
        add_job(admin_session, scan, hostname="example.com", group=group)
    add_job(admin_session, scan, hostname="www.example.com", group="https", status="failed")
    create_asset_component(admin_session, organization, primary, scan, category="server", name="nginx")
    create_asset_component(
        admin_session, organization, primary, scan, category="framework", name="React", version="18.2.0"
    )
    create_asset_component(
        admin_session, organization, additional, scan, category="server", name="Apache", version=None
    )
    # A technology of another assessment is not this assessment's.
    other = add_scan(admin_session, organization, primary, summary=stored_summary())
    create_asset_component(
        admin_session, organization, primary, other, category="cms", name="WordPress", version="6.4.1"
    )
    admin_session.commit()

    add_finding(
        admin_session,
        organization,
        additional,
        scan,
        rule_id="TLS-001",
        severity="critical",
        evidence={"marker": "critical"},
    )
    add_finding(
        admin_session, organization, primary, scan, rule_id="HTTP-003", severity="medium", evidence={"marker": "medium"}
    )
    add_finding(admin_session, organization, primary, other, rule_id="HTTP-009", severity="low")
    report = add_report(admin_session, organization, scan, requested_by=arranged.user_id)

    document = _collect(admin_session, organization.id, report)
    assert document is not None

    assert document.report_id == report.id
    assert document.organization_name == organization.name
    assert document.generated_at == MOMENT

    assessment = document.assessment
    assert assessment.scan_id == scan.id
    assert assessment.started_at == scan.started_at
    assert assessment.finished_at == scan.finished_at
    assert assessment.duration_ms == 4321
    assert assessment.rule_catalog_version == "1.0.0"
    assert assessment.truncated_by_deadline is False
    assert assessment.requests == (("HTTP requests", 4), ("TLS handshakes", 6), ("DNS queries", 3))
    assert assessment.posture_score == 71
    assert assessment.recorded_total == 2
    assert assessment.recorded_by_severity == (("critical", 1), ("high", 0), ("medium", 1), ("low", 0), ("info", 0))
    assert assessment.not_assessed == (("example.com", "cookies", "the landing page could not be fetched"),)
    assert assessment.observations_truncated == 2

    assert [host.hostname for host in document.hosts] == ["example.com", "www.example.com"]
    first, second = document.hosts
    assert first.role == "primary"
    assert first.asset_name == "example.com"
    assert first.asset_type == "website"
    assert first.scheme == "https"
    assert first.asset_deleted is False
    assert first.final_url == "https://example.com/"
    assert first.assessed is True
    assert [group for group, _status in first.jobs] == [
        group for group in GROUP_ORDER if group in {"https", "tls", "dns"}
    ]
    assert first.jobs == (("https", "completed"), ("tls", "completed"), ("dns", "completed"))
    assert first.components == (
        ("framework", "React", "18.2.0", "response_header"),
        ("server", "nginx", "1.26.0", "response_header"),
    )
    assert second.role == "additional"
    assert second.assessed is False
    assert second.final_url is None
    assert second.jobs == (("https", "failed"),)
    assert second.components == (("server", "Apache", "", "response_header"),)

    # The most severe first, as `GET /scans/{id}/findings` lists them.
    assert [entry.rule_id for entry in document.findings] == ["TLS-001", "HTTP-003"]
    assert [entry.hostname for entry in document.findings] == ["www.example.com", "example.com"]
    critical = document.findings[0]
    assert critical.rule_version == "1.0.0"
    assert critical.title == "TLS-001 test finding"
    assert critical.severity == "critical"
    assert critical.evidence_status == "evidence_confirmed"
    assert critical.triage_status == "open"
    assert critical.description == "A configuration observation recorded by a test."
    assert critical.evidence == {"marker": "critical"}
    assert critical.remediation == "Apply the recommended configuration."
    assert critical.verification_steps == "Run the documented command and compare the output."
    assert critical.references == (("RFC 6797", "https://www.rfc-editor.org/rfc/rfc6797"),)
    assert critical.first_seen_at is not None
    assert critical.last_seen_at is not None
    assert document.findings[1].evidence == {"marker": "medium"}


def test_a_finding_a_later_assessment_observed_again_is_listed_under_that_assessment(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    counts = {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0}
    first = add_scan(admin_session, arranged.organization, asset, summary=stored_summary(total=1, by_severity=counts))
    second = add_scan(admin_session, arranged.organization, asset, summary=stored_summary(total=1, by_severity=counts))
    add_finding(admin_session, arranged.organization, asset, second, rule_id="HTTP-003", first_scan_id=first.id)
    report_first = add_report(admin_session, arranged.organization, first)
    report_second = add_report(admin_session, arranged.organization, second)

    earlier = _collect(admin_session, arranged.organization.id, report_first)
    assert earlier is not None
    assert earlier.findings == ()
    # What the assessment recorded is still what the report says it recorded.
    assert earlier.assessment.recorded_total == 1

    later = _collect(admin_session, arranged.organization.id, report_second)
    assert later is not None
    assert [entry.rule_id for entry in later.findings] == ["HTTP-003"]


# ------------------------------------------------------------------ nothing to report


@pytest.mark.parametrize("status", ["queued", "running", "failed", "cancelled"])
def test_nothing_is_read_when_the_assessment_has_not_completed(status: str, admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, status=status, summary=stored_summary())
    report = add_report(admin_session, arranged.organization, scan)

    assert _collect(admin_session, arranged.organization.id, report) is None


def test_nothing_is_read_when_the_assessment_row_is_gone(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    # A report whose assessment was purged with its asset: the id is all that is left of it.
    report = Report(
        organization_id=arranged.organization.id,
        scan_id=uuid.uuid4(),
        asset_id=asset.id,
        status="generating",
    )
    with worker_session_scope(arranged.organization.id) as session:
        document = collect_document(
            session, organization_id=arranged.organization.id, report=report, generated_at=MOMENT
        )
    assert document is None


class _SessionWithoutOrganization:
    """A session that finds the assessment and its rows, but no organization."""

    def __init__(self, scan: Scan) -> None:
        self._scan = scan

    def scalar(self, statement: Any) -> Scan:
        return self._scan

    def get(self, model: Any, identity: Any) -> None:
        return None

    def execute(self, statement: Any) -> Any:
        return SimpleNamespace(all=lambda: [])


def test_a_report_of_an_organization_that_is_gone_has_no_organization_name(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    report = add_report(admin_session, arranged.organization, scan)

    document = collect_document(
        _SessionWithoutOrganization(scan),
        organization_id=arranged.organization.id,
        report=report,
        generated_at=MOMENT,
    )
    assert document is not None
    assert document.organization_name == ""
    assert document.hosts == ()
    assert document.findings == ()


# ------------------------------------------------------------------ the stored summary


def test_a_summary_of_another_shape_is_read_as_zeros_and_nones(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)

    without = add_scan(admin_session, arranged.organization, asset)
    document = _collect(
        admin_session, arranged.organization.id, add_report(admin_session, arranged.organization, without)
    )
    assert document is not None
    assessment = document.assessment
    assert assessment.duration_ms is None
    assert assessment.rule_catalog_version is None
    assert assessment.truncated_by_deadline is None
    assert assessment.requests == (("HTTP requests", 0), ("TLS handshakes", 0), ("DNS queries", 0))
    assert assessment.posture_score is None
    assert assessment.recorded_total is None
    assert assessment.recorded_by_severity is None
    assert assessment.not_assessed == ()
    assert assessment.observations_truncated is None
    assert document.hosts[0].final_url is None
    assert document.hosts[0].assessed is False

    wrong = add_scan(
        admin_session,
        arranged.organization,
        asset,
        summary={
            "duration_ms": "10",
            "rule_catalog_version": "",
            "truncated_by_deadline": "yes",
            "requests": {"http": True, "tls": -3, "dns": 2.5},
            "posture_score": 100.0,
            "findings": {"total": "many", "by_severity": ["critical"]},
            "hosts": 5,
            "components": "none",
        },
    )
    document = _collect(
        admin_session, arranged.organization.id, add_report(admin_session, arranged.organization, wrong)
    )
    assert document is not None
    assessment = document.assessment
    assert assessment.duration_ms is None
    assert assessment.rule_catalog_version is None
    assert assessment.truncated_by_deadline is None
    assert assessment.requests == (("HTTP requests", 0), ("TLS handshakes", 0), ("DNS queries", 0))
    assert assessment.posture_score is None
    assert assessment.recorded_total is None
    assert assessment.recorded_by_severity is None
    assert [host.hostname for host in document.hosts] == ["example.com"]

    counters = add_scan(
        admin_session,
        arranged.organization,
        asset,
        summary={
            "findings": {"total": 3, "by_severity": {"critical": True, "high": 2.0, "medium": "1", "low": None}},
            "requests": {"http": 7},
        },
    )
    document = _collect(
        admin_session, arranged.organization.id, add_report(admin_session, arranged.organization, counters)
    )
    assert document is not None
    assessment = document.assessment
    assert assessment.recorded_total == 3
    # A counter that is not a whole number counts zero; a missing severity counts zero.
    assert assessment.recorded_by_severity == (("critical", 0), ("high", 0), ("medium", 0), ("low", 0), ("info", 0))
    assert assessment.requests == (("HTTP requests", 7), ("TLS handshakes", 0), ("DNS queries", 0))


def test_the_not_assessed_records_and_the_dropped_observations_are_read(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(
        admin_session,
        arranged.organization,
        asset,
        summary=stored_summary(),
        observations=[
            {
                "host": "example.com",
                "kind": "not_assessed",
                "detail": {
                    "check_group": "cookies",
                    "reason": "the landing page could not be fetched",
                    "rules": ["COOKIE-001"],
                },
            },
            {"host": "example.com", "kind": "observation", "detail": {"check_group": "headers", "note": "x"}},
            {"kind": "truncated", "detail": {"dropped": 2}},
            {"kind": "truncated", "detail": {"dropped": "many"}},
            {"kind": "truncated", "detail": {}},
            {"kind": "not_assessed", "detail": {}},
            {"kind": "not_assessed"},
            "a string",
            7,
            None,
        ],
    )
    report = add_report(admin_session, arranged.organization, scan)
    document = _collect(admin_session, arranged.organization.id, report)
    assert document is not None
    assert document.assessment.not_assessed == (
        ("example.com", "cookies", "the landing page could not be fetched"),
        ("the assessment", "a check", "no reason was recorded"),
        ("the assessment", "a check", "no reason was recorded"),
    )
    assert document.assessment.observations_truncated == 2

    # Nothing was dropped: the report does not mention a bound.
    scan.observations = [{"kind": "truncated", "detail": {"dropped": 0}}]
    admin_session.commit()
    document = _collect(admin_session, arranged.organization.id, report)
    assert document is not None
    assert document.assessment.not_assessed == ()
    assert document.assessment.observations_truncated is None

    # Observations that are not a list are read as none.
    scan.observations = {"kind": "not_assessed", "detail": {"check_group": "cookies"}}
    admin_session.commit()
    document = _collect(admin_session, arranged.organization.id, report)
    assert document is not None
    assert document.assessment.not_assessed == ()
    assert document.assessment.observations_truncated is None


# ------------------------------------------------------------------ the scope


@pytest.mark.parametrize(
    ("final_url", "scheme"),
    [
        ("http://example.com/", "http"),
        ("https://example.com:8443/a/b", "https"),
        ("HTTPS://example.com/", "https"),
        # Not a scheme the scanner assesses: the asset's own scheme is printed.
        ("ftp://example.com/", "https"),
        ("//example.com/", "https"),
        ("", "https"),
    ],
)
def test_the_scheme_is_the_one_the_assessment_used(final_url: str, scheme: str, admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(
        admin_session,
        arranged.organization,
        asset,
        summary=stored_summary(hosts=[{"hostname": "example.com", "assessed": True, "final_url": final_url}]),
    )
    document = _collect(admin_session, arranged.organization.id, add_report(admin_session, arranged.organization, scan))
    assert document is not None
    assert document.hosts[0].scheme == scheme
    assert document.hosts[0].final_url == (final_url or None)


def test_a_host_without_a_final_url_is_printed_with_the_assets_scheme(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    asset.scheme = "http"
    admin_session.commit()
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    document = _collect(admin_session, arranged.organization.id, add_report(admin_session, arranged.organization, scan))
    assert document is not None
    assert document.hosts[0].scheme == "http"
    assert document.hosts[0].final_url is None


def test_a_host_is_assessed_when_the_summary_says_so_or_when_a_check_completed(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    organization = arranged.organization
    scan = add_scan(
        admin_session,
        organization,
        add_asset(admin_session, organization, hostname="primary.example"),
        summary=stored_summary(
            hosts=[
                {"hostname": "said-yes.example", "assessed": True},
                {"hostname": "said-no.example", "assessed": False},
                {"hostname": "not-a-flag.example", "assessed": "yes"},
                {"hostname": "no-entry.example"},
            ]
        ),
    )
    add_scope(
        admin_session, scan, add_asset(admin_session, organization, hostname="said-yes.example"), role="additional"
    )
    add_scope(
        admin_session, scan, add_asset(admin_session, organization, hostname="said-no.example"), role="additional"
    )
    add_scope(
        admin_session, scan, add_asset(admin_session, organization, hostname="not-a-flag.example"), role="additional"
    )
    add_scope(
        admin_session, scan, add_asset(admin_session, organization, hostname="no-entry.example"), role="additional"
    )
    add_scope(
        admin_session, scan, add_asset(admin_session, organization, hostname="only-failed.example"), role="additional"
    )
    add_scope(
        admin_session, scan, add_asset(admin_session, organization, hostname="no-jobs.example"), role="additional"
    )
    deleted = add_asset(admin_session, organization, hostname="deleted.example")
    add_scope(admin_session, scan, deleted, role="additional")
    deleted.deleted_at = now()
    admin_session.commit()

    # The summary's word wins, whatever the jobs say.
    add_job(admin_session, scan, hostname="said-yes.example", group="https", status="failed")
    add_job(admin_session, scan, hostname="said-no.example", group="https", status="completed")
    # Without a word from the summary, a completed check is what makes a host assessed.
    add_job(admin_session, scan, hostname="not-a-flag.example", group="https", status="completed")
    add_job(admin_session, scan, hostname="no-entry.example", group="https", status="completed")
    add_job(admin_session, scan, hostname="only-failed.example", group="https", status="failed")
    add_job(admin_session, scan, hostname="only-failed.example", group="tls", status="not_assessed")
    report = add_report(admin_session, organization, scan)

    document = _collect(admin_session, organization.id, report)
    assert document is not None
    assessed = {host.hostname: host.assessed for host in document.hosts}
    assert assessed == {
        "primary.example": False,
        "said-yes.example": True,
        "said-no.example": False,
        "not-a-flag.example": True,
        "no-entry.example": True,
        "only-failed.example": False,
        "no-jobs.example": False,
        "deleted.example": False,
    }
    assert {host.hostname: host.asset_deleted for host in document.hosts}["deleted.example"] is True
    # The primary host first, then the others by hostname.
    assert document.hosts[0].hostname == "primary.example"
    assert [host.hostname for host in document.hosts[1:]] == sorted(set(assessed) - {"primary.example"})


# ------------------------------------------------------------------ references


def test_references_are_read_as_name_and_url_pairs(admin_session: Session) -> None:
    arranged = arrange_rows(admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    add_finding(
        admin_session,
        arranged.organization,
        asset,
        scan,
        references=[
            {"name": "RFC 6797", "url": "https://www.rfc-editor.org/rfc/rfc6797"},
            {"name": "Only a name"},
            {"url": "https://only-a-url.example"},
        ],
    )
    document = _collect(admin_session, arranged.organization.id, add_report(admin_session, arranged.organization, scan))
    assert document is not None
    assert document.findings[0].references == (
        ("RFC 6797", "https://www.rfc-editor.org/rfc/rfc6797"),
        ("Only a name", ""),
        ("", "https://only-a-url.example"),
    )


def test_references_of_another_shape_are_printed_as_they_are_stored() -> None:
    assert collector._references(None) == ()
    assert collector._references("a string") == ()
    assert collector._references({"name": "RFC 6797"}) == ()
    assert collector._references([{"name": "RFC 6797", "url": "https://example.com/rfc"}]) == (
        ("RFC 6797", "https://example.com/rfc"),
    )
    assert collector._references(
        [{"name": 5, "url": None}, "a string", 7, ["a", "list"], None, {"name": None, "url": None}]
    ) == (
        ('{"name": 5, "url": null}', ""),
        ('"a string"', ""),
        ("7", ""),
        ('["a", "list"]', ""),
        ("null", ""),
        ('{"name": null, "url": null}', ""),
    )


# ------------------------------------------------------------------ one organization, one assessment


def test_only_this_organizations_and_this_assessments_rows_are_read(admin_session: Session) -> None:
    first = arrange_rows(admin_session, name="First")
    second = arrange_rows(admin_session, name="Second")
    rows: dict[str, tuple[Scan, Report]] = {}
    for name, arranged in (("first", first), ("second", second)):
        asset = add_asset(admin_session, arranged.organization, hostname=f"{name}.example")
        scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
        add_job(admin_session, scan, hostname=asset.hostname, group="https")
        create_asset_component(admin_session, arranged.organization, asset, scan, name=f"{name}-server")
        add_finding(admin_session, arranged.organization, asset, scan, rule_id=f"{name.upper()}-001")
        add_finding(admin_session, arranged.organization, asset, scan, rule_id="X-000")
        rows[name] = (scan, add_report(admin_session, arranged.organization, scan))

    scan, report = rows["first"]
    document = _collect(admin_session, first.organization.id, report)
    assert document is not None
    assert [host.hostname for host in document.hosts] == ["first.example"]
    assert [component[1] for host in document.hosts for component in host.components] == ["first-server"]
    # Same severity: the most recently observed first.
    assert [entry.rule_id for entry in document.findings] == ["X-000", "FIRST-001"]

    # The other organization's report, read in this organization's context, finds nothing.
    other_report = rows["second"][1]
    with worker_session_scope(first.organization.id) as session:
        assert session.get(Report, other_report.id) is None
        assert (
            collect_document(session, organization_id=first.organization.id, report=other_report, generated_at=MOMENT)
            is None
        )
        # Row-level security: the worker role sees one organization's reports only.
        assert [row.id for row in session.scalars(select(Report))] == [report.id]
        assert [row.id for row in session.scalars(select(Scan))] == [scan.id]
