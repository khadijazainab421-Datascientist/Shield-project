"""The current posture follows triage; the stored per-scan score does not (WP6, decision D2).

`GET /findings/summary` reports the current open risk and a provisional score
computed from it. A finding marked as a false positive or as resolved leaves
the open risk; an accepted finding is reported separately and does not reduce
the score. The `posture_score` stored with an assessment is the result at scan
time and is never recalculated.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.constants import SEVERITIES
from app.modules.findings.models import Finding, FindingEvent
from app.modules.scans.persistence import ScanPlan, ScanTarget, persist_result
from app.scanner.posture import posture_score
from app.worker.db import worker_session_scope
from tests.findings.conftest import (
    SUMMARY_URL,
    add_asset,
    add_finding,
    add_scan,
    arrange_organization,
    assessment_result,
    finding_url,
    triage,
)
from tests.support.worker import scan_url

pytestmark = pytest.mark.integration

ZERO = dict.fromkeys(SEVERITIES, 0)


def _counts(**by_severity: int) -> dict[str, int]:
    return {**ZERO, **by_severity}


def test_a_false_positive_and_a_resolved_finding_leave_the_open_risk(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    critical = add_finding(admin_session, arranged.organization, asset=asset, severity="critical")
    high = add_finding(admin_session, arranged.organization, asset=asset, severity="high")
    add_finding(admin_session, arranged.organization, asset=asset, severity="low")

    before = api.get(SUMMARY_URL).json()
    assert before["open_risk"] == _counts(critical=1, high=1, low=1)
    assert before["posture_score"] == 64  # 100 - 25 - 10 - 1

    assert triage(api, critical.id, "false_positive", "The scanner misread the staging header.").status_code == 200
    after_false_positive = api.get(SUMMARY_URL).json()
    assert after_false_positive["open_risk"] == _counts(high=1, low=1)
    assert after_false_positive["posture_score"] == 89  # 100 - 10 - 1
    # It is still visible, under its own status.
    assert after_false_positive["by_triage_status"]["false_positive"] == _counts(critical=1)
    assert after_false_positive["by_triage_status"]["open"] == _counts(high=1, low=1)

    assert triage(api, high.id, "resolved", "The header is now set.").status_code == 200
    after_resolved = api.get(SUMMARY_URL).json()
    assert after_resolved["open_risk"] == _counts(low=1)
    assert after_resolved["posture_score"] == 99
    assert after_resolved["by_triage_status"]["resolved"] == _counts(high=1)
    assert after_resolved["posture_score"] == posture_score({"low": 1})


def test_an_accepted_finding_is_reported_separately_and_does_not_reduce_the_score(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    medium = add_finding(admin_session, arranged.organization, asset=asset, severity="medium")
    add_finding(admin_session, arranged.organization, asset=asset, severity="high")
    before = api.get(SUMMARY_URL).json()
    assert before["posture_score"] == 86  # 100 - 10 - 4

    assert triage(api, medium.id, "accepted", "Accepted until the next release.").status_code == 200
    after = api.get(SUMMARY_URL).json()

    assert after["by_triage_status"]["accepted"] == _counts(medium=1)
    assert after["by_triage_status"]["open"] == _counts(high=1)
    # Accepted findings are not open risk, and they are not a false positive either.
    assert after["open_risk"] == _counts(high=1)
    assert after["by_triage_status"]["false_positive"] == ZERO
    assert after["posture_score"] == 90
    assert after["posture_score"] > before["posture_score"]

    # An accepted finding is still a finding: the list and the detail show it as accepted.
    listing = api.get("/api/v1/findings", params={"triage_status": "accepted"}).json()
    assert [item["id"] for item in listing["items"]] == [str(medium.id)]
    assert api.get(finding_url(medium.id)).json()["triage_status"] == "accepted"


def test_the_stored_per_scan_score_is_never_recalculated(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    # The score the assessment stored when it finished.
    scan.summary = {"posture_score": 70, "findings": {"total": 2, "by_severity": _counts(critical=1, high=1)}}
    critical = add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="critical")
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="high")
    admin_session.commit()

    assert api.get(scan_url(scan.id)).json()["summary"]["posture_score"] == 70
    assert api.get(SUMMARY_URL).json()["posture_score"] == 65

    assert triage(api, critical.id, "false_positive", "Not applicable to this host.").status_code == 200

    # The current score follows the triage; the stored one is the result at scan time.
    assert api.get(SUMMARY_URL).json()["posture_score"] == 90
    stored = api.get(scan_url(scan.id)).json()["summary"]
    assert stored["posture_score"] == 70
    assert stored["findings"]["by_severity"] == _counts(critical=1, high=1)
    admin_session.expire_all()
    assert admin_session.get(type(scan), scan.id).summary["posture_score"] == 70  # type: ignore[union-attr]


def _plan(arranged: Any, asset: Any, scan: Any) -> ScanPlan:
    return ScanPlan(
        scan_id=scan.id,
        organization_id=arranged.organization.id,
        organization_slug=arranged.organization.slug,
        requested_by_user_id=arranged.user_id,
        targets=(ScanTarget(asset_id=asset.id, hostname=asset.hostname),),
    )


def test_a_false_positive_survives_a_later_assessment_unless_the_evidence_changes(
    api: TestClient, admin_session: Session
) -> None:
    """The WP5-B rule, exercised through the triage API: the decision was about this evidence."""
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    plan = _plan(arranged, asset, scan)
    evidence = {"header": "strict-transport-security", "present": False}

    with worker_session_scope(arranged.organization.id) as session:
        persist_result(session, plan, assessment_result(("HTTP-003", evidence)))
    admin_session.expire_all()
    finding_id = admin_session.scalar(select(Finding.id).where(Finding.asset_id == asset.id))
    assert finding_id is not None
    assert api.get(finding_url(finding_id)).json()["triage_status"] == "open"

    note = "The scanner misread the staging response."
    assert triage(api, finding_id, "false_positive", note).status_code == 200
    assert api.get(SUMMARY_URL).json()["by_triage_status"]["false_positive"] == _counts(medium=1)

    # The same evidence again: the decision stands, and no event is written.
    with worker_session_scope(arranged.organization.id) as session:
        counts = persist_result(session, plan, assessment_result(("HTTP-003", evidence)))
    assert counts.findings_reopened == 0
    assert counts.findings_updated == 1
    admin_session.expire_all()
    row = admin_session.get(Finding, finding_id)
    assert row is not None
    assert row.triage_status == "false_positive"
    assert row.triage_note == note
    assert row.detected_in_latest is True
    assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 1  # the triage event only
    assert api.get(finding_url(finding_id)).json()["triage_status"] == "false_positive"
    assert api.get(SUMMARY_URL).json()["by_triage_status"]["false_positive"] == _counts(medium=1)

    # Different evidence: the decision was about something else, so the finding is open again.
    changed = {"header": "strict-transport-security", "present": True}
    with worker_session_scope(arranged.organization.id) as session:
        counts = persist_result(session, plan, assessment_result(("HTTP-003", changed)))
    assert counts.findings_reopened == 1
    admin_session.expire_all()
    row = admin_session.get(Finding, finding_id)
    assert row is not None
    assert row.triage_status == "open"
    assert row.triage_note is None
    assert row.triaged_at is None
    assert row.triaged_by_user_id is None
    assert row.evidence == changed
    events = list(admin_session.scalars(select(FindingEvent).order_by(FindingEvent.created_at, FindingEvent.id)))
    assert [event.event_type for event in events] == ["triage_changed", "evidence_changed"]
    assert events[1].previous_status == "false_positive"
    assert events[1].new_status == "open"
    assert events[1].actor_user_id is None
    # The history endpoint shows both, newest first.
    history = api.get(f"/api/v1/findings/{uuid.UUID(str(finding_id))}/events").json()
    assert [item["event_type"] for item in history["items"]] == ["evidence_changed", "triage_changed"]
    assert api.get(finding_url(finding_id)).json()["triage_status"] == "open"
    assert api.get(SUMMARY_URL).json()["open_risk"] == _counts(medium=1)
