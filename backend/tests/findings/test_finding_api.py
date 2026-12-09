"""The findings list, detail, and history (WP6).

A viewer or higher reads the findings of their own organization, including the
findings of an asset that was soft-deleted. The list is small on purpose: it
carries no evidence and no long rule text.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, get_args

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import EVIDENCE_STATUSES, SEVERITIES, TRIAGE_STATUSES
from app.modules.auth.models import User
from app.modules.findings.schemas import (
    TRIAGE_STATUS_VALUES,
    EvidenceStatus,
    FindingCountsOut,
    Severity,
    SeverityCounts,
    TriageStatus,
)
from tests.findings.conftest import (
    FINDINGS_URL,
    SUMMARY_URL,
    add_asset,
    add_finding,
    add_scan,
    arrange_organization,
    client_with_settings,
    components_url,
    events_url,
    finding_url,
    scan_findings_url,
    triage,
)
from tests.support.factories import create_finding_event
from tests.support.http import login

pytestmark = pytest.mark.integration

BASE = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

SUMMARY_FIELDS = {
    "id",
    "asset_id",
    "asset_hostname",
    "asset_deleted",
    "rule_id",
    "rule_version",
    "severity",
    "evidence_status",
    "triage_status",
    "title",
    "detected_in_latest",
    "first_seen_at",
    "last_seen_at",
    "triaged_at",
}
DETAIL_FIELDS = SUMMARY_FIELDS | {
    "description",
    "evidence",
    "remediation",
    "verification_steps",
    "references",
    "triage_note",
    "triaged_by_user_id",
    "first_scan_id",
    "last_scan_id",
    "created_at",
    "updated_at",
}
EVENT_FIELDS = {
    "id",
    "finding_id",
    "event_type",
    "previous_status",
    "new_status",
    "note",
    "actor_user_id",
    "created_at",
}


def _ids(response: Any) -> list[str]:
    return [item["id"] for item in response.json()["items"]]


def test_the_schema_enumerations_are_the_constants() -> None:
    assert get_args(Severity) == SEVERITIES
    assert get_args(EvidenceStatus) == EVIDENCE_STATUSES
    assert get_args(TriageStatus) == TRIAGE_STATUSES
    assert TRIAGE_STATUS_VALUES == TRIAGE_STATUSES
    assert set(SeverityCounts.model_fields) == set(SEVERITIES)
    assert set(FindingCountsOut.model_fields) == {
        "by_triage_status",
        "open_risk",
        "not_detected_in_latest",
        "from_deleted_assets",
        "posture_score",
        "provisional",
        "formula",
    }


def test_the_list_returns_the_organizations_findings_most_recently_seen_first(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    older = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=scan,
        rule_id="HTTP-003",
        severity="medium",
        last_seen_at=BASE,
    )
    newer = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=scan,
        rule_id="HDR-001",
        severity="high",
        evidence_status="version_indicator",
        last_seen_at=BASE + timedelta(hours=1),
    )

    response = api.get(FINDINGS_URL)

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 2
    assert body["limit"] == 20
    assert body["offset"] == 0
    assert _ids(response) == [str(newer.id), str(older.id)]
    item = body["items"][0]
    assert set(item) == SUMMARY_FIELDS
    assert item["asset_id"] == str(asset.id)
    assert item["asset_hostname"] == "example.com"
    assert item["asset_deleted"] is False
    assert item["rule_id"] == "HDR-001"
    assert item["rule_version"] == "1.0.0"
    assert item["severity"] == "high"
    assert item["evidence_status"] == "version_indicator"
    assert item["triage_status"] == "open"
    assert item["title"] == "HDR-001 test finding"
    assert item["detected_in_latest"] is True
    assert item["triaged_at"] is None
    assert item["last_seen_at"].startswith("2026-12-01T10:00:00")
    # The list carries no evidence and no long rule text.
    assert '"evidence":' not in response.text
    assert "status_code" not in response.text
    assert "Apply the recommended configuration." not in response.text


def test_every_filter_narrows_the_list(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    first_asset = add_asset(admin_session, arranged.organization, hostname="first.example.com")
    second_asset = add_asset(admin_session, arranged.organization, hostname="second.example.com")
    critical_open = add_finding(
        admin_session,
        arranged.organization,
        asset=first_asset,
        rule_id="TLS-001",
        severity="critical",
        last_seen_at=BASE + timedelta(minutes=3),
    )
    low_false_positive = add_finding(
        admin_session,
        arranged.organization,
        asset=first_asset,
        rule_id="HTTP-003",
        severity="low",
        triage_status="false_positive",
        detected_in_latest=False,
        last_seen_at=BASE + timedelta(minutes=2),
    )
    critical_resolved = add_finding(
        admin_session,
        arranged.organization,
        asset=second_asset,
        rule_id="HTTP-003",
        severity="critical",
        triage_status="resolved",
        last_seen_at=BASE + timedelta(minutes=1),
    )

    def ids(**params: Any) -> list[str]:
        response = api.get(FINDINGS_URL, params=params)
        assert response.status_code == 200, response.text
        return _ids(response)

    assert ids() == [str(critical_open.id), str(low_false_positive.id), str(critical_resolved.id)]
    assert ids(severity="critical") == [str(critical_open.id), str(critical_resolved.id)]
    assert ids(severity="info") == []
    assert ids(triage_status="false_positive") == [str(low_false_positive.id)]
    assert ids(triage_status="open") == [str(critical_open.id)]
    assert ids(asset_id=str(first_asset.id)) == [str(critical_open.id), str(low_false_positive.id)]
    assert ids(asset_id=str(second_asset.id)) == [str(critical_resolved.id)]
    assert ids(detected_in_latest="false") == [str(low_false_positive.id)]
    assert ids(detected_in_latest="true") == [str(critical_open.id), str(critical_resolved.id)]
    assert ids(rule_id="HTTP-003") == [str(low_false_positive.id), str(critical_resolved.id)]
    assert ids(rule_id="TLS-001") == [str(critical_open.id)]
    assert ids(severity="critical", triage_status="resolved") == [str(critical_resolved.id)]
    assert ids(severity="critical", detected_in_latest="true", asset_id=str(first_asset.id)) == [str(critical_open.id)]
    # A well-formed filter that matches nothing is an empty page, not an error.
    assert ids(rule_id="ZZZ-999") == []
    assert ids(asset_id=str(uuid.uuid4())) == []
    assert api.get(FINDINGS_URL, params={"asset_id": str(uuid.uuid4())}).json()["total"] == 0


def test_invalid_filters_and_pagination_are_refused(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)

    for params in (
        {"severity": "urgent"},
        {"triage_status": "closed"},
        {"asset_id": "not-a-uuid"},
        {"detected_in_latest": "maybe"},
        {"rule_id": "x" * 21},
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
    ):
        response = api.get(FINDINGS_URL, params=params)
        assert response.status_code == 422, (params, response.text)
        assert response.json()["error"]["code"] == "validation_error"
        assert response.json()["error"]["request_id"] == response.headers["x-request-id"]

    # The bounds themselves.
    assert api.get(FINDINGS_URL, params={"limit": 1}).status_code == 200
    assert api.get(FINDINGS_URL, params={"limit": 100}).status_code == 200
    assert api.get(FINDINGS_URL, params={"offset": 0}).status_code == 200


def test_pagination_is_bounded_and_the_order_is_deterministic(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    # Three findings share one timestamp: the identifier decides between them.
    same = [
        add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id=f"TLS-00{index}",
            last_seen_at=BASE,
        )
        for index in (1, 2, 3)
    ]
    newest = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=scan,
        rule_id="TLS-004",
        last_seen_at=BASE + timedelta(minutes=5),
    )
    oldest = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=scan,
        rule_id="TLS-005",
        last_seen_at=BASE - timedelta(minutes=5),
    )
    expected = [str(newest.id), *(str(row.id) for row in sorted(same, key=lambda row: row.id)), str(oldest.id)]

    assert _ids(api.get(FINDINGS_URL)) == expected
    assert _ids(api.get(FINDINGS_URL)) == expected  # the same request twice, the same order

    first = api.get(FINDINGS_URL, params={"limit": 2}).json()
    assert first["total"] == 5
    assert first["limit"] == 2
    assert first["offset"] == 0
    assert [item["id"] for item in first["items"]] == expected[:2]

    second = api.get(FINDINGS_URL, params={"limit": 2, "offset": 2}).json()
    assert second["total"] == 5
    assert second["offset"] == 2
    assert [item["id"] for item in second["items"]] == expected[2:4]

    last = api.get(FINDINGS_URL, params={"limit": 2, "offset": 4}).json()
    assert [item["id"] for item in last["items"]] == expected[4:]

    beyond = api.get(FINDINGS_URL, params={"offset": 10}).json()
    assert beyond["items"] == []
    assert beyond["total"] == 5

    # Every page of one finding, taken one at a time, is the same order without repeats.
    walked = [_ids(api.get(FINDINGS_URL, params={"limit": 1, "offset": index}))[0] for index in range(5)]
    assert walked == expected
    assert len(set(walked)) == 5


def test_the_detail_returns_the_evidence_exactly_as_stored(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    first_scan = add_scan(admin_session, arranged.organization, asset)
    later_scan = add_scan(admin_session, arranged.organization, asset)
    evidence = {
        "url": "https://example.com/",
        "status_code": 200,
        "nested": {"list": [1, "two", None, True], "unicode": "ümlaut", "empty": {}},
        "header_value": "max-age=0",
    }
    finding = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=later_scan,
        first_scan=first_scan,
        rule_id="HTTP-003",
        severity="medium",
        evidence=evidence,
        triage_status="accepted",
        triage_note="The header is set on the payment pages only.",
        triaged_by_user_id=arranged.user_id,
        triaged_at=BASE,
        first_seen_at=BASE - timedelta(days=30),
        last_seen_at=BASE,
    )

    response = api.get(finding_url(finding.id))

    assert response.status_code == 200
    body = response.json()
    assert set(body) == DETAIL_FIELDS
    assert body["id"] == str(finding.id)
    assert body["evidence"] == evidence
    assert body["description"] == "A configuration observation recorded by a test."
    assert body["remediation"] == "Apply the recommended configuration."
    assert body["verification_steps"] == "Run the documented command and compare the output."
    assert body["references"] == [{"name": "RFC 6797", "url": "https://www.rfc-editor.org/rfc/rfc6797"}]
    assert body["triage_status"] == "accepted"
    assert body["triage_note"] == "The header is set on the payment pages only."
    assert body["triaged_by_user_id"] == str(arranged.user_id)
    assert body["triaged_at"].startswith("2026-12-01T09:00:00")
    assert body["first_scan_id"] == str(first_scan.id)
    assert body["last_scan_id"] == str(later_scan.id)
    assert body["first_seen_at"].startswith("2026-11-01T09:00:00")
    assert body["last_seen_at"].startswith("2026-12-01T09:00:00")
    assert body["created_at"] and body["updated_at"]
    # The evidence is stored data: the API neither renders nor rewrites it.
    assert "<script" not in response.text
    assert "https://example.com/" in response.text


def test_the_history_lists_every_recorded_change_newest_first(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan)
    other = add_finding(admin_session, arranged.organization, asset=asset, scan=scan)
    oldest = create_finding_event(
        admin_session,
        finding,
        event_type="triage_changed",
        previous_status="open",
        new_status="in_progress",
        note="Started.",
    )
    oldest.created_at = BASE
    oldest.actor_user_id = arranged.user_id
    same_time = [
        create_finding_event(
            admin_session,
            finding,
            event_type="triage_changed",
            previous_status="in_progress",
            new_status="accepted",
            note=f"Accepted {index}.",
        )
        for index in (1, 2)
    ]
    for event in same_time:
        event.created_at = BASE + timedelta(hours=1)
    newest = create_finding_event(
        admin_session,
        finding,
        event_type="evidence_changed",
        previous_status="accepted",
        new_status="open",
        note="The evidence changed in a later assessment.",
    )
    newest.created_at = BASE + timedelta(hours=2)
    create_finding_event(admin_session, other, event_type="triage_changed", note="Another finding.")
    admin_session.commit()

    response = api.get(events_url(finding.id))

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 4
    assert body["limit"] == 20
    expected = [str(newest.id), *(str(row.id) for row in sorted(same_time, key=lambda row: row.id)), str(oldest.id)]
    assert [item["id"] for item in body["items"]] == expected
    assert set(body["items"][0]) == EVENT_FIELDS
    assert body["items"][0]["finding_id"] == str(finding.id)
    assert body["items"][0]["event_type"] == "evidence_changed"
    assert body["items"][0]["previous_status"] == "accepted"
    assert body["items"][0]["new_status"] == "open"
    assert body["items"][-1]["actor_user_id"] == str(arranged.user_id)
    assert body["items"][-1]["note"] == "Started."
    assert body["items"][-1]["created_at"].startswith("2026-12-01T09:00:00")
    # The history of one finding never carries another finding's events.
    assert "Another finding." not in response.text

    page = api.get(events_url(finding.id), params={"limit": 2, "offset": 1}).json()
    assert page["total"] == 4
    assert [item["id"] for item in page["items"]] == expected[1:3]
    assert api.get(events_url(finding.id), params={"limit": 0}).status_code == 422
    assert api.get(events_url(finding.id), params={"limit": 101}).status_code == 422
    assert api.get(events_url(finding.id), params={"offset": 9}).json()["items"] == []


def test_an_unknown_or_malformed_identifier_is_refused(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)
    unknown = uuid.uuid4()

    for url in (finding_url(unknown), events_url(unknown)):
        response = api.get(url)
        assert response.status_code == 404
        error = response.json()["error"]
        assert error["code"] == "not_found"
        assert error["message"] == "Finding not found."

    for url in (finding_url("not-a-uuid"), events_url("not-a-uuid")):
        response = api.get(url)
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "validation_error"
        assert response.json()["error"]["details"]["errors"][0]["location"][:2] == ["path", "finding_id"]


def test_a_finding_without_history_has_an_empty_page(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    response = api.get(events_url(finding.id))

    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0, "limit": 20, "offset": 0}


def test_reads_are_limited_per_member_by_the_setting(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    finding = add_finding(admin_session, arranged.organization, asset=asset, scan=scan)
    limit = settings.FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR
    assert limit == 600
    assert settings.FINDINGS_READ_RATE_LIMIT_PER_HOUR == 6000

    # The whole hourly allowance is used up by allowed reads.
    for _ in range(limit):
        assert limited_api.get(FINDINGS_URL, params={"limit": 1}).status_code == 200

    refused = limited_api.get(FINDINGS_URL)
    assert refused.status_code == 429
    error = refused.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["details"] == {"bucket": "findings.read.member", "limit": limit, "window_seconds": 3600}
    assert int(refused.headers["retry-after"]) >= 1

    # Every read route of the package shares the allowance.
    for url in (
        SUMMARY_URL,
        finding_url(finding.id),
        events_url(finding.id),
        scan_findings_url(scan.id),
        components_url(asset.id),
        finding_url(uuid.uuid4()),  # a read that is not found counts too
    ):
        assert limited_api.get(url).status_code == 429, url

    # Triage has its own allowance.
    assert triage(limited_api, finding.id, "in_progress", None).status_code == 200

    # Another member of the same organization and another organization are both untouched.
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    assert viewer_client.get(FINDINGS_URL).status_code == 200
    other = TestClient(limited_api.app)
    arrange_organization(other, admin_session, organization_name="Other Org")
    assert other.get(FINDINGS_URL).status_code == 200


def test_one_member_cannot_use_up_another_members_allowance(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    add_finding(admin_session, arranged.organization)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    overrides = {"FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 2, "FINDINGS_READ_RATE_LIMIT_PER_HOUR": 10}

    with (
        client_with_settings(limited_api, settings, **overrides) as owner,
        client_with_settings(viewer_client, settings, **overrides) as member,
    ):
        assert owner.get(FINDINGS_URL).status_code == 200
        assert owner.get(SUMMARY_URL).status_code == 200
        refused = owner.get(FINDINGS_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {
            "bucket": "findings.read.member",
            "limit": 2,
            "window_seconds": 3600,
        }
        assert int(refused.headers["retry-after"]) >= 1

        # The other member's allowance of two is untouched: two reads are allowed, on any read route.
        assert member.get(FINDINGS_URL).status_code == 200
        assert member.get(finding_url(uuid.uuid4())).status_code == 404  # a read that is not found counts too
        refused_member = member.get(SUMMARY_URL)
        assert refused_member.status_code == 429
        assert refused_member.json()["error"]["details"] == {
            "bucket": "findings.read.member",
            "limit": 2,
            "window_seconds": 3600,
        }


def test_the_organization_ceiling_is_shared_by_every_member(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    add_finding(admin_session, arranged.organization)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    overrides = {"FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 5, "FINDINGS_READ_RATE_LIMIT_PER_HOUR": 2}

    with (
        client_with_settings(limited_api, settings, **overrides) as owner,
        client_with_settings(viewer_client, settings, **overrides) as member,
    ):
        assert owner.get(FINDINGS_URL).status_code == 200  # organization: 1
        assert member.get(SUMMARY_URL).status_code == 200  # organization: 2
        refused = member.get(FINDINGS_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": "findings.read", "limit": 2, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1
        # The ceiling is for the whole organization, so the owner is refused as well.
        assert owner.get(SUMMARY_URL).status_code == 429
        assert owner.get(SUMMARY_URL).json()["error"]["details"]["bucket"] == "findings.read"


def test_the_read_limit_is_read_from_the_settings(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    add_finding(admin_session, arranged.organization)

    with client_with_settings(
        limited_api, settings, FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=2, FINDINGS_READ_RATE_LIMIT_PER_HOUR=10
    ) as client:
        assert client.get(FINDINGS_URL).status_code == 200
        assert client.get(FINDINGS_URL).status_code == 200
        refused = client.get(FINDINGS_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {
            "bucket": "findings.read.member",
            "limit": 2,
            "window_seconds": 3600,
        }
        assert int(refused.headers["retry-after"]) >= 1

    # The default allowance is untouched for an application that keeps the default.
    with client_with_settings(limited_api, settings) as client:
        assert client.get(FINDINGS_URL).status_code == 200


def test_only_an_authenticated_read_counts(limited_api: TestClient, admin_session: Session, settings: Settings) -> None:
    arrange_organization(limited_api, admin_session)
    anonymous = TestClient(limited_api.app)
    anonymous.cookies.clear()

    with client_with_settings(
        limited_api, settings, FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=1, FINDINGS_READ_RATE_LIMIT_PER_HOUR=10
    ) as client:
        # No session: refused before the limiter, so nothing is counted.
        assert anonymous.get(FINDINGS_URL).status_code == 401
        # An authenticated read counts once, whatever its parameters and whatever it finds.
        assert client.get(FINDINGS_URL, params={"limit": 0}).status_code == 422  # the allowance of one
        assert client.get(finding_url(uuid.uuid4())).status_code == 429
        assert client.get(FINDINGS_URL).status_code == 429
