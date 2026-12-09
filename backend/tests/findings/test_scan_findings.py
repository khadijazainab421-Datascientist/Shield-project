"""`GET /scans/{id}/findings`: the findings whose latest observation is the scan (WP6, decision D3).

The endpoint is not a snapshot. A finding that a later assessment observed
again is listed under the later assessment only, and the evidence that the
finding's detail returns is the latest observation of the finding. The list
itself is the small summary, without the evidence.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.findings.schemas import FindingSummaryOut
from tests.findings.conftest import (
    add_asset,
    add_finding,
    add_scan,
    arrange_organization,
    client_with_settings,
    finding_url,
    scan_findings_url,
)

pytestmark = pytest.mark.integration

BASE = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def _ids(response: Any) -> list[str]:
    return [item["id"] for item in response.json()["items"]]


def test_the_findings_of_a_scan_are_the_ones_last_seen_in_it(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    first_scan = add_scan(admin_session, arranged.organization, asset)
    second_scan = add_scan(admin_session, arranged.organization, asset)
    # Seen in the first assessment and again in the second: listed under the second only.
    seen_again = add_finding(
        admin_session,
        arranged.organization,
        asset=asset,
        scan=second_scan,
        first_scan=first_scan,
        rule_id="HTTP-003",
        severity="medium",
        evidence={"header": "strict-transport-security", "present": False},
    )
    only_first = add_finding(
        admin_session, arranged.organization, asset=asset, scan=first_scan, rule_id="HDR-001", severity="high"
    )
    only_second = add_finding(
        admin_session, arranged.organization, asset=asset, scan=second_scan, rule_id="TLS-001", severity="critical"
    )

    first = api.get(scan_findings_url(first_scan.id))
    second = api.get(scan_findings_url(second_scan.id))

    assert first.status_code == 200
    assert _ids(first) == [str(only_first.id)]
    assert first.json()["total"] == 1
    assert second.status_code == 200
    assert _ids(second) == [str(only_second.id), str(seen_again.id)]
    assert second.json()["total"] == 2

    # The list is the small summary: no evidence and no long rule text.
    item = next(item for item in second.json()["items"] if item["id"] == str(seen_again.id))
    assert set(item) == set(FindingSummaryOut.model_fields)
    assert '"evidence":' not in second.text
    assert '"triage_note":' not in second.text
    assert item["asset_hostname"] == "example.com"
    assert item["asset_deleted"] is False
    # The finding's detail carries the evidence of the latest observation and both scan ids.
    detail = api.get(finding_url(seen_again.id)).json()
    assert detail["evidence"] == {"header": "strict-transport-security", "present": False}
    assert detail["first_scan_id"] == str(first_scan.id)
    assert detail["last_scan_id"] == str(second_scan.id)


def test_the_findings_are_listed_most_severe_first(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    rows = {
        "info": add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id="R-INFO",
            severity="info",
            last_seen_at=BASE + timedelta(minutes=1),
        ),
        "critical_late": add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id="R-CRIT2",
            severity="critical",
            last_seen_at=BASE + timedelta(minutes=2),
        ),
        "low": add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id="R-LOW",
            severity="low",
            last_seen_at=BASE + timedelta(minutes=3),
        ),
        "high": add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id="R-HIGH",
            severity="high",
            last_seen_at=BASE + timedelta(minutes=1),
        ),
        "medium": add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id="R-MED",
            severity="medium",
            last_seen_at=BASE + timedelta(minutes=2),
        ),
        "critical_early": add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id="R-CRIT1",
            severity="critical",
            last_seen_at=BASE + timedelta(minutes=1),
        ),
    }
    # Two findings of one severity at the same moment: the identifier decides.
    tie = [
        add_finding(
            admin_session,
            arranged.organization,
            asset=asset,
            scan=scan,
            rule_id=f"R-TIE{index}",
            severity="high",
            last_seen_at=BASE,
        )
        for index in (1, 2)
    ]
    expected = [
        str(rows["critical_late"].id),
        str(rows["critical_early"].id),
        str(rows["high"].id),
        *(str(row.id) for row in sorted(tie, key=lambda row: row.id)),
        str(rows["medium"].id),
        str(rows["low"].id),
        str(rows["info"].id),
    ]

    response = api.get(scan_findings_url(scan.id))

    assert response.status_code == 200
    assert _ids(response) == expected
    assert _ids(api.get(scan_findings_url(scan.id))) == expected
    assert response.json()["total"] == 8
    assert response.json()["limit"] == 20

    page = api.get(scan_findings_url(scan.id), params={"limit": 3, "offset": 1})
    assert page.json()["total"] == 8
    assert page.json()["limit"] == 3
    assert page.json()["offset"] == 1
    assert _ids(page) == expected[1:4]


def test_a_finding_no_longer_detected_is_still_listed_under_the_scan_that_last_saw_it(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    later_scan = add_scan(admin_session, arranged.organization, asset)
    gone = add_finding(
        admin_session, arranged.organization, asset=asset, scan=scan, rule_id="HTTP-003", detected_in_latest=False
    )
    add_finding(admin_session, arranged.organization, asset=asset, scan=later_scan, first_scan=scan, rule_id="HDR-001")

    response = api.get(scan_findings_url(scan.id))

    assert _ids(response) == [str(gone.id)]
    assert response.json()["items"][0]["detected_in_latest"] is False
    # The list of the organization shows both, whatever the scan that last saw them.
    assert api.get("/api/v1/findings").json()["total"] == 2
    assert api.get("/api/v1/findings", params={"detected_in_latest": "false"}).json()["total"] == 1


def test_pagination_is_bounded_and_bad_identifiers_are_refused(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan)

    assert api.get(scan_findings_url(scan.id), params={"limit": 1}).status_code == 200
    assert api.get(scan_findings_url(scan.id), params={"limit": 100}).status_code == 200
    assert api.get(scan_findings_url(scan.id), params={"offset": 5}).json()["items"] == []
    for params in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
        assert api.get(scan_findings_url(scan.id), params=params).status_code == 422

    unknown = api.get(scan_findings_url(uuid.uuid4()))
    assert unknown.status_code == 404
    assert unknown.json()["error"]["message"] == "Scan not found."
    malformed = api.get(scan_findings_url("not-a-uuid"))
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "validation_error"

    api.cookies.clear()
    assert api.get(scan_findings_url(scan.id)).status_code == 401


def test_scan_findings_share_the_read_allowance(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan)

    with client_with_settings(
        limited_api, settings, FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=5, FINDINGS_READ_RATE_LIMIT_PER_HOUR=1
    ) as client:
        assert client.get(scan_findings_url(scan.id)).status_code == 200
        # The organization's ceiling is reached.
        refused = client.get(scan_findings_url(scan.id))
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": "findings.read", "limit": 1, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1
