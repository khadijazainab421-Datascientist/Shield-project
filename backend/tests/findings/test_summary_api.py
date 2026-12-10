"""`GET /findings/summary`: the organization's current counts (WP6, decisions D2 and P1).

The counts are for the findings detected in the latest assessment of their
asset. `open` and `in_progress` form the open risk; `accepted`,
`false_positive`, and `resolved` stay visible in `by_triage_status` and are not
open risk. The score is computed from the open risk and is provisional: the
per-scan score stored with an assessment is never recalculated.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import SEVERITIES, TRIAGE_STATUSES
from app.modules.assets.models import Asset
from app.modules.organizations.models import Organization
from app.scanner.posture import FORMULA, posture_score
from tests.findings.conftest import (
    FINDINGS_URL,
    SUMMARY_URL,
    add_asset,
    add_finding,
    arrange_organization,
    client_with_settings,
)
from tests.support.factories import now

pytestmark = pytest.mark.integration

ZERO = dict.fromkeys(SEVERITIES, 0)


def _counts(**by_severity: int) -> dict[str, int]:
    return {**ZERO, **by_severity}


def _finding(
    admin_session: Session,
    organization: Organization,
    asset: Asset,
    *,
    severity: str,
    triage_status: str = "open",
    detected: bool = True,
) -> Any:
    return add_finding(
        admin_session,
        organization,
        asset=asset,
        severity=severity,
        triage_status=triage_status,
        detected_in_latest=detected,
    )


def test_the_counts_cover_every_status_and_every_severity(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    for severity, status, detected in (
        ("critical", "open", True),
        ("critical", "open", True),
        ("low", "open", True),
        ("high", "in_progress", True),
        ("medium", "accepted", True),
        ("critical", "false_positive", True),
        ("info", "resolved", True),
        ("high", "open", False),  # not detected in the latest assessment
    ):
        _finding(
            admin_session, arranged.organization, asset, severity=severity, triage_status=status, detected=detected
        )

    response = api.get(SUMMARY_URL)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {
        "by_triage_status",
        "open_risk",
        "not_detected_in_latest",
        "from_deleted_assets",
        "posture_score",
        "provisional",
        "formula",
    }
    assert list(body["by_triage_status"]) == list(TRIAGE_STATUSES)
    assert body["by_triage_status"] == {
        "open": _counts(critical=2, low=1),
        "in_progress": _counts(high=1),
        "accepted": _counts(medium=1),
        "false_positive": _counts(critical=1),
        "resolved": _counts(info=1),
    }
    for row in body["by_triage_status"].values():
        assert list(row) == list(SEVERITIES)
    # Open risk is `open` plus `in_progress`; a false positive and a resolved finding are not open risk.
    assert body["open_risk"] == _counts(critical=2, high=1, low=1)
    assert body["not_detected_in_latest"] == _counts(high=1)
    assert body["from_deleted_assets"] == 0
    assert body["posture_score"] == posture_score({"critical": 2, "high": 1, "medium": 0, "low": 1, "info": 0})
    assert body["posture_score"] == 39
    assert body["provisional"] is True
    assert body["formula"] == FORMULA


def test_only_findings_detected_in_the_latest_assessment_are_counted(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    _finding(admin_session, arranged.organization, asset, severity="critical")
    _finding(admin_session, arranged.organization, asset, severity="critical", detected=False)
    _finding(admin_session, arranged.organization, asset, severity="high", triage_status="in_progress", detected=False)

    body = api.get(SUMMARY_URL).json()

    assert body["by_triage_status"]["open"] == _counts(critical=1)
    assert body["by_triage_status"]["in_progress"] == ZERO
    assert body["open_risk"] == _counts(critical=1)
    assert body["not_detected_in_latest"] == _counts(critical=1, high=1)
    assert body["posture_score"] == posture_score({"critical": 1})
    assert body["posture_score"] == 75


def test_an_organization_without_findings_has_zero_counts_and_a_full_score(
    api: TestClient, admin_session: Session
) -> None:
    arrange_organization(api, admin_session)

    body = api.get(SUMMARY_URL).json()

    assert body["by_triage_status"] == dict.fromkeys(TRIAGE_STATUSES, ZERO)
    assert body["open_risk"] == ZERO
    assert body["not_detected_in_latest"] == ZERO
    assert body["from_deleted_assets"] == 0
    assert body["posture_score"] == 100


def test_the_counts_can_be_narrowed_to_one_asset(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    first = add_asset(admin_session, arranged.organization, hostname="first.example.com")
    second = add_asset(admin_session, arranged.organization, hostname="second.example.com")
    _finding(admin_session, arranged.organization, first, severity="critical")
    _finding(admin_session, arranged.organization, first, severity="medium", triage_status="accepted")
    _finding(admin_session, arranged.organization, second, severity="high")
    _finding(admin_session, arranged.organization, second, severity="low", detected=False)

    everything = api.get(SUMMARY_URL).json()
    first_only = api.get(SUMMARY_URL, params={"asset_id": str(first.id)}).json()
    second_only = api.get(SUMMARY_URL, params={"asset_id": str(second.id)}).json()

    assert everything["open_risk"] == _counts(critical=1, high=1)
    assert everything["by_triage_status"]["accepted"] == _counts(medium=1)
    assert everything["not_detected_in_latest"] == _counts(low=1)

    assert first_only["open_risk"] == _counts(critical=1)
    assert first_only["by_triage_status"]["accepted"] == _counts(medium=1)
    assert first_only["by_triage_status"]["open"] == _counts(critical=1)
    assert first_only["not_detected_in_latest"] == ZERO
    assert first_only["posture_score"] == 75

    assert second_only["open_risk"] == _counts(high=1)
    assert second_only["by_triage_status"]["accepted"] == ZERO
    assert second_only["not_detected_in_latest"] == _counts(low=1)
    assert second_only["posture_score"] == 90

    # An identifier that names no asset of the organization is zero counts, not an error.
    empty = api.get(SUMMARY_URL, params={"asset_id": str(uuid.uuid4())})
    assert empty.status_code == 200
    assert empty.json()["open_risk"] == ZERO
    assert empty.json()["posture_score"] == 100
    assert empty.json()["by_triage_status"] == dict.fromkeys(TRIAGE_STATUSES, ZERO)

    malformed = api.get(SUMMARY_URL, params={"asset_id": "not-a-uuid"})
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "validation_error"


def test_the_findings_of_a_soft_deleted_asset_are_counted_and_reported(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    deleted = add_asset(admin_session, arranged.organization, hostname="deleted.example.com")
    kept = add_asset(admin_session, arranged.organization, hostname="kept.example.com")
    _finding(admin_session, arranged.organization, deleted, severity="critical")
    _finding(admin_session, arranged.organization, deleted, severity="low", detected=False)
    _finding(admin_session, arranged.organization, kept, severity="high")
    deleted.deleted_at = now()
    admin_session.commit()

    body = api.get(SUMMARY_URL).json()

    # The findings of a deleted asset stay in the counts; the number is reported separately.
    assert body["open_risk"] == _counts(critical=1, high=1)
    assert body["not_detected_in_latest"] == _counts(low=1)
    assert body["from_deleted_assets"] == 2

    narrowed = api.get(SUMMARY_URL, params={"asset_id": str(deleted.id)}).json()
    assert narrowed["open_risk"] == _counts(critical=1)
    assert narrowed["from_deleted_assets"] == 2

    kept_only = api.get(SUMMARY_URL, params={"asset_id": str(kept.id)}).json()
    assert kept_only["from_deleted_assets"] == 0
    assert kept_only["open_risk"] == _counts(high=1)


def test_the_summary_needs_a_session(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)
    api.cookies.clear()

    response = api.get(SUMMARY_URL)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_the_summary_shares_the_read_allowance(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    add_finding(admin_session, arranged.organization, severity="critical")

    with client_with_settings(
        limited_api, settings, FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=5, FINDINGS_READ_RATE_LIMIT_PER_HOUR=2
    ) as client:
        assert client.get(SUMMARY_URL).status_code == 200
        assert client.get(FINDINGS_URL).status_code == 200
        # The organization's ceiling is reached, so both routes are refused.
        refused = client.get(SUMMARY_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": "findings.read", "limit": 2, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1
        assert client.get(FINDINGS_URL).status_code == 429
