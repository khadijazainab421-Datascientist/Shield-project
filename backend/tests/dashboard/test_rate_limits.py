"""The dashboard read allowance (WP8, decision D8).

Every dashboard read counts once in the caller's own allowance and once in the
organization's ceiling, both read from the settings: 1,200 per member and
12,000 per organization per hour by default. The member's allowance is checked
first, so one member cannot use up another member's allowance, and the ceiling
is shared by every member. An unauthenticated request is not counted. The WP6
findings limits are untouched and their buckets are separate.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.auth.models import User
from tests.dashboard.conftest import (
    SEVERITY_URL,
    SUMMARY_URL,
    TRENDS_URL,
    Arranged,
    add_asset,
    add_finding,
    add_scan,
    arrange_organization,
    client_with_settings,
)
from tests.support.http import login
from tests.support.settings import production_settings

pytestmark = pytest.mark.integration

FINDINGS_URL = "/api/v1/findings"
DASHBOARD_URLS = (SUMMARY_URL, TRENDS_URL, SEVERITY_URL)
MEMBER_BUCKET = "dashboard.read.member"
ORGANIZATION_BUCKET = "dashboard.read"


def _arrange(client: TestClient, admin_session: Session) -> Arranged:
    arranged = arrange_organization(client, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, score=70)
    add_finding(admin_session, arranged.organization, asset=asset, scan=scan, severity="high")
    return arranged


def test_the_defaults_are_twelve_hundred_per_member_and_twelve_thousand_per_organization(settings: Settings) -> None:
    assert settings.DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR == 1200
    assert settings.DASHBOARD_READ_RATE_LIMIT_PER_HOUR == 12_000
    # The WP6 findings limits are unchanged.
    assert settings.FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR == 600
    assert settings.FINDINGS_READ_RATE_LIMIT_PER_HOUR == 6000
    assert settings.FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR == 120
    assert settings.FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR == 1200


def test_a_member_who_polls_the_summary_every_fifteen_seconds_for_an_hour_stays_inside_the_allowance(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    _arrange(limited_api, admin_session)
    limit = settings.DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR
    polls = 3600 // 15
    assert polls == 240

    for _ in range(polls):
        assert limited_api.get(SUMMARY_URL).status_code == 200
    # The poll used a fifth of the member's allowance; the rest is still there for the other requests.
    for _ in range(limit - polls):
        assert limited_api.get(SUMMARY_URL).status_code == 200

    refused = limited_api.get(SUMMARY_URL)
    assert refused.status_code == 429
    error = refused.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["details"] == {"bucket": MEMBER_BUCKET, "limit": limit, "window_seconds": 3600}
    assert int(refused.headers["retry-after"]) >= 1


def test_every_dashboard_route_shares_the_allowance(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    _arrange(limited_api, admin_session)
    overrides = {"DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 3, "DASHBOARD_READ_RATE_LIMIT_PER_HOUR": 10}

    with client_with_settings(limited_api, settings, **overrides) as client:
        assert client.get(SUMMARY_URL).status_code == 200
        assert client.get(TRENDS_URL).status_code == 200
        assert client.get(SEVERITY_URL).status_code == 200
        for url in DASHBOARD_URLS:
            refused = client.get(url)
            assert refused.status_code == 429, url
            assert refused.json()["error"]["details"] == {"bucket": MEMBER_BUCKET, "limit": 3, "window_seconds": 3600}
            assert int(refused.headers["retry-after"]) >= 1
        # The findings API has its own allowance.
        assert client.get(FINDINGS_URL).status_code == 200


def test_one_member_cannot_use_up_another_members_allowance(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = _arrange(limited_api, admin_session)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    overrides = {"DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 2, "DASHBOARD_READ_RATE_LIMIT_PER_HOUR": 10}

    with (
        client_with_settings(limited_api, settings, **overrides) as owner,
        client_with_settings(viewer_client, settings, **overrides) as member,
    ):
        assert owner.get(SUMMARY_URL).status_code == 200
        assert owner.get(TRENDS_URL).status_code == 200
        refused = owner.get(SUMMARY_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": MEMBER_BUCKET, "limit": 2, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1

        # The other member's allowance of two is untouched, on any dashboard route.
        assert member.get(SUMMARY_URL).status_code == 200
        assert member.get(SEVERITY_URL).status_code == 200
        refused_member = member.get(TRENDS_URL)
        assert refused_member.status_code == 429
        assert refused_member.json()["error"]["details"] == {
            "bucket": MEMBER_BUCKET,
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
    arranged = _arrange(limited_api, admin_session)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    other_source = make_client()
    arrange_organization(other_source, admin_session, organization_name="Other Org")
    overrides = {"DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 5, "DASHBOARD_READ_RATE_LIMIT_PER_HOUR": 2}

    with (
        client_with_settings(limited_api, settings, **overrides) as owner,
        client_with_settings(viewer_client, settings, **overrides) as member,
        client_with_settings(other_source, settings, **overrides) as other,
    ):
        assert owner.get(SUMMARY_URL).status_code == 200  # organization: 1
        assert member.get(TRENDS_URL).status_code == 200  # organization: 2
        refused = member.get(SEVERITY_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": ORGANIZATION_BUCKET, "limit": 2, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1
        # The ceiling is for the whole organization, so the owner is refused as well, and neither member
        # used up the other's own allowance.
        assert owner.get(SUMMARY_URL).status_code == 429
        assert owner.get(SUMMARY_URL).json()["error"]["details"]["bucket"] == ORGANIZATION_BUCKET
        # Another organization is untouched.
        assert other.get(SUMMARY_URL).status_code == 200
        assert other.get(TRENDS_URL).status_code == 200


def test_the_limits_are_read_from_the_settings(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    _arrange(limited_api, admin_session)

    with client_with_settings(
        limited_api, settings, DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=2, DASHBOARD_READ_RATE_LIMIT_PER_HOUR=10
    ) as client:
        assert client.get(SUMMARY_URL).status_code == 200
        assert client.get(SUMMARY_URL).status_code == 200
        refused = client.get(SUMMARY_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": MEMBER_BUCKET, "limit": 2, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1

    # The default allowance is untouched for an application that keeps the default.
    with client_with_settings(limited_api, settings) as client:
        assert client.get(SUMMARY_URL).status_code == 200


def test_only_an_authenticated_read_counts(limited_api: TestClient, admin_session: Session, settings: Settings) -> None:
    _arrange(limited_api, admin_session)
    anonymous = TestClient(limited_api.app)
    anonymous.cookies.clear()

    with client_with_settings(
        limited_api, settings, DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=1, DASHBOARD_READ_RATE_LIMIT_PER_HOUR=10
    ) as client:
        # No session: refused before the limiter, so nothing is counted.
        assert anonymous.get(SUMMARY_URL).status_code == 401
        assert anonymous.get(TRENDS_URL).status_code == 401
        # An authenticated read counts once, whatever its parameters and whatever it finds.
        assert client.get(SUMMARY_URL, params={"range": "1d"}).status_code == 422  # the allowance of one
        assert client.get(SUMMARY_URL).status_code == 429
        assert client.get(TRENDS_URL).status_code == 429


def test_the_dashboard_allowance_is_separate_from_the_findings_allowance(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = _arrange(limited_api, admin_session)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    overrides = {
        "FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 1,
        "FINDINGS_READ_RATE_LIMIT_PER_HOUR": 10,
        "DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR": 2,
        "DASHBOARD_READ_RATE_LIMIT_PER_HOUR": 10,
    }

    with (
        client_with_settings(limited_api, settings, **overrides) as owner,
        client_with_settings(viewer_client, settings, **overrides) as member,
    ):
        # The dashboard's table reads `GET /findings`, which has its own allowance.
        assert owner.get(FINDINGS_URL).status_code == 200
        refused = owner.get(FINDINGS_URL)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"]["bucket"] == "findings.read.member"
        # The owner's dashboard allowance is untouched by the findings reads.
        assert owner.get(SUMMARY_URL).status_code == 200
        assert owner.get(TRENDS_URL).status_code == 200
        assert owner.get(SEVERITY_URL).status_code == 429
        # And a dashboard read never uses another member's findings allowance.
        assert member.get(SUMMARY_URL).status_code == 200
        assert member.get(FINDINGS_URL).status_code == 200
        assert member.get(FINDINGS_URL).status_code == 429


def test_the_settings_refuse_a_member_limit_above_the_organization_limit() -> None:
    with pytest.raises(ValidationError) as error:
        Settings(**production_settings(DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=12_001))
    assert "DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR must not exceed DASHBOARD_READ_RATE_LIMIT_PER_HOUR" in str(
        error.value
    )
    # A member limit equal to the ceiling is accepted; a limit below one is not.
    equal = Settings(**production_settings(DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=12_000))
    assert equal.DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR == 12_000
    assert equal.DASHBOARD_READ_RATE_LIMIT_PER_HOUR == 12_000
    with pytest.raises(ValidationError):
        Settings(**production_settings(DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=0))
    # The WP6 refusals are unchanged.
    with pytest.raises(ValidationError) as findings_error:
        Settings(**production_settings(FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=6001))
    assert "FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR must not exceed" in str(findings_error.value)
