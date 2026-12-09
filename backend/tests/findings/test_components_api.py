"""`GET /assets/{id}/components`: the technologies detected on an asset (WP6).

Components are informational metadata, never a vulnerability claim. The list
is ordered by category and name in byte order, so the order is the same
whatever the database collation.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.modules.assets.models import AssetComponent
from app.modules.findings.schemas import AssetComponentOut
from tests.findings.conftest import (
    add_asset,
    add_scan,
    arrange_organization,
    client_with_settings,
    components_url,
)
from tests.support.factories import create_asset_component, now

pytestmark = pytest.mark.integration


def _component(
    admin_session: Session,
    arranged: Any,
    asset: Any,
    scan: Any,
    category: str,
    name: str,
    *,
    version: str | None = "1.0.0",
    current: bool = True,
) -> AssetComponent:
    component = create_asset_component(
        admin_session, arranged.organization, asset, scan, category=category, name=name, version=version
    )
    component.current = current
    admin_session.commit()
    return component


def test_the_components_are_listed_by_category_and_name_in_byte_order(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    nginx = _component(admin_session, arranged, asset, scan, "web_server", "nginx", version="1.26.0")
    apache = _component(admin_session, arranged, asset, scan, "web_server", "Apache", version="2.4.59")
    wordpress = _component(admin_session, arranged, asset, scan, "web_server", "WordPress", version="6.4.1")
    cms = _component(admin_session, arranged, asset, scan, "cms", "WordPress", version="6.4.1")
    jquery = _component(admin_session, arranged, asset, scan, "javascript_library", "jQuery", version=None)

    response = api.get(components_url(asset.id))

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 5
    assert body["limit"] == 20
    assert body["offset"] == 0
    # Byte order: "Apache" < "WordPress" < "nginx", whatever the cluster locale.
    assert [item["id"] for item in body["items"]] == [
        str(cms.id),
        str(jquery.id),
        str(apache.id),
        str(wordpress.id),
        str(nginx.id),
    ]
    assert [item["id"] for item in api.get(components_url(asset.id)).json()["items"]] == [
        str(cms.id),
        str(jquery.id),
        str(apache.id),
        str(wordpress.id),
        str(nginx.id),
    ]
    item = body["items"][2]
    assert set(item) == set(AssetComponentOut.model_fields)
    assert item["asset_id"] == str(asset.id)
    assert item["scan_id"] == str(scan.id)
    assert item["category"] == "web_server"
    assert item["name"] == "Apache"
    assert item["version"] == "2.4.59"
    assert item["detection_source"] == "response_header"
    assert item["evidence"] == {}
    assert item["current"] is True
    assert item["first_seen_at"] and item["last_seen_at"]


def test_only_the_components_of_the_asset_are_listed(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization, hostname="first.example.com")
    other = add_asset(admin_session, arranged.organization, hostname="second.example.com")
    scan = add_scan(admin_session, arranged.organization, asset)
    other_scan = add_scan(admin_session, arranged.organization, other)
    own = _component(admin_session, arranged, asset, scan, "web_server", "nginx")
    _component(admin_session, arranged, other, other_scan, "web_server", "Apache")

    response = api.get(components_url(asset.id))

    assert [item["id"] for item in response.json()["items"]] == [str(own.id)]
    assert response.json()["total"] == 1
    assert "Apache" not in response.text


def test_the_current_filter_narrows_the_list(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    current = _component(admin_session, arranged, asset, scan, "web_server", "nginx")
    retired = _component(admin_session, arranged, asset, scan, "web_server", "Apache", current=False)

    everything = api.get(components_url(asset.id))
    only_current = api.get(components_url(asset.id), params={"current": "true"})
    only_retired = api.get(components_url(asset.id), params={"current": "false"})

    assert [item["id"] for item in everything.json()["items"]] == [str(retired.id), str(current.id)]
    assert [item["id"] for item in only_current.json()["items"]] == [str(current.id)]
    assert only_current.json()["total"] == 1
    assert only_current.json()["items"][0]["current"] is True
    assert [item["id"] for item in only_retired.json()["items"]] == [str(retired.id)]
    assert only_retired.json()["total"] == 1
    assert only_retired.json()["items"][0]["current"] is False
    assert api.get(components_url(asset.id), params={"current": "maybe"}).status_code == 422


def test_pagination_is_bounded(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    for index in range(5):
        _component(admin_session, arranged, asset, scan, "web_server", f"server-{index}")

    everything = [item["id"] for item in api.get(components_url(asset.id)).json()["items"]]
    first = api.get(components_url(asset.id), params={"limit": 2})
    second = api.get(components_url(asset.id), params={"limit": 2, "offset": 2})
    assert [item["id"] for item in first.json()["items"]] == everything[:2]
    assert first.json()["total"] == 5
    assert first.json()["limit"] == 2
    assert [item["id"] for item in second.json()["items"]] == everything[2:4]
    assert second.json()["offset"] == 2
    assert api.get(components_url(asset.id), params={"offset": 9}).json()["items"] == []
    for params in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
        assert api.get(components_url(asset.id), params=params).status_code == 422


def test_an_unknown_asset_a_deleted_asset_and_a_bad_identifier_are_refused(
    api: TestClient, admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    _component(admin_session, arranged, asset, scan, "web_server", "nginx")

    unknown = api.get(components_url(uuid.uuid4()))
    assert unknown.status_code == 404
    assert unknown.json()["error"]["message"] == "Asset not found."

    asset.deleted_at = now()
    admin_session.commit()
    deleted = api.get(components_url(asset.id))
    assert deleted.status_code == 404
    assert deleted.json()["error"]["message"] == "Asset not found."
    assert "nginx" not in deleted.text

    malformed = api.get(components_url("not-a-uuid"))
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "validation_error"

    api.cookies.clear()
    assert api.get(components_url(asset.id)).status_code == 401


def test_components_share_the_read_allowance(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset)
    _component(admin_session, arranged, asset, scan, "web_server", "nginx")

    with client_with_settings(
        limited_api, settings, FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR=5, FINDINGS_READ_RATE_LIMIT_PER_HOUR=1
    ) as client:
        assert client.get(components_url(asset.id)).status_code == 200
        # The organization's ceiling is reached.
        refused = client.get(components_url(asset.id))
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": "findings.read", "limit": 1, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1
