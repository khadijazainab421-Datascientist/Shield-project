"""Health probes (WP0)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.db.session import reset_engine
from app.main import create_app


@pytest.fixture()
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def test_liveness(client: TestClient) -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_the_root_is_a_service_index(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {
        "service": "CyberShield",
        "status": "ok",
        "api": "/api/v1",
        "health": {"liveness": "/health/live", "readiness": "/health/ready"},
        "documentation": "/api/docs",
        "openapi": "/api/openapi.json",
    }


def test_the_root_omits_the_documentation_when_it_is_disabled(settings: Settings) -> None:
    disabled = settings.model_copy(update={"API_DOCS_ENABLED": False})
    with TestClient(create_app(disabled)) as client:
        response = client.get("/")
    assert response.status_code == 200
    assert "documentation" not in response.json()
    assert "openapi" not in response.json()


BROWSER_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"


@pytest.mark.parametrize("accept", ["*/*", "application/json", "application/json, text/html;q=0.5", ""])
def test_api_clients_keep_the_json_index(client: TestClient, accept: str) -> None:
    response = client.get("/", headers={"Accept": accept})
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.headers["vary"] == "Accept"
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["service"] == "CyberShield"


@pytest.mark.parametrize("accept", [BROWSER_ACCEPT, "text/html", "text/*", "text/html;q=0.9, application/json;q=0.1"])
def test_a_browser_gets_a_static_page(client: TestClient, accept: str) -> None:
    response = client.get("/", headers={"Accept": accept})
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.headers["cache-control"] == "no-store"
    body = response.text
    assert "<h1>CyberShield API</h1>" in body
    assert 'href="/api/docs"' in body
    assert 'href="/api/openapi.json"' in body
    assert 'href="/health/live"' in body
    assert 'href="/health/ready"' in body
    assert body.count('target="_blank" rel="noopener"') == 4
    assert "<script" not in body
    assert "<form" not in body
    assert "onclick" not in body


def test_the_page_omits_the_documentation_link_when_it_is_disabled(settings: Settings) -> None:
    disabled = settings.model_copy(update={"API_DOCS_ENABLED": False})
    with TestClient(create_app(disabled)) as client:
        response = client.get("/", headers={"Accept": BROWSER_ACCEPT})
    assert "/api/docs" not in response.text
    assert 'href="/health/live"' in response.text


def test_the_service_name_is_escaped_in_the_page(settings: Settings) -> None:
    named = settings.model_copy(update={"APP_NAME": "Cyber<Shield> & Co"})
    with TestClient(create_app(named)) as client:
        response = client.get("/", headers={"Accept": BROWSER_ACCEPT})
    assert "Cyber&lt;Shield&gt; &amp; Co" in response.text
    assert "Cyber<Shield>" not in response.text


def test_the_page_may_not_be_framed_by_default(client: TestClient) -> None:
    response = client.get("/", headers={"Accept": BROWSER_ACCEPT})
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors" not in response.headers["content-security-policy"]


def test_only_the_page_names_the_origins_that_may_frame_it(settings: Settings) -> None:
    allowed = settings.model_copy(update={"PREVIEW_FRAME_ANCESTORS": "https://pane.example"})
    with TestClient(create_app(allowed)) as client:
        page = client.get("/", headers={"Accept": BROWSER_ACCEPT})
        data = client.get("/", headers={"Accept": "application/json"})
        probe = client.get("/health/live")
    # The header is kept; browsers that understand the directive use it instead.
    assert page.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors https://pane.example" in page.headers["content-security-policy"]
    assert "default-src 'none'" in page.headers["content-security-policy"]
    assert "content-security-policy" not in data.headers
    assert data.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" not in probe.headers
    assert probe.headers["x-frame-options"] == "DENY"


@pytest.mark.integration
def test_readiness_reports_both_dependencies(client: TestClient) -> None:
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "checks": {"database": "ok", "redis": "ok"}}


@pytest.mark.integration
def test_readiness_fails_without_leaking_the_connection_details(settings: Settings) -> None:
    broken = settings.model_copy(update={"DATABASE_URL": "postgresql+psycopg://nobody:nope@127.0.0.1:1/none"})
    try:
        with TestClient(create_app(broken)) as client:
            response = client.get("/health/ready")
    finally:
        reset_engine()
    assert response.status_code == 503
    error = response.json()["error"]
    assert error["code"] == "service_unavailable"
    assert error["details"]["checks"] == {"database": "failed", "redis": "ok"}
    assert "nobody" not in response.text
    assert "nope" not in response.text


def test_health_routes_need_no_session(client: TestClient) -> None:
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code in {200, 503}
