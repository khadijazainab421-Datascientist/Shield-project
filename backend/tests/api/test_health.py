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
