"""The application shell: security headers, the error envelope, CORS, and docs (WP0)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.core.config import Settings
from app.core.errors import ConflictError, ForbiddenError, RateLimitedError
from app.main import create_app
from tests.support.settings import production_settings


class Payload(BaseModel):
    """Request model for the validation-error test.

    It is defined at module level on purpose: with postponed annotations
    (`from __future__ import annotations`) a model defined inside a function
    cannot be resolved from the endpoint's globals, and FastAPI would read the
    parameter as a query parameter. Every model in the application is a
    module-level class for the same reason.
    """

    count: int


@pytest.fixture()
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        yield test_client


def test_security_headers_and_request_id(client: TestClient) -> None:
    response = client.get("/health/live", headers={"X-Request-ID": "abcdefgh1234"})
    assert response.status_code == 200
    assert response.headers["x-request-id"] == "abcdefgh1234"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cross-origin-opener-policy"] == "same-origin"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert "camera=()" in response.headers["permissions-policy"]
    assert "strict-transport-security" not in response.headers  # only in production


def test_an_invalid_request_id_is_replaced(client: TestClient) -> None:
    response = client.get("/health/live", headers={"X-Request-ID": "not a valid id!"})
    generated = response.headers["x-request-id"]
    assert generated != "not a valid id!"
    assert len(generated) >= 32


def test_hsts_is_sent_in_production() -> None:
    with TestClient(create_app(Settings(**production_settings()))) as client:
        response = client.get("/health/live")
    assert response.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"


def test_unknown_route_uses_the_error_envelope(client: TestClient) -> None:
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    assert response.headers["cache-control"] == "no-store"
    error = response.json()["error"]
    assert error["code"] == "not_found"
    assert error["request_id"] == response.headers["x-request-id"]


def test_method_not_allowed_uses_the_error_envelope(client: TestClient) -> None:
    response = client.post("/health/live")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"


def test_application_errors_use_the_envelope(settings: Settings) -> None:
    app = create_app(settings)

    @app.get("/api/v1/_test/conflict")
    def conflict() -> None:
        raise ConflictError("An account with this email already exists.", details={"field": "email"})

    @app.get("/api/v1/_test/forbidden")
    def forbidden() -> None:
        raise ForbiddenError("You do not have permission to perform this action.")

    @app.get("/api/v1/_test/limited")
    def limited() -> None:
        raise RateLimitedError("Too many requests.", retry_after=30)

    with TestClient(app) as client:
        conflict_response = client.get("/api/v1/_test/conflict")
        forbidden_response = client.get("/api/v1/_test/forbidden")
        limited_response = client.get("/api/v1/_test/limited")

    assert conflict_response.status_code == 409
    assert conflict_response.json()["error"] == {
        "code": "conflict",
        "message": "An account with this email already exists.",
        "details": {"field": "email"},
        "request_id": conflict_response.headers["x-request-id"],
    }
    assert forbidden_response.status_code == 403
    assert forbidden_response.json()["error"]["code"] == "forbidden"
    assert limited_response.status_code == 429
    assert limited_response.headers["retry-after"] == "30"


def test_validation_errors_use_the_envelope(settings: Settings) -> None:
    app = create_app(settings)

    @app.post("/api/v1/_test/echo")
    def echo(payload: Payload) -> dict[str, int]:
        return {"count": payload.count}

    with TestClient(app) as client:
        response = client.post("/api/v1/_test/echo", json={"count": "many"})

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"]["errors"][0]["location"] == ["body", "count"]
    assert error["details"]["errors"][0]["type"] == "int_parsing"


def test_request_body_limit(settings: Settings) -> None:
    app = create_app(settings.model_copy(update={"MAX_REQUEST_BODY_BYTES": 1024}))

    @app.post("/api/v1/_test/upload")
    def upload() -> dict[str, str]:
        return {"ok": "yes"}

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/_test/upload",
            content=b"x" * 2048,
            headers={"Content-Type": "application/octet-stream"},
        )

    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


def test_unexpected_errors_do_not_leak_details(settings: Settings) -> None:
    app = create_app(settings)

    @app.get("/api/v1/_test/crash")
    def crash() -> None:
        raise RuntimeError("secret-value-123")

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/api/v1/_test/crash")

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "secret-value-123" not in response.text
    assert response.headers["x-content-type-options"] == "nosniff"


def test_cors_is_limited_to_the_configured_origins(settings: Settings) -> None:
    configured = settings.model_copy(update={"CORS_ORIGINS": "https://app.example.com"})
    with TestClient(create_app(configured)) as client:
        allowed = client.options(
            "/api/v1/_test",
            headers={"Origin": "https://app.example.com", "Access-Control-Request-Method": "GET"},
        )
        denied = client.options(
            "/api/v1/_test",
            headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
        )
    assert allowed.headers["access-control-allow-origin"] == "https://app.example.com"
    assert allowed.headers["access-control-allow-credentials"] == "true"
    assert "access-control-allow-origin" not in denied.headers


def test_no_cors_headers_without_configured_origins(client: TestClient) -> None:
    response = client.get("/health/live", headers={"Origin": "https://app.example.com"})
    assert "access-control-allow-origin" not in response.headers


def test_documentation_is_enabled_outside_production_and_disabled_in_production(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/docs").status_code == 200
        assert client.get("/api/openapi.json").status_code == 200
    with TestClient(create_app(Settings(**production_settings()))) as client:
        assert client.get("/api/docs").status_code == 404
        assert client.get("/api/openapi.json").status_code == 404
