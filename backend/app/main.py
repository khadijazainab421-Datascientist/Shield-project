"""The CyberShield API application.

`create_app` builds the ASGI application from a `Settings` object, so tests can
build one with test settings. The module-level `app` is what the server runs:

    uvicorn app.main:app --host 0.0.0.0 --port 8000 --timeout-keep-alive 65

`--timeout-keep-alive` has to stay above the idle time of the proxy in front of
the API. The report pages poll every five seconds, which is uvicorn's default:
a proxy that reuses an idle connection (the Next.js rewrite, for one) then gets
`ECONNRESET` as the next poll arrives, and answers 500 for a request the API
never saw.

Every error leaves the application through the same envelope
(`app.core.errors.AppError.to_dict`), and every response carries the security
headers and a request id added by `SecurityMiddleware`.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import Settings, get_settings
from app.core.errors import AppError, RateLimitedError
from app.core.logging import configure_logging, get_logger
from app.core.middleware import INTERNAL_ERROR_CODE, INTERNAL_ERROR_MESSAGE, SecurityMiddleware
from app.modules.ai.router import router as ai_router
from app.modules.assets.router import router as assets_router
from app.modules.audit.router import router as audit_router
from app.modules.auth.router import router as auth_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.findings.router import asset_components_router, scan_findings_router
from app.modules.findings.router import router as findings_router
from app.modules.health.router import router as health_router
from app.modules.infrastructure.router import router as infrastructure_router
from app.modules.monitoring.router import asset_monitor_router
from app.modules.monitoring.router import router as monitoring_router
from app.modules.notifications.router import router as notifications_router
from app.modules.organizations.router import router as organizations_router
from app.modules.reports.router import router as reports_router
from app.modules.scans.router import asset_scans_router
from app.modules.scans.router import router as scans_router

logger = get_logger("app.main")

API_VERSION = "1.0.0"

_HTTP_ERROR_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    429: "rate_limited",
    503: "service_unavailable",
}


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", "") or uuid.uuid4().hex)


def _envelope(
    status_code: int,
    code: str,
    message: str,
    request_id: str,
    details: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    error: dict[str, Any] = {"code": code, "message": message, "request_id": request_id}
    if details:
        error["details"] = details
    return JSONResponse(status_code=status_code, content={"error": error}, headers=headers)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        configure_logging(settings.LOG_LEVEL, settings.LOG_JSON)
        logger.info("application starting")
        yield
        logger.info("application stopped")

    application = FastAPI(
        title=settings.APP_NAME,
        version=API_VERSION,
        description="CyberShield Phase 1 API. Findings are configuration observations, not proof of exploitability.",
        docs_url="/api/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )
    application.state.settings = settings

    @application.exception_handler(AppError)
    async def _handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitedError) else None
        return JSONResponse(status_code=exc.status_code, content=exc.to_dict(_request_id(request)), headers=headers)

    @application.exception_handler(RequestValidationError)
    async def _handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = {
            "errors": [
                {
                    "location": [str(part) for part in error.get("loc", ())],
                    "message": str(error.get("msg", "")),
                    "type": str(error.get("type", "")),
                }
                for error in exc.errors()
            ]
        }
        return _envelope(
            422, "validation_error", "The request body or parameters are invalid.", _request_id(request), details
        )

    @application.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _HTTP_ERROR_CODES.get(exc.status_code, "http_error")
        message = exc.detail if isinstance(exc.detail, str) else "The request could not be completed."
        return _envelope(exc.status_code, code, message, _request_id(request))

    # Fallback for an error raised outside the middleware stack. Inside it,
    # SecurityMiddleware answers unexpected errors itself so that the response
    # carries the security headers and a logged status code.
    @application.exception_handler(Exception)
    async def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        request_id = _request_id(request)
        logger.exception("unhandled error", extra={"request_id": request_id, "path": request.url.path})
        return _envelope(500, INTERNAL_ERROR_CODE, INTERNAL_ERROR_MESSAGE, request_id)

    if settings.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "X-CSRF-Token", "X-Request-ID"],
            expose_headers=["X-Request-ID"],
            max_age=600,
        )
    # Added last, so it is the outermost middleware: every response, including
    # error responses, unexpected errors, and CORS preflight answers, gets the
    # security headers.
    application.add_middleware(SecurityMiddleware, settings=settings)

    application.include_router(health_router)
    # Feature routers are mounted under /api/v1 by the module that owns them.
    application.include_router(auth_router)
    application.include_router(organizations_router)
    application.include_router(assets_router)
    application.include_router(scans_router)
    application.include_router(asset_scans_router)
    application.include_router(findings_router)
    application.include_router(scan_findings_router)
    application.include_router(asset_components_router)
    application.include_router(dashboard_router)
    application.include_router(reports_router)
    application.include_router(ai_router)
    application.include_router(infrastructure_router)
    application.include_router(monitoring_router)
    application.include_router(asset_monitor_router)
    application.include_router(notifications_router)
    application.include_router(audit_router)
    return application


app = create_app()
