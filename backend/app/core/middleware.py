"""Request context, request-size limit, security headers, and access logging."""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Callable, MutableMapping
from typing import Any

from starlette.datastructures import Headers
from starlette.responses import JSONResponse

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger("app.request")

INTERNAL_ERROR_CODE = "internal_error"
INTERNAL_ERROR_MESSAGE = "An unexpected error occurred."

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (
        b"permissions-policy",
        b"accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
        b"microphone=(), payment=(), usb=()",
    ),
)


class _BodyTooLarge(Exception):
    pass


class SecurityMiddleware:
    """Pure ASGI middleware: request id, size limit, security headers, logging."""

    def __init__(self, app: Any, *, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(
        self, scope: MutableMapping[str, Any], receive: Callable[..., Any], send: Callable[..., Any]
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        incoming_id = headers.get("x-request-id", "")
        request_id = incoming_id if _REQUEST_ID_PATTERN.match(incoming_id) else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id

        status_code: int | None = None
        response_started = False

        async def send_wrapper(message: MutableMapping[str, Any]) -> None:
            nonlocal status_code, response_started
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                response_started = True
                existing = list(message.get("headers", []))
                names = {name.lower() for name, _ in existing}
                for name, value in _SECURITY_HEADERS:
                    if name not in names:
                        existing.append((name, value))
                if scope.get("path", "").startswith("/api/") and b"cache-control" not in names:
                    existing.append((b"cache-control", b"no-store"))
                if self.settings.is_production and b"strict-transport-security" not in names:
                    existing.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                if b"x-request-id" not in names:
                    existing.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": existing}
            await send(message)

        started = time.perf_counter()
        client = scope.get("client") or ("", 0)
        max_body = self.settings.MAX_REQUEST_BODY_BYTES
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                too_large = int(content_length) > max_body
                reason = "Request body is too large."
            except ValueError:
                too_large, reason = True, "Invalid Content-Length header."
            if too_large:
                await self._error(scope, receive, send_wrapper, request_id, 413, "payload_too_large", reason)
                self._log_request(scope, request_id, status_code, started, client)
                return

        received = 0

        async def receive_wrapper() -> MutableMapping[str, Any]:
            nonlocal received
            message: MutableMapping[str, Any] = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_body:
                    raise _BodyTooLarge
            return message

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except _BodyTooLarge:
            if response_started:
                raise
            await self._error(
                scope, receive, send_wrapper, request_id, 413, "payload_too_large", "Request body is too large."
            )
        except Exception:
            # Answering here rather than letting the server's error middleware
            # do it keeps the response on the path that adds the security
            # headers and records the status code.
            if response_started:
                raise
            logger.exception(
                "unhandled error",
                extra={"request_id": request_id, "method": scope.get("method"), "path": scope.get("path")},
            )
            await self._error(
                scope, receive, send_wrapper, request_id, 500, INTERNAL_ERROR_CODE, INTERNAL_ERROR_MESSAGE
            )
        finally:
            self._log_request(scope, request_id, status_code, started, client)

    def _log_request(
        self,
        scope: MutableMapping[str, Any],
        request_id: str,
        status_code: int | None,
        started: float,
        client: tuple[Any, ...],
    ) -> None:
        logger.info(
            "request",
            extra={
                "request_id": request_id,
                "method": scope.get("method"),
                "path": scope.get("path"),
                "status_code": status_code,
                "duration_ms": int((time.perf_counter() - started) * 1000),
                "client_ip": client[0],
            },
        )

    async def _error(
        self,
        scope: MutableMapping[str, Any],
        receive: Callable[..., Any],
        send: Callable[..., Any],
        request_id: str,
        status_code: int,
        code: str,
        message: str,
    ) -> None:
        response = JSONResponse(
            status_code=status_code,
            content={"error": {"code": code, "message": message, "request_id": request_id}},
        )
        await response(scope, receive, send)


def client_ip(scope: MutableMapping[str, Any], headers: Headers, settings: Settings) -> str:
    """The caller's address; X-Forwarded-For is honoured only behind a trusted proxy."""
    if settings.TRUSTED_PROXY:
        forwarded = headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()[:45]
    client = scope.get("client")
    return str(client[0])[:45] if client else ""
