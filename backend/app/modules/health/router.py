"""Service index, liveness probe, and readiness probe.

All three routes are public: they are listed in `app.core.permissions.PUBLIC_ROUTES`
and need no session. They reveal no configuration values, only where the API is
and whether each dependency answered.
"""

from __future__ import annotations

from html import escape

import redis
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import text
from starlette.responses import Response

from app.core.config import Settings, get_settings
from app.core.errors import ServiceUnavailableError

router = APIRouter(tags=["health"])

# The service index is a static page: no scripts, no forms, no cookies, no
# API calls. Its policy therefore forbids every resource except its own
# inline stylesheet. `frame-ancestors` is added only when an operator names
# the origins that may frame it (a development preview pane).
_PAGE_POLICY = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

_PAGE_STYLE = """
body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; background: #ffffff; }
main { max-width: 40rem; }
h1 { font-size: 1.4rem; }
ul { line-height: 1.8; }
a { color: #0b57d0; }
"""


def _prefers_html(accept: str) -> bool:
    """Whether the client asked for HTML rather than JSON.

    A browser sends `text/html` with the highest quality. API clients send
    `application/json`, `*/*`, or nothing, and keep the JSON index.
    """
    best = {"text/html": 0.0, "application/json": 0.0}
    for item in accept.split(","):
        parameters = item.split(";")
        media = parameters[0].strip().lower()
        quality = 1.0
        for parameter in parameters[1:]:
            name, _, value = parameter.partition("=")
            if name.strip().lower() == "q":
                try:
                    quality = float(value.strip())
                except ValueError:
                    quality = 0.0
                break
        if media in {"text/html", "text/*", "*/*"}:
            best["text/html"] = max(best["text/html"], quality)
        if media in {"application/json", "application/*", "*/*"}:
            best["application/json"] = max(best["application/json"], quality)
    return best["text/html"] > best["application/json"]


def _index_document(settings: Settings) -> dict[str, object]:
    document: dict[str, object] = {
        "service": settings.APP_NAME,
        "status": "ok",
        "api": "/api/v1",
        "health": {"liveness": "/health/live", "readiness": "/health/ready"},
    }
    if settings.docs_enabled:
        document["documentation"] = "/api/docs"
        document["openapi"] = "/api/openapi.json"
    return document


def _index_page(settings: Settings) -> str:
    name = escape(settings.APP_NAME)
    links = [("Liveness probe", "/health/live"), ("Readiness probe", "/health/ready")]
    if settings.docs_enabled:
        links = [("API documentation", "/api/docs"), ("OpenAPI document", "/api/openapi.json"), *links]
    items = "\n".join(
        f'      <li><a href="{path}" target="_blank" rel="noopener">{label}</a></li>' for label, path in links
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{name} API</title>\n"
        f"<style>{_PAGE_STYLE}</style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        f"  <h1>{name} API</h1>\n"
        "  <p>This is the API. It has no web interface of its own; each link opens in a new tab.</p>\n"
        "  <ul>\n"
        f"{items}\n"
        "  </ul>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def _settings(request: Request) -> Settings:
    """The settings the application was created with, not the process-wide cached ones."""
    settings: Settings | None = getattr(request.app.state, "settings", None)
    return settings if settings is not None else get_settings()


def _database_ok(settings: Settings) -> bool:
    from app.db.session import get_engine

    try:
        with get_engine(settings).connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def _redis_ok(settings: Settings) -> bool:
    if not settings.REDIS_URL:
        return False
    try:
        with redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=2, socket_timeout=2) as client:
            return bool(client.ping())
    except redis.RedisError:
        return False


@router.get(
    "/",
    summary="Service index",
    response_model=None,
    responses={200: {"content": {"application/json": {}, "text/html": {}}}},
)
def index(request: Request) -> Response:
    """Where the API, the probes, and the documentation are.

    Browsers get a static page; API clients get the same information as JSON.
    The root of an API has no page of its own; this exists so that a request
    to `/` is answered with something useful instead of a 404.
    """
    settings = _settings(request)
    headers = {"Cache-Control": "no-store", "Vary": "Accept"}
    if not _prefers_html(request.headers.get("accept", "")):
        return JSONResponse(_index_document(settings), headers=headers)
    policy = _PAGE_POLICY
    if settings.PREVIEW_FRAME_ANCESTORS:
        # The middleware still sends `X-Frame-Options: DENY`. Browsers that
        # understand `frame-ancestors` use this directive instead, and frame
        # the page from the listed origins only.
        policy += f"; frame-ancestors {settings.PREVIEW_FRAME_ANCESTORS}"
    headers["Content-Security-Policy"] = policy
    return HTMLResponse(_index_page(settings), headers=headers)


@router.get("/health/live", summary="Liveness probe")
def live() -> dict[str, str]:
    """The process is running and able to answer requests."""
    return {"status": "ok"}


@router.get("/health/ready", summary="Readiness probe")
def ready(request: Request) -> dict[str, object]:
    """The process can reach its database and its Redis instance."""
    settings = _settings(request)
    checks = {
        "database": "ok" if _database_ok(settings) else "failed",
        "redis": "ok" if _redis_ok(settings) else "failed",
    }
    if "failed" in checks.values():
        raise ServiceUnavailableError("The service is not ready.", details={"checks": checks})
    return {"status": "ok", "checks": checks}
