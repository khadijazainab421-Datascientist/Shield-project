"""Route-table helpers for tests.

FastAPI 0.165 keeps an included router as one lazy entry in `app.routes`; the
routes themselves live in the original router. These helpers walk both shapes,
so they work whether a route was added directly or through `include_router`.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute


def iter_routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
            continue
        original = getattr(route, "original_router", None)
        if original is not None:
            yield from iter_routes(original.routes)
        elif hasattr(route, "routes"):
            yield from iter_routes(route.routes)


def api_routes(app: FastAPI, prefix: str = "/api/v1") -> list[APIRoute]:
    return [route for route in iter_routes(app.routes) if route.path.startswith(prefix)]
