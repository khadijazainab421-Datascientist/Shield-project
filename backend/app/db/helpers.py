"""Small helpers shared by the services that write to the database."""

from __future__ import annotations

from typing import Any, cast

from sqlalchemy import CursorResult, Result
from sqlalchemy.exc import IntegrityError


def rowcount(result: Result[Any]) -> int:
    """Rows changed by an UPDATE or DELETE. `Session.execute` returns a `CursorResult` for those."""
    return int(cast("CursorResult[Any]", result).rowcount)


def violates_constraint(exc: IntegrityError, name: str) -> bool:
    """True when the error is a violation of the named constraint or unique index."""
    diagnostic = getattr(exc.orig, "diag", None)
    return getattr(diagnostic, "constraint_name", None) == name
