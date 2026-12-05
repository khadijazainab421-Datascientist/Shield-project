"""Pagination primitives shared by every list endpoint."""

from __future__ import annotations

from typing import Generic, TypeVar, cast

from pydantic import BaseModel, Field
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

T = TypeVar("T")


class PageParams(BaseModel):
    limit: int = Field(default=20, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


def paginate(session: Session, statement: Select[tuple[T]], params: PageParams) -> Page[T]:
    """Run `statement` with limit/offset and return the total count."""
    count_statement = select(func.count()).select_from(statement.order_by(None).subquery())
    total = int(session.scalar(count_statement) or 0)
    # `scalars()` yields the first column of each row. SQLAlchemy 2.1's variadic
    # result typing does not narrow that for a generic Select, hence the cast.
    rows = cast("list[T]", session.scalars(statement.limit(params.limit).offset(params.offset)).all())
    return Page[T](items=rows, total=total, limit=params.limit, offset=params.offset)
