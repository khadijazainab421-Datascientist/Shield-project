"""Pagination primitives (WP0)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.pagination import PageParams, paginate
from app.db.session import get_session_factory
from app.modules.auth.models import User
from tests.support.factories import create_user

pytestmark = pytest.mark.integration


def test_paginate_returns_the_page_and_the_total(admin_session: Session) -> None:
    for index in range(5):
        create_user(admin_session, email=f"page-{index}@example.com")
    admin_session.commit()

    with get_session_factory()() as session:
        statement = select(User).order_by(User.email)
        first = paginate(session, statement, PageParams(limit=2, offset=0))
        assert (first.total, first.limit, first.offset) == (5, 2, 0)
        assert [user.email for user in first.items] == ["page-0@example.com", "page-1@example.com"]

        last = paginate(session, statement, PageParams(limit=2, offset=4))
        assert last.total == 5
        assert [user.email for user in last.items] == ["page-4@example.com"]

        empty = paginate(session, statement, PageParams(limit=2, offset=50))
        assert empty.items == []
        assert empty.total == 5


def test_paginate_respects_a_filter(admin_session: Session) -> None:
    create_user(admin_session, email="keep@example.com")
    create_user(admin_session, email="drop@example.com")
    admin_session.commit()

    with get_session_factory()() as session:
        page = paginate(session, select(User).where(User.email == "keep@example.com"), PageParams())
    assert page.total == 1
    assert [user.email for user in page.items] == ["keep@example.com"]


def test_page_params_bounds() -> None:
    assert PageParams().model_dump() == {"limit": 20, "offset": 0}
    with pytest.raises(ValidationError):
        PageParams(limit=0)
    with pytest.raises(ValidationError):
        PageParams(limit=101)
    with pytest.raises(ValidationError):
        PageParams(offset=-1)
