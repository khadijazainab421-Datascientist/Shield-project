"""The notifications API: the caller's own feed, read state, and isolation (PKG-4)."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.permissions import Role
from app.main import create_app
from app.modules.auth.models import User, UserSession
from app.modules.notifications.models import Notification
from app.modules.organizations.models import Organization
from tests.support.factories import create_notification, now
from tests.support.http import csrf, login, sign_in

pytestmark = pytest.mark.integration

URL = "/api/v1/notifications"
READ_ALL_URL = f"{URL}/read-all"


def read_url(notification_id: object) -> str:
    return f"{URL}/{notification_id}/read"


@dataclass(frozen=True)
class Account:
    client: TestClient
    organization: Organization
    user: User


def _account(client: TestClient, admin_session: Session, name: str) -> Account:
    body = sign_in(client, organization_name=name)
    organization = admin_session.get(Organization, uuid.UUID(body["organization"]["id"]))
    user = admin_session.get(User, uuid.UUID(body["user"]["id"]))
    assert organization is not None and user is not None
    return Account(client, organization, user)


def _add(
    admin_session: Session, organization: Organization, user: User, *, count: int = 1, read: bool = False
) -> list[Notification]:
    """`count` notifications, the last one the newest."""
    rows = []
    for index in range(count):
        row = create_notification(admin_session, organization, user)
        row.title = f"{organization.name} {index}"
        row.payload = {"scan_id": str(uuid.uuid4())}
        row.created_at = now() - timedelta(minutes=count - index)
        row.read_at = now() if read else None
        rows.append(row)
    admin_session.commit()
    return rows


def _unread(admin_session: Session, row: Notification) -> bool:
    admin_session.expire_all()
    stored = admin_session.get(Notification, row.id)
    assert stored is not None
    return stored.read_at is None


def test_the_feed_is_newest_first_paged_and_counts_unread(api: TestClient, admin_session: Session) -> None:
    owner = _account(api, admin_session, "Feed")
    old = _add(admin_session, owner.organization, owner.user, count=1, read=True)
    new = _add(admin_session, owner.organization, owner.user, count=3)
    old[0].created_at = now() - timedelta(days=1)
    admin_session.commit()
    newest_first = [str(row.id) for row in [*reversed(new), *old]]

    body = api.get(URL).json()
    assert [item["id"] for item in body["items"]] == newest_first
    assert (body["total"], body["unread_count"]) == (4, 3)
    assert set(body["items"][0]) == {"id", "type", "title", "body", "payload", "read_at", "created_at"}

    second = api.get(URL, params={"limit": 2, "offset": 2}).json()
    assert [item["id"] for item in second["items"]] == newest_first[2:]
    assert (second["total"], second["limit"], second["offset"], second["unread_count"]) == (4, 2, 2, 3)

    # The filter narrows the items and the total, never the bell's count.
    unread = api.get(URL, params={"unread": "true"}).json()
    assert (unread["total"], unread["unread_count"]) == (3, 3)
    read = api.get(URL, params={"unread": "false"}).json()
    assert [item["id"] for item in read["items"]] == [str(old[0].id)]
    assert read["unread_count"] == 3


def test_reading_one_is_idempotent_and_keeps_the_first_time(api: TestClient, admin_session: Session) -> None:
    owner = _account(api, admin_session, "One")
    first, second = _add(admin_session, owner.organization, owner.user, count=2)

    answer = api.post(read_url(first.id), headers=csrf(api))
    assert answer.status_code == 200
    read_at = answer.json()["read_at"]
    assert read_at is not None
    assert api.post(read_url(first.id), headers=csrf(api)).json()["read_at"] == read_at
    assert _unread(admin_session, second)
    assert api.get(URL).json()["unread_count"] == 1


def test_reading_all_changes_only_the_unread_ones(api: TestClient, admin_session: Session) -> None:
    owner = _account(api, admin_session, "All")
    _add(admin_session, owner.organization, owner.user, count=1, read=True)
    _add(admin_session, owner.organization, owner.user, count=2)
    assert api.post(READ_ALL_URL, headers=csrf(api)).json() == {"updated": 2, "unread_count": 0}
    assert api.post(READ_ALL_URL, headers=csrf(api)).json() == {"updated": 0, "unread_count": 0}


def test_another_organizations_notifications_are_never_shown_or_changed(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    first = _account(api, admin_session, "Organization A")
    second = _account(make_client(), admin_session, "Organization B")
    foreign = _add(admin_session, first.organization, first.user)[0]

    listing = second.client.get(URL)
    assert listing.json()["items"] == []
    assert (listing.json()["total"], listing.json()["unread_count"]) == (0, 0)
    refused = second.client.post(read_url(foreign.id), headers=csrf(second.client))
    unknown = second.client.post(read_url(uuid.uuid4()), headers=csrf(second.client))
    assert refused.status_code == unknown.status_code == 404
    assert refused.json()["error"]["message"] == unknown.json()["error"]["message"]
    assert second.client.post(READ_ALL_URL, headers=csrf(second.client)).json()["updated"] == 0
    assert _unread(admin_session, foreign)


@pytest.mark.parametrize("role", [role.value for role in Role])
def test_a_member_never_sees_or_changes_a_colleagues_notifications(
    role: str,
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    """Row-level security cannot separate two members of one organization; the query has to."""
    owner = _account(api, admin_session, "Shared")
    member = add_member(owner.organization.id, role)
    client = make_client()
    assert login(client, member.email).status_code == 200
    colleagues = _add(admin_session, owner.organization, owner.user)[0]
    own = _add(admin_session, owner.organization, member)[0]

    body = client.get(URL).json()
    assert [item["id"] for item in body["items"]] == [str(own.id)]
    assert (body["total"], body["unread_count"]) == (1, 1)
    assert client.post(read_url(colleagues.id), headers=csrf(client)).status_code == 404
    assert client.post(READ_ALL_URL, headers=csrf(client)).json()["updated"] == 1
    assert _unread(admin_session, colleagues)
    assert not _unread(admin_session, own)


def test_a_session_and_a_csrf_token_are_required(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    owner = _account(api, admin_session, "Guard")
    row = _add(admin_session, owner.organization, owner.user)[0]
    for url in (read_url(row.id), READ_ALL_URL):
        answer = api.post(url)
        assert answer.status_code == 403
        assert answer.json()["error"]["code"] == "csrf_failed"
    anonymous = make_client()
    assert anonymous.get(URL).status_code == 401
    assert anonymous.post(READ_ALL_URL).status_code == 401
    assert _unread(admin_session, row)


def test_the_limit_is_per_member(
    limited_api: TestClient, settings: Settings, admin_session: Session, add_member: Callable[..., User]
) -> None:
    owner = _account(limited_api, admin_session, "Limited")
    member = add_member(owner.organization.id, "viewer")
    limited = create_app(settings.model_copy(update={"NOTIFICATIONS_RATE_LIMIT_PER_MEMBER_PER_HOUR": 2}))
    with TestClient(limited) as first, TestClient(limited) as second:
        first.cookies.update(limited_api.cookies)
        assert login(second, member.email).status_code == 200
        assert [first.get(URL).status_code for _ in range(3)] == [200, 200, 429]
        assert second.get(URL).status_code == 200


def test_polling_the_feed_does_not_keep_an_idle_session_alive(api: TestClient, admin_session: Session) -> None:
    """The bell reads the feed on a timer, so the read must not count as the user's activity."""
    _account(api, admin_session, "Idle")
    row = admin_session.scalars(select(UserSession)).one()
    idle_since = now() - timedelta(hours=1)
    row.last_seen_at = idle_since
    admin_session.commit()

    assert api.get(URL).status_code == 200
    admin_session.expire_all()
    assert admin_session.scalars(select(UserSession)).one().last_seen_at == idle_since

    assert api.post(READ_ALL_URL, headers=csrf(api)).status_code == 200  # something the user did
    admin_session.expire_all()
    assert admin_session.scalars(select(UserSession)).one().last_seen_at > idle_since
