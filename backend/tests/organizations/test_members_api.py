"""The read-only member list (plan Section 5.5; roles are assigned by the operator command)."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.modules.auth.models import User
from tests.support.factories import create_membership, create_organization, create_user
from tests.support.http import MEMBERS_URL, sign_in

MEMBER_FIELDS = {"user_id", "email", "full_name", "role", "joined_at"}


def test_members_lists_every_member_with_their_role(client: TestClient, add_member: Callable[..., User]) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    analyst = add_member(body["organization"]["id"], "analyst", full_name="Ada Lovelace")
    viewer = add_member(body["organization"]["id"], "viewer", full_name="Grace Hopper")

    response = client.get(MEMBERS_URL)
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 3
    assert data["limit"] == 20
    assert data["offset"] == 0
    # Oldest membership first: the owner registered before the others were added.
    assert data["items"][0]["email"] == body["user"]["email"]
    assert {item["email"] for item in data["items"]} == {body["user"]["email"], analyst.email, viewer.email}
    by_email = {item["email"]: item for item in data["items"]}
    assert by_email[analyst.email]["role"] == "analyst"
    assert by_email[analyst.email]["full_name"] == "Ada Lovelace"
    assert by_email[analyst.email]["user_id"] == str(analyst.id)
    assert by_email[viewer.email]["role"] == "viewer"
    for item in data["items"]:
        assert set(item) == MEMBER_FIELDS
        assert isinstance(item["joined_at"], str)


def test_members_is_paginated(client: TestClient, add_member: Callable[..., User]) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    for role in ("admin", "analyst", "viewer"):
        add_member(body["organization"]["id"], role)
    everyone = {body["user"]["email"]} | {item["email"] for item in client.get(MEMBERS_URL).json()["items"]}
    assert len(everyone) == 4

    first = client.get(MEMBERS_URL, params={"limit": 2, "offset": 0}).json()
    second = client.get(MEMBERS_URL, params={"limit": 2, "offset": 2}).json()
    assert first["total"] == second["total"] == 4
    assert first["limit"] == second["limit"] == 2
    assert first["offset"] == 0
    assert second["offset"] == 2
    assert len(first["items"]) == len(second["items"]) == 2
    paged = [item["email"] for item in first["items"] + second["items"]]
    assert len(set(paged)) == 4
    assert set(paged) == everyone

    beyond = client.get(MEMBERS_URL, params={"limit": 2, "offset": 10}).json()
    assert beyond["items"] == []
    assert beyond["total"] == 4


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 101}, {"offset": -1}, {"limit": "many"}])
def test_invalid_pagination_is_refused(client: TestClient, params: dict[str, object]) -> None:
    sign_in(client, organization_name="Analytical Engines")
    response = client.get(MEMBERS_URL, params=params)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_members_requires_a_session(client: TestClient) -> None:
    response = client.get(MEMBERS_URL)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_members_of_another_organization_are_never_listed(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    other = create_organization(admin_session, name="Other Organization")
    stranger = create_user(admin_session, "stranger@example.com")
    create_membership(admin_session, other, stranger, role="owner")
    admin_session.commit()

    response = client.get(MEMBERS_URL)
    assert response.status_code == 200
    assert [item["email"] for item in response.json()["items"]] == [body["user"]["email"]]
    assert "stranger@example.com" not in response.text
