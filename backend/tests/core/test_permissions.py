"""The role permission matrix (WP0; the API and the permission tests share it)."""

from __future__ import annotations

from itertools import pairwise

import pytest

from app.core.permissions import MINIMUM_ROLE, PUBLIC_ROUTES, Action, Role, allows, permissions_for

ROLES = [Role.VIEWER, Role.ANALYST, Role.ADMIN, Role.OWNER]


def test_every_action_has_a_minimum_role() -> None:
    assert set(MINIMUM_ROLE) == set(Action)


def test_roles_are_ordered() -> None:
    assert [role.rank for role in ROLES] == [1, 2, 3, 4]
    assert [role.value for role in ROLES] == ["viewer", "analyst", "admin", "owner"]


def test_permissions_are_cumulative() -> None:
    for lower, higher in pairwise(ROLES):
        assert set(permissions_for(lower)) < set(permissions_for(higher))


def test_expected_minimum_roles() -> None:
    expected = {
        Action.ORGANIZATION_READ: Role.VIEWER,
        Action.MEMBERS_READ: Role.VIEWER,
        Action.ASSET_READ: Role.VIEWER,
        Action.SCAN_READ: Role.VIEWER,
        Action.FINDING_READ: Role.VIEWER,
        Action.REPORT_READ: Role.VIEWER,
        Action.REPORT_DOWNLOAD: Role.VIEWER,
        Action.DASHBOARD_READ: Role.VIEWER,
        Action.ASSET_CREATE: Role.ANALYST,
        Action.ASSET_VERIFY: Role.ANALYST,
        Action.SCAN_CREATE: Role.ANALYST,
        Action.SCAN_CANCEL: Role.ANALYST,
        Action.FINDING_TRIAGE: Role.ANALYST,
        Action.REPORT_CREATE: Role.ANALYST,
        Action.ASSET_UPDATE: Role.ADMIN,
        Action.ASSET_DELETE: Role.ADMIN,
        Action.AUDIT_READ: Role.ADMIN,
        Action.MEMBERS_MANAGE: Role.ADMIN,
        Action.MEMBERS_MANAGE_OWNER: Role.OWNER,
        Action.ORGANIZATION_UPDATE: Role.OWNER,
        Action.ORGANIZATION_DELETE: Role.OWNER,
    }
    assert {action: MINIMUM_ROLE[action] for action in expected} == expected


def test_allows_matches_the_matrix() -> None:
    for action, minimum in MINIMUM_ROLE.items():
        for role in ROLES:
            assert allows(role, action) is (role.rank >= minimum.rank)


def test_an_action_outside_the_matrix_is_denied_for_every_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(MINIMUM_ROLE, Action.ASSET_READ)
    assert all(allows(role, Action.ASSET_READ) is False for role in ROLES)


def test_public_routes_are_the_documented_nine() -> None:
    assert {
        "GET /",
        "GET /health/live",
        "GET /health/ready",
        "POST /auth/register",
        "POST /auth/login",
        "POST /auth/verify-email",
        "POST /auth/resend-verification",
        "POST /auth/forgot-password",
        "POST /auth/reset-password",
    } == PUBLIC_ROUTES
