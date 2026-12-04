"""The operator command for membership changes (plan Section 5.3, "Role assignment").

    python -m app.cli members add <email> --org <slug> --role <role>
    python -m app.cli members set-role <email> --org <slug> --role <role>
    python -m app.cli members remove <email> --org <slug>

The operator signs in with an existing account; the operator's role in the
target organization must allow the change; every change and every refusal is
audited. No API route calls this code (see tests/security/test_route_inventory.py).
"""

from __future__ import annotations

import getpass
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import cli
from app.core.config import Settings, get_settings
from app.core.errors import UnauthorizedError
from app.db.session import session_scope
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User, UserSession
from app.modules.auth.service import RequestContext
from app.modules.organizations import membership
from app.modules.organizations.membership import MemberChange, MemberChangeDenied, MemberOperation
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.factories import create_membership, create_organization
from tests.support.http import ORGANIZATION_URL, STRONG_PASSWORD, login, sign_in

CONTEXT = RequestContext(ip_address=None, user_agent="cli")


def _change(
    operation: MemberOperation,
    *,
    operator_email: str,
    org_slug: str,
    email: str,
    role: str | None = None,
    password: str = STRONG_PASSWORD,
    confirm: bool = True,
) -> MemberChange | None:
    """Sign the operator in and run one change, as the command does."""
    with session_scope() as session:
        operator = membership.authenticate_operator(
            session, get_settings(), email=operator_email, password=password, context=CONTEXT
        )
        return membership.change_member(
            session,
            operator=operator,
            operation=operation,
            organization_slug=org_slug,
            email=email,
            role=role,
            context=CONTEXT,
            confirm=lambda plan: confirm,
        )


def _refused(reason: str, operation: MemberOperation, **kwargs: object) -> None:
    with pytest.raises(MemberChangeDenied) as info:
        _change(operation, **kwargs)  # type: ignore[arg-type]
    assert info.value.status_code == 403
    assert info.value.details["reason"] == reason
    assert info.value.message == membership.DENIAL_MESSAGES[reason]


def _rows(admin_session: Session, action: str, organization_id: str | None = None) -> list[AuditLog]:
    statement = select(AuditLog).where(AuditLog.action == action)
    if organization_id is not None:
        statement = statement.where(AuditLog.organization_id == organization_id)
    return list(admin_session.scalars(statement.order_by(AuditLog.created_at)))


def _member_rows(admin_session: Session, organization_id: str) -> list[OrganizationMember]:
    admin_session.expire_all()
    return list(
        admin_session.scalars(select(OrganizationMember).where(OrganizationMember.organization_id == organization_id))
    )


# --- Successful changes -----------------------------------------------------------


def test_add_member_writes_one_audit_row_in_the_same_transaction(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    target = add_user(email="ada@example.com", full_name="Ada Lovelace")

    change = _change(
        MemberOperation.ADD,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email="ADA@example.com",  # matched case-insensitively
        role="analyst",
    )
    assert change is not None
    assert change.plan.previous_role is None
    assert change.plan.new_role == membership.Role.ANALYST
    assert change.plan.operator_role == membership.Role.OWNER

    members = _member_rows(admin_session, organization_id)
    assert len(members) == 2
    roles = {row.user_id: row.role for row in members}
    assert roles[target.id] == "analyst"
    assert sorted(roles.values()) == ["analyst", "owner"]

    row = admin_session.get(AuditLog, change.audit_id)
    assert row is not None
    assert row.action == "member.added"
    assert str(row.organization_id) == organization_id
    assert row.actor_user_id is not None and str(row.actor_user_id) == body["user"]["id"]
    assert row.actor_role == "owner"
    assert row.resource_type == "organization_member"
    assert row.resource_id in {member.id for member in members}
    assert row.source == "cli"
    assert row.ip_address is None
    assert row.meta == {
        "target_user_id": str(target.id),
        "target_email": "ada@example.com",
        "previous_role": None,
        "new_role": "analyst",
    }
    assert _rows(admin_session, "member.change_denied") == []


def test_set_role_records_the_previous_and_the_new_role(
    client: TestClient, admin_session: Session, add_member: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    target = add_member(organization_id, "viewer")

    change = _change(
        MemberOperation.SET_ROLE,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email=target.email,
        role="admin",
    )
    assert change is not None
    assert change.plan.previous_role == membership.Role.VIEWER
    assert change.plan.new_role == membership.Role.ADMIN
    roles = {row.user_id: row.role for row in _member_rows(admin_session, organization_id)}
    assert roles[target.id] == "admin"
    row = admin_session.get(AuditLog, change.audit_id)
    assert row is not None and row.action == "member.role_changed"
    assert row.meta == {
        "target_user_id": str(target.id),
        "target_email": target.email,
        "previous_role": "viewer",
        "new_role": "admin",
    }


def test_remove_deletes_the_membership_and_revokes_the_member_sessions(
    client: TestClient, make_client: Callable[[], TestClient], admin_session: Session, add_member: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    target = add_member(organization_id, "analyst")
    member_client = make_client()
    assert login(member_client, target.email).status_code == 200
    assert member_client.get(ORGANIZATION_URL).status_code == 200

    change = _change(
        MemberOperation.REMOVE,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email=target.email,
    )
    assert change is not None
    assert change.plan.previous_role == membership.Role.ANALYST
    assert change.plan.new_role is None

    remaining = _member_rows(admin_session, organization_id)
    assert [row.role for row in remaining] == ["owner"]
    assert target.id not in {row.user_id for row in remaining}
    row = admin_session.get(AuditLog, change.audit_id)
    assert row is not None and row.action == "member.removed"
    assert row.meta["previous_role"] == "analyst"
    assert row.meta["new_role"] is None
    assert row.meta["sessions_revoked"] == 1
    # The removed member's session is dead at once, and they cannot sign in again.
    assert member_client.get(ORGANIZATION_URL).status_code == 401
    assert login(member_client, target.email).status_code == 401
    # The user account itself stays.
    assert admin_session.get(User, target.id) is not None


def test_an_owner_can_grant_the_owner_role_and_then_demote_that_owner(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    second = add_user(email="second@example.com")

    granted = _change(
        MemberOperation.ADD,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email=second.email,
        role="owner",
    )
    assert granted is not None
    demoted = _change(
        MemberOperation.SET_ROLE,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email=second.email,
        role="admin",
    )
    assert demoted is not None
    roles = sorted(row.role for row in _member_rows(admin_session, organization_id))
    assert roles == ["admin", "owner"]


def test_a_second_owner_may_be_removed(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    second = add_user(email="second@example.com")
    assert (
        _change(
            MemberOperation.ADD,
            operator_email=body["user"]["email"],
            org_slug="analytical-engines",
            email=second.email,
            role="owner",
        )
        is not None
    )
    removed = _change(
        MemberOperation.REMOVE,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email=second.email,
    )
    assert removed is not None
    assert len(_member_rows(admin_session, organization_id)) == 1


# --- Refusals ----------------------------------------------------------------------


@pytest.mark.parametrize("role", ["superuser", "Owner", "", "admin ", "member"])
def test_the_role_must_be_one_of_the_four_roles(
    client: TestClient, admin_session: Session, add_user: Callable[..., User], role: str
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    target = add_user()
    _refused(
        "invalid_role",
        MemberOperation.ADD,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email=target.email,
        role=role,
    )
    assert len(_member_rows(admin_session, organization_id)) == 1  # nothing was written
    denied = _rows(admin_session, "member.change_denied", organization_id)
    assert len(denied) == 1
    assert denied[0].meta == {"reason": "invalid_role", "target_email": target.email, "requested_role": role}
    assert denied[0].source == "cli"


def test_the_operator_must_sign_in(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    with pytest.raises(UnauthorizedError) as info:
        _change(
            MemberOperation.ADD,
            operator_email=body["user"]["email"],
            org_slug="analytical-engines",
            email="someone@example.com",
            role="viewer",
            password="not the operator password",
        )
    assert info.value.code == "invalid_credentials"
    assert info.value.message == "Invalid email or password."

    admin_session.expire_all()
    owner = admin_session.get(User, body["user"]["id"])
    assert owner is not None and owner.failed_login_attempts == 1
    failures = _rows(admin_session, "auth.login_failed")
    assert len(failures) == 1
    assert failures[0].meta["reason"] == "invalid_password"
    assert _rows(admin_session, "member.change_denied") == []


def test_the_operator_is_locked_out_like_a_sign_in(
    client: TestClient, admin_session: Session, settings: Settings
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    for _ in range(settings.LOGIN_MAX_FAILED_ATTEMPTS):
        with pytest.raises(UnauthorizedError) as info:
            _change(
                MemberOperation.ADD,
                operator_email=body["user"]["email"],
                org_slug="analytical-engines",
                email="someone@example.com",
                role="viewer",
                password="not the operator password",
            )
        assert info.value.code == "invalid_credentials"
    with pytest.raises(UnauthorizedError) as info:
        _change(
            MemberOperation.ADD,
            operator_email=body["user"]["email"],
            org_slug="analytical-engines",
            email="someone@example.com",
            role="viewer",
            password=STRONG_PASSWORD,  # even the right password is refused while locked
        )
    assert info.value.code == "account_locked"
    admin_session.expire_all()
    owner = admin_session.get(User, body["user"]["id"])
    assert owner is not None and owner.locked_until is not None


def test_an_operator_without_an_organization_is_refused(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    sign_in(client, organization_name="Analytical Engines")
    operator = add_user(email="operator@example.com")
    _refused(
        "no_membership",
        MemberOperation.ADD,
        operator_email=operator.email,
        org_slug="analytical-engines",
        email="someone@example.com",
        role="viewer",
    )
    denied = _rows(admin_session, "member.change_denied")
    assert len(denied) == 1
    assert denied[0].organization_id is None  # a system-level record
    assert denied[0].actor_user_id == operator.id


def test_an_operator_who_is_not_a_member_of_the_organization_is_refused(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    create_organization(admin_session, name="Other Organization", slug="other-organization")
    admin_session.commit()
    target = add_user()

    _refused(
        "organization_not_found",
        MemberOperation.ADD,
        operator_email=body["user"]["email"],
        org_slug="other-organization",
        email=target.email,
        role="viewer",
    )
    assert len(_member_rows(admin_session, organization_id)) == 1
    denied = _rows(admin_session, "member.change_denied", organization_id)
    assert len(denied) == 1 and denied[0].meta["reason"] == "organization_not_found"
    assert "other-organization" not in str(denied[0].meta)  # the other organization is not named


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_viewer_and_analyst_cannot_manage_members(
    client: TestClient,
    admin_session: Session,
    add_member: Callable[..., User],
    add_user: Callable[..., User],
    role: str,
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    operator = add_member(organization_id, role)
    target = add_user()
    _refused(
        "insufficient_role",
        MemberOperation.ADD,
        operator_email=operator.email,
        org_slug="analytical-engines",
        email=target.email,
        role="viewer",
    )
    assert len(_member_rows(admin_session, organization_id)) == 2
    denied = _rows(admin_session, "member.change_denied", organization_id)
    assert len(denied) == 1
    assert denied[0].actor_role == role


def test_an_admin_cannot_grant_change_or_remove_an_owner(
    client: TestClient, admin_session: Session, add_member: Callable[..., User], add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    admin = add_member(organization_id, "admin")
    target = add_user()
    kwargs = {"operator_email": admin.email, "org_slug": "analytical-engines"}

    _refused("owner_role_requires_owner", MemberOperation.ADD, email=target.email, role="owner", **kwargs)  # type: ignore[arg-type]
    _refused("owner_role_requires_owner", MemberOperation.SET_ROLE, email=body["user"]["email"], role="admin", **kwargs)  # type: ignore[arg-type]
    _refused("owner_role_requires_owner", MemberOperation.REMOVE, email=body["user"]["email"], **kwargs)  # type: ignore[arg-type]

    roles = sorted(row.role for row in _member_rows(admin_session, organization_id))
    assert roles == ["admin", "owner"]
    denied = _rows(admin_session, "member.change_denied", organization_id)
    assert [row.meta["reason"] for row in denied] == ["owner_role_requires_owner"] * 3
    assert {row.actor_role for row in denied} == {"admin"}


def test_the_last_owner_cannot_be_removed_or_demoted(
    client: TestClient, admin_session: Session, add_member: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    add_member(organization_id, "admin")  # a second member, but not a second owner
    kwargs = {"operator_email": body["user"]["email"], "org_slug": "analytical-engines"}

    _refused("last_owner", MemberOperation.REMOVE, email=body["user"]["email"], **kwargs)  # type: ignore[arg-type]
    _refused("last_owner", MemberOperation.SET_ROLE, email=body["user"]["email"], role="admin", **kwargs)  # type: ignore[arg-type]

    roles = sorted(row.role for row in _member_rows(admin_session, organization_id))
    assert roles == ["admin", "owner"]
    denied = _rows(admin_session, "member.change_denied", organization_id)
    assert [row.meta["reason"] for row in denied] == ["last_owner", "last_owner"]


def test_add_requires_a_user_who_is_not_already_a_member(
    client: TestClient, admin_session: Session, add_member: Callable[..., User], add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    member = add_member(organization_id, "viewer")
    stranger = add_user(email="stranger@example.com")
    other = create_organization(admin_session, name="Other Organization", slug="other-organization")
    create_membership(admin_session, other, stranger, role="owner")
    admin_session.commit()
    kwargs = {"operator_email": body["user"]["email"], "org_slug": "analytical-engines", "role": "viewer"}

    _refused("already_member", MemberOperation.ADD, email=member.email, **kwargs)  # type: ignore[arg-type]
    _refused("already_in_an_organization", MemberOperation.ADD, email=stranger.email, **kwargs)  # type: ignore[arg-type]
    _refused("user_not_found", MemberOperation.ADD, email="nobody@example.com", **kwargs)  # type: ignore[arg-type]

    assert len(_member_rows(admin_session, organization_id)) == 2
    denied = _rows(admin_session, "member.change_denied", organization_id)
    assert [row.meta["reason"] for row in denied] == ["already_member", "already_in_an_organization", "user_not_found"]
    # The organization the stranger belongs to is not disclosed.
    assert all("other-organization" not in str(row.meta) for row in denied)
    assert all(row.meta["target_email"] != "" for row in denied)


def test_set_role_and_remove_require_a_member(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    outsider = add_user()
    kwargs = {"operator_email": body["user"]["email"], "org_slug": "analytical-engines"}

    _refused("not_a_member", MemberOperation.SET_ROLE, email=outsider.email, role="admin", **kwargs)  # type: ignore[arg-type]
    _refused("not_a_member", MemberOperation.REMOVE, email=outsider.email, **kwargs)  # type: ignore[arg-type]

    assert len(_member_rows(admin_session, organization_id)) == 1
    assert len(_rows(admin_session, "member.change_denied", organization_id)) == 2


def test_an_organization_pending_deletion_refuses_changes(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization_id = body["organization"]["id"]
    target = add_user()
    organization = admin_session.get(Organization, organization_id)
    assert organization is not None
    organization.deletion_requested_at = organization.created_at
    admin_session.commit()

    _refused(
        "organization_pending_deletion",
        MemberOperation.ADD,
        operator_email=body["user"]["email"],
        org_slug="doomed-org",
        email=target.email,
        role="viewer",
    )
    assert len(_member_rows(admin_session, organization_id)) == 1


def test_declining_the_confirmation_changes_nothing(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    target = add_user()

    change = _change(
        MemberOperation.ADD,
        operator_email=body["user"]["email"],
        org_slug="analytical-engines",
        email=target.email,
        role="viewer",
        confirm=False,
    )
    assert change is None
    assert len(_member_rows(admin_session, organization_id)) == 1
    assert _rows(admin_session, "member.added") == []
    assert _rows(admin_session, "member.change_denied") == []


# --- The command line ---------------------------------------------------------------


def test_the_command_prints_the_change_and_the_audit_id(
    client: TestClient,
    admin_session: Session,
    add_user: Callable[..., User],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organization_id = body["organization"]["id"]
    target = add_user(email="ada@example.com", full_name="Ada Lovelace")
    answers = iter([body["user"]["email"], "yes"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": STRONG_PASSWORD)

    exit_code = cli.main(["members", "add", "ada@example.com", "--org", "analytical-engines", "--role", "analyst"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert f"Operator:      {body['user']['email']} (owner)" in captured.out
    assert "Organization:  Analytical Engines (analytical-engines)" in captured.out
    assert "Target user:   ada@example.com" in captured.out
    assert "Previous role: none" in captured.out
    assert "New role:      analyst" in captured.out
    assert "Audit entry: " in captured.out
    assert STRONG_PASSWORD not in captured.out + captured.err
    assert "$argon2" not in captured.out + captured.err

    roles = {row.user_id: row.role for row in _member_rows(admin_session, organization_id)}
    assert roles[target.id] == "analyst"
    audit_id = captured.out.rsplit("Audit entry: ", 1)[1].strip()
    row = admin_session.get(AuditLog, audit_id)
    assert row is not None and row.action == "member.added" and row.source == "cli"


def test_the_command_refuses_a_wrong_password(
    client: TestClient,
    admin_session: Session,
    add_user: Callable[..., User],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    target = add_user()
    answers = iter([body["user"]["email"]])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "not the operator password")

    exit_code = cli.main(["members", "add", target.email, "--org", "analytical-engines", "--role", "viewer"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Invalid email or password." in captured.err
    assert "not the operator password" not in captured.out + captured.err
    assert _member_rows(admin_session, body["organization"]["id"]) != []
    assert len(_member_rows(admin_session, body["organization"]["id"])) == 1


def test_the_command_refuses_a_declined_confirmation(
    client: TestClient,
    admin_session: Session,
    add_member: Callable[..., User],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    target = add_member(body["organization"]["id"], "viewer")
    answers = iter([body["user"]["email"], "no"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": STRONG_PASSWORD)

    exit_code = cli.main(["members", "remove", target.email, "--org", "analytical-engines"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "No change was made." in captured.out
    assert len(_member_rows(admin_session, body["organization"]["id"])) == 2
    assert _rows(admin_session, "member.removed") == []


def test_the_command_refuses_an_invalid_role(
    client: TestClient,
    admin_session: Session,
    add_user: Callable[..., User],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    target = add_user()
    answers = iter([body["user"]["email"]])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": STRONG_PASSWORD)

    exit_code = cli.main(["members", "add", target.email, "--org", "analytical-engines", "--role", "root"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Refused: The role must be one of: owner, admin, analyst, viewer." in captured.err
    assert len(_member_rows(admin_session, body["organization"]["id"])) == 1
    denied = _rows(admin_session, "member.change_denied", body["organization"]["id"])
    assert len(denied) == 1 and denied[0].meta["requested_role"] == "root"


def test_the_command_requires_a_role_for_add_and_set_role() -> None:
    for command in (
        ["members", "add", "a@example.com", "--org", "x"],
        ["members", "set-role", "a@example.com", "--org", "x"],
    ):
        with pytest.raises(SystemExit) as info:
            cli.main(command)
        assert info.value.code == 2


def test_no_api_route_changes_membership(client: TestClient, admin_session: Session) -> None:
    """The command is the only way to create a second member; the API offers a read-only list."""
    sign_in(client, organization_name="Analytical Engines")
    paths = (
        "/api/v1/organizations/current/members",
        "/api/v1/organizations/current/members/add",
        "/api/v1/members",
    )
    for method in ("POST", "PATCH", "PUT", "DELETE"):
        for path in paths:
            response = client.request(
                method,
                path,
                json={"email": "ada@example.com", "role": "admin"},
                headers={"X-CSRF-Token": client.cookies.get("cybershield_csrf", "")},
            )
            assert response.status_code in (404, 405), (method, path, response.status_code)
    assert admin_session.scalar(select(func.count()).select_from(OrganizationMember)) == 1
    assert admin_session.scalar(select(func.count()).select_from(UserSession)) == 1
