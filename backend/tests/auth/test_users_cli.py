"""The operator command that creates an account with no organization.

    python -m app.cli users create <email> [--full-name <name>]

Registration always creates an organization, so this is the only supported way
to obtain an account that `members add` accepts. The operator signs in with an
existing account that may manage members; the new account has no password that
anyone knows and cannot sign in until it is added to an organization.
"""

from __future__ import annotations

import getpass
from collections.abc import Callable
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import cli
from app.core.config import Settings, get_settings
from app.core.errors import UnauthorizedError
from app.core.security import verify_password
from app.db.session import session_scope
from app.modules.audit.models import AuditLog
from app.modules.auth import accounts
from app.modules.auth.accounts import UserCreationDenied, create_unassigned_user
from app.modules.auth.models import User
from app.modules.auth.service import RequestContext
from app.modules.organizations import membership
from app.modules.organizations.membership import MemberOperation
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.http import FORGOT_PASSWORD_URL, LOGIN_URL, RESET_PASSWORD_URL, STRONG_PASSWORD, login, sign_in
from tests.support.mailer import RecordingMailer

CONTEXT = RequestContext(ip_address=None, user_agent="cli")


class _Constraint:
    """The part of a database error the application reads: the constraint that was violated."""

    def __init__(self, name: str) -> None:
        self.diag = SimpleNamespace(constraint_name=name)


def _create(
    *,
    operator_email: str,
    email: str,
    full_name: str | None = None,
    password: str = STRONG_PASSWORD,
    confirm: bool = True,
) -> accounts.CreatedUser | None:
    """Sign the operator in and create one account, as the command does."""
    with session_scope() as session:
        operator = membership.authenticate_operator(
            session, get_settings(), email=operator_email, password=password, context=CONTEXT
        )
        return create_unassigned_user(
            session,
            get_settings(),
            operator=operator,
            email=email,
            full_name=full_name,
            context=CONTEXT,
            confirm=lambda plan: confirm,
        )


def _refused(reason: str, **kwargs: object) -> None:
    with pytest.raises(UserCreationDenied) as info:
        _create(**kwargs)  # type: ignore[arg-type]
    assert info.value.status_code == 403
    assert info.value.details["reason"] == reason
    assert info.value.message == accounts.DENIAL_MESSAGES[reason]


def _rows(admin_session: Session, action: str) -> list[AuditLog]:
    return list(admin_session.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.created_at)))


def _users(admin_session: Session, email: str) -> list[User]:
    admin_session.expire_all()
    return list(admin_session.scalars(select(User).where(func.lower(User.email) == email.lower())))


def _count(admin_session: Session, model: type) -> int:
    return int(admin_session.scalar(select(func.count()).select_from(model)) or 0)


# --- A created account ---------------------------------------------------------------


def test_create_makes_an_account_with_no_organization(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    organizations = _count(admin_session, Organization)

    created = _create(operator_email=body["user"]["email"], email="  ADA@Example.COM ", full_name="  Ada Lovelace  ")

    assert created is not None
    assert created.plan.email == "ada@example.com"
    assert created.plan.full_name == "Ada Lovelace"
    assert created.plan.operator_role.value == "owner"
    assert created.user.id is not None

    users = _users(admin_session, "ada@example.com")
    assert len(users) == 1
    user = users[0]
    assert user.full_name == "Ada Lovelace"
    assert user.status == "active"
    assert user.email_verified_at is None  # the address is not proven yet
    assert user.failed_login_attempts == 0
    assert user.locked_until is None
    # No organization was created and no membership was assigned.
    assert _count(admin_session, Organization) == organizations
    assert admin_session.scalar(select(OrganizationMember).where(OrganizationMember.user_id == user.id)) is None


def test_the_account_has_no_password_that_anyone_knows(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    created = _create(operator_email=body["user"]["email"], email="ada@example.com")
    assert created is not None

    settings = get_settings()
    user = _users(admin_session, "ada@example.com")[0]
    assert user.password_hash.startswith("$argon2id$")
    for candidate in ("", " ", STRONG_PASSWORD, "ada@example.com", "password", user.password_hash):
        assert not verify_password(user.password_hash, candidate, settings)


def test_creation_is_audited_without_secrets(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    created = _create(operator_email=body["user"]["email"], email="ada@example.com", full_name="Ada Lovelace")
    assert created is not None

    rows = _rows(admin_session, "user.created")
    assert len(rows) == 1
    row = rows[0]
    assert row.id == created.audit_id
    assert row.organization_id is not None and str(row.organization_id) == body["organization"]["id"]
    assert row.organization_slug == "analytical-engines"
    assert row.actor_user_id is not None and str(row.actor_user_id) == body["user"]["id"]
    assert row.actor_role == "owner"
    assert row.resource_type == "user"
    assert row.resource_id == created.user.id
    assert row.source == "cli"
    assert row.ip_address is None
    assert row.meta == {"email": "ada@example.com", "organization_assigned": False}
    assert _rows(admin_session, "user.create_denied") == []
    # The hash of the discarded secret is nowhere in the audit table.
    stored = _users(admin_session, "ada@example.com")[0].password_hash
    assert stored not in str([row.meta for row in _rows(admin_session, "user.created")])


def test_the_account_cannot_sign_in_until_it_is_added_to_an_organization(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    assert _create(operator_email=body["user"]["email"], email="ada@example.com") is not None

    # A wrong password is answered exactly as for an address that does not exist.
    assert login(client, "ada@example.com", "any-password-at-all").json()["error"]["code"] == "invalid_credentials"
    # Once the user has set a password of their own, the missing membership is the reason.
    assert client.post(FORGOT_PASSWORD_URL, json={"email": "ada@example.com"}).status_code == 202
    assert (
        client.post(
            RESET_PASSWORD_URL, json={"token": mailer.last_token(), "new_password": "a-long-enough-passphrase"}
        ).status_code
        == 200
    )
    refused = login(client, "ada@example.com", "a-long-enough-passphrase")
    assert refused.status_code == 401
    assert refused.json()["error"]["code"] == "account_inactive"
    failures = _rows(admin_session, "auth.login_failed")
    assert [row.meta["reason"] for row in failures] == ["invalid_password", "no_active_organization"]


def test_the_account_becomes_usable_after_members_add_and_a_password_reset(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    assert _create(operator_email=body["user"]["email"], email="ada@example.com", full_name="Ada Lovelace") is not None
    with session_scope() as session:
        operator = membership.authenticate_operator(
            session, get_settings(), email=body["user"]["email"], password=STRONG_PASSWORD, context=CONTEXT
        )
        change = membership.change_member(
            session,
            operator=operator,
            operation=MemberOperation.ADD,
            organization_slug="analytical-engines",
            email="ada@example.com",
            role="analyst",
            context=CONTEXT,
            confirm=lambda plan: True,
        )
    assert change is not None

    # The user sets their own password through the existing reset flow.
    assert client.post(FORGOT_PASSWORD_URL, json={"email": "ada@example.com"}).status_code == 202
    reset = client.post(
        RESET_PASSWORD_URL, json={"token": mailer.last_token(), "new_password": "a-long-enough-passphrase"}
    )
    assert reset.status_code == 200

    signed_in = login(client, "ada@example.com", "a-long-enough-passphrase")
    assert signed_in.status_code == 200
    assert signed_in.json()["role"] == "analyst"
    assert signed_in.json()["organization"]["slug"] == "analytical-engines"
    assert signed_in.json()["user"]["email_verified"] is False
    assert _count(admin_session, OrganizationMember) == 2


# --- Refusals ------------------------------------------------------------------------


@pytest.mark.parametrize("variant", ["upper", "padded", "mixed"])
def test_a_duplicate_account_is_refused(client: TestClient, admin_session: Session, variant: str) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    registered = body["user"]["email"]
    local, domain = registered.split("@", 1)
    email = {
        "upper": registered.upper(),
        "padded": f"  {registered}  ",
        "mixed": f"{local.capitalize()}@{domain.upper()}",
    }[variant]
    _refused("already_exists", operator_email=registered, email=email)

    assert len(_users(admin_session, registered)) == 1
    assert _count(admin_session, User) == 1
    assert _count(admin_session, OrganizationMember) == 1
    assert _rows(admin_session, "user.created") == []
    denied = _rows(admin_session, "user.create_denied")
    assert len(denied) == 1
    assert denied[0].meta == {"reason": "already_exists", "email": registered}
    assert denied[0].actor_role == "owner"
    assert denied[0].source == "cli"
    # The registered user's own organization is untouched.
    assert client.get("/api/v1/organizations/current").status_code == 200


def test_a_duplicate_of_an_operator_created_account_is_refused(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    assert _create(operator_email=body["user"]["email"], email="ada@example.com") is not None
    _refused("already_exists", operator_email=body["user"]["email"], email="Ada@Example.com")
    assert _count(admin_session, User) == 2


def test_a_concurrent_creation_of_the_same_address_is_refused_by_the_unique_index(
    client: TestClient, admin_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lookup cannot see another transaction's uncommitted row; the unique index is the backstop."""
    body = sign_in(client, organization_name="Analytical Engines")
    with session_scope() as session:
        operator = membership.authenticate_operator(
            session, get_settings(), email=body["user"]["email"], password=STRONG_PASSWORD, context=CONTEXT
        )

        def flush() -> None:
            raise IntegrityError("INSERT INTO users", {}, _Constraint("uq_users_email_lower"))

        monkeypatch.setattr(session, "flush", flush)
        with pytest.raises(UserCreationDenied) as info:
            create_unassigned_user(
                session,
                get_settings(),
                operator=operator,
                email="ada@example.com",
                full_name=None,
                context=CONTEXT,
                confirm=lambda plan: True,
            )
    assert info.value.status_code == 403
    assert info.value.details["reason"] == "already_exists"
    assert info.value.message == accounts.DENIAL_MESSAGES["already_exists"]
    assert _count(admin_session, User) == 1
    assert _rows(admin_session, "user.created") == []


def test_an_unrelated_database_error_is_not_turned_into_a_refusal(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    with session_scope() as session:
        operator = membership.authenticate_operator(
            session, get_settings(), email=body["user"]["email"], password=STRONG_PASSWORD, context=CONTEXT
        )

        def flush() -> None:
            raise IntegrityError("INSERT INTO users", {}, _Constraint("ck_users_something"))

        monkeypatch.setattr(session, "flush", flush)
        with pytest.raises(IntegrityError):
            create_unassigned_user(
                session,
                get_settings(),
                operator=operator,
                email="ada@example.com",
                full_name=None,
                context=CONTEXT,
                confirm=lambda plan: True,
            )


@pytest.mark.parametrize("email", ["not-an-email", "ada@", "@example.com", "ada example.com", "ada@example", ""])
def test_an_invalid_email_is_refused(client: TestClient, admin_session: Session, email: str) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    _refused("invalid_email", operator_email=body["user"]["email"], email=email)
    assert _count(admin_session, User) == 1
    denied = _rows(admin_session, "user.create_denied")
    assert len(denied) == 1 and denied[0].meta["reason"] == "invalid_email"


@pytest.mark.parametrize("full_name", ["   ", "x" * 201])
def test_an_invalid_full_name_is_refused(client: TestClient, admin_session: Session, full_name: str) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    _refused("invalid_name", operator_email=body["user"]["email"], email="ada@example.com", full_name=full_name)
    assert _count(admin_session, User) == 1
    assert _rows(admin_session, "user.create_denied")[0].meta["reason"] == "invalid_name"


def test_the_operator_must_sign_in(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    with pytest.raises(UnauthorizedError) as info:
        _create(
            operator_email=body["user"]["email"],
            email="ada@example.com",
            password="not the operator password",
        )
    assert info.value.code == "invalid_credentials"
    assert info.value.message == "Invalid email or password."

    admin_session.expire_all()
    owner = admin_session.get(User, body["user"]["id"])
    assert owner is not None and owner.failed_login_attempts == 1
    assert [row.meta["reason"] for row in _rows(admin_session, "auth.login_failed")] == ["invalid_password"]
    assert _rows(admin_session, "user.create_denied") == []
    assert _count(admin_session, User) == 1


def test_the_operator_is_locked_out_like_a_sign_in(
    client: TestClient, admin_session: Session, settings: Settings
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    for _ in range(settings.LOGIN_MAX_FAILED_ATTEMPTS):
        with pytest.raises(UnauthorizedError) as info:
            _create(
                operator_email=body["user"]["email"],
                email="ada@example.com",
                password="not the operator password",
            )
        assert info.value.code == "invalid_credentials"
    with pytest.raises(UnauthorizedError) as info:
        _create(operator_email=body["user"]["email"], email="ada@example.com")  # the right password is refused too
    assert info.value.code == "account_locked"
    assert _count(admin_session, User) == 1


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_an_operator_who_cannot_manage_members_is_refused(
    client: TestClient, admin_session: Session, add_member: Callable[..., User], role: str
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    operator = add_member(body["organization"]["id"], role)
    _refused("insufficient_role", operator_email=operator.email, email="ada@example.com")

    assert _count(admin_session, User) == 2
    denied = _rows(admin_session, "user.create_denied")
    assert len(denied) == 1
    assert denied[0].meta["reason"] == "insufficient_role"
    assert denied[0].actor_user_id == operator.id
    assert denied[0].actor_role == role
    assert denied[0].organization_id is not None and str(denied[0].organization_id) == body["organization"]["id"]


def test_an_admin_may_create_an_account(
    client: TestClient, admin_session: Session, add_member: Callable[..., User]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    operator = add_member(body["organization"]["id"], "admin")
    created = _create(operator_email=operator.email, email="ada@example.com")
    assert created is not None
    assert created.plan.operator_role.value == "admin"
    assert _rows(admin_session, "user.created")[0].actor_role == "admin"


def test_an_operator_without_an_organization_is_refused(
    client: TestClient, admin_session: Session, add_user: Callable[..., User]
) -> None:
    sign_in(client, organization_name="Analytical Engines")
    operator = add_user(email="operator@example.com")
    _refused("no_membership", operator_email=operator.email, email="ada@example.com")

    assert _count(admin_session, User) == 2
    denied = _rows(admin_session, "user.create_denied")
    assert len(denied) == 1
    assert denied[0].organization_id is None  # a system-level record
    assert denied[0].actor_user_id == operator.id


def test_an_operator_whose_organization_is_pending_deletion_is_refused(
    client: TestClient, admin_session: Session
) -> None:
    body = sign_in(client, organization_name="Doomed Org")
    organization = admin_session.get(Organization, body["organization"]["id"])
    assert organization is not None
    organization.deletion_requested_at = organization.created_at
    admin_session.commit()

    _refused("organization_pending_deletion", operator_email=body["user"]["email"], email="ada@example.com")
    assert _count(admin_session, User) == 1


def test_declining_the_confirmation_creates_nothing(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    created = _create(operator_email=body["user"]["email"], email="ada@example.com", confirm=False)
    assert created is None
    assert _count(admin_session, User) == 1
    assert _rows(admin_session, "user.created") == []
    assert _rows(admin_session, "user.create_denied") == []


# --- Registration is unchanged ----------------------------------------------------------


def test_registration_still_creates_an_organization_and_an_owner(client: TestClient, admin_session: Session) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    assert _create(operator_email=body["user"]["email"], email="ada@example.com") is not None

    second = sign_in(client, email="grace@example.com", organization_name="Other Organization")
    assert second["role"] == "owner"
    assert second["organization"]["name"] == "Other Organization"
    assert second["user"]["email_verified"] is False
    assert _count(admin_session, Organization) == 2
    members = list(admin_session.scalars(select(OrganizationMember).order_by(OrganizationMember.created_at)))
    assert [member.role for member in members] == ["owner", "owner"]

    # The operator-created address cannot be registered either.
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "ADA@example.com",
            "password": STRONG_PASSWORD,
            "full_name": "Ada",
            "organization_name": "Ada Org",
        },
    )
    assert response.status_code == 409
    assert response.json()["error"]["details"] == {"field": "email"}
    assert _count(admin_session, Organization) == 2


# --- The command line ---------------------------------------------------------------------


def _answers(monkeypatch: pytest.MonkeyPatch, *answers: str) -> None:
    remaining = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(remaining))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(remaining))


def test_the_command_prints_the_plan_and_the_audit_id(
    client: TestClient,
    admin_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    _answers(monkeypatch, body["user"]["email"], STRONG_PASSWORD, "yes")

    exit_code = cli.main(["users", "create", "ada@example.com", "--full-name", "Ada Lovelace"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert f"Operator:      {body['user']['email']} (owner)" in captured.out
    assert "Organization:  Analytical Engines (analytical-engines)" in captured.out
    assert "New account:   ada@example.com" in captured.out
    assert "Full name:     Ada Lovelace" in captured.out
    assert "Membership:    none" in captured.out
    assert "Audit entry: " in captured.out
    assert "cannot sign in until it is added to an organization" in captured.out
    assert STRONG_PASSWORD not in captured.out + captured.err
    assert "$argon2" not in captured.out + captured.err

    user = _users(admin_session, "ada@example.com")[0]
    audit_id = captured.out.split("Audit entry: ", 1)[1].splitlines()[0]
    row = admin_session.get(AuditLog, audit_id)
    assert row is not None and row.action == "user.created" and row.resource_id == user.id


def test_the_command_without_a_full_name(
    client: TestClient, admin_session: Session, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    _answers(monkeypatch, body["user"]["email"], STRONG_PASSWORD, "yes")
    assert cli.main(["users", "create", "ada@example.com"]) == 0
    assert "Full name:     (not set)" in capsys.readouterr().out
    assert _users(admin_session, "ada@example.com")[0].full_name is None


def test_the_command_refuses_a_wrong_password(
    client: TestClient, admin_session: Session, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    _answers(monkeypatch, body["user"]["email"], "not the operator password")

    exit_code = cli.main(["users", "create", "ada@example.com"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Invalid email or password." in captured.err
    assert "not the operator password" not in captured.out + captured.err
    assert _count(admin_session, User) == 1


def test_the_command_refuses_a_declined_confirmation(
    client: TestClient, admin_session: Session, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    _answers(monkeypatch, body["user"]["email"], STRONG_PASSWORD, "no")

    exit_code = cli.main(["users", "create", "ada@example.com"])

    assert exit_code == 1
    assert "No account was created." in capsys.readouterr().out
    assert _count(admin_session, User) == 1


def test_the_command_refuses_a_duplicate(
    client: TestClient, admin_session: Session, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    body = sign_in(client, organization_name="Analytical Engines")
    _answers(monkeypatch, body["user"]["email"], STRONG_PASSWORD, "yes")
    assert cli.main(["users", "create", "ada@example.com"]) == 0
    capsys.readouterr()

    _answers(monkeypatch, body["user"]["email"], STRONG_PASSWORD, "yes")
    exit_code = cli.main(["users", "create", "Ada@Example.com"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Refused: An account with this email already exists." in captured.err
    assert _count(admin_session, User) == 2


def test_the_command_requires_an_email_address() -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(["users", "create"])
    assert info.value.code == 2


def test_no_api_route_creates_a_user(client: TestClient, admin_session: Session) -> None:
    """The command is the only way to create an account without an organization."""
    sign_in(client, organization_name="Analytical Engines")
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        for path in ("/api/v1/users", "/api/v1/users/create", "/api/v1/auth/users", "/api/v1/accounts"):
            response = client.request(
                method,
                path,
                json={"email": "ada@example.com", "password": STRONG_PASSWORD, "full_name": "Ada"},
                headers={"X-CSRF-Token": client.cookies.get("cybershield_csrf", "")},
            )
            assert response.status_code in (404, 405), (method, path, response.status_code)
    assert _count(admin_session, User) == 1
    assert login(client, "ada@example.com").status_code == 401
    assert LOGIN_URL == "/api/v1/auth/login"
