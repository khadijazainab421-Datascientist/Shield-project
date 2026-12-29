"""Operator command line.

    python -m app.cli db bootstrap
    python -m app.cli outbox latest
    python -m app.cli members add <email> --org <slug> --role <role>
    python -m app.cli members set-role <email> --org <slug> --role <role>
    python -m app.cli members remove <email> --org <slug>
    python -m app.cli users create <email> [--full-name <name>]
    python -m app.cli organizations purge
    python -m app.cli retention run

The command line is a local process on the server. It is not mounted on any
HTTP route and has no network listener (plan Section 5.3). The membership and
account commands ask the operator to sign in with an existing account; shell
access alone is not authorization.
"""

from __future__ import annotations

import argparse
import sys

from app.core.config import get_settings
from app.core.logging import configure_logging


def _cmd_db_bootstrap(_: argparse.Namespace) -> int:
    """Create the application, worker, purger, and retention roles if they are missing (idempotent)."""
    from app.db.bootstrap import bootstrap_roles

    settings = get_settings()
    if not settings.MIGRATION_DATABASE_URL:
        print(
            "MIGRATION_DATABASE_URL is required: it must be a superuser connection to the database.",
            file=sys.stderr,
        )
        return 2
    created = bootstrap_roles(
        settings.MIGRATION_DATABASE_URL,
        app_password=settings.DB_APP_PASSWORD,
        retention_password=settings.DB_RETENTION_PASSWORD,
        worker_password=settings.DB_WORKER_PASSWORD,
    )
    if created:
        print("Created roles: " + ", ".join(created))
    else:
        print("All roles already exist; nothing to create.")
    if not settings.DB_APP_PASSWORD or not settings.DB_RETENTION_PASSWORD or not settings.DB_WORKER_PASSWORD:
        print(
            "Warning: DB_APP_PASSWORD, DB_RETENTION_PASSWORD, or DB_WORKER_PASSWORD is empty, "
            "so the role password was not set.",
            file=sys.stderr,
        )
    return 0


def _cmd_outbox_latest(_: argparse.Namespace) -> int:
    """Print the link from the newest message in the development outbox."""
    import re
    from email import policy
    from email.parser import BytesParser

    from app.modules.auth.mailer import OutboxMailer

    settings = get_settings()
    if settings.is_production:
        print("The development outbox is not available in production.", file=sys.stderr)
        return 2
    path = OutboxMailer(settings.OUTBOX_DIR, settings).latest_path()
    if path is None:
        print("The development outbox is empty.")
        return 1
    body = BytesParser(policy=policy.default).parsebytes(path.read_bytes()).get_content()
    match = re.search(r"https?://\S+", body if isinstance(body, str) else "")
    if match is None:
        print(f"No link found in {path}.")
        return 1
    print(match.group(0))
    return 0


def _cmd_members(args: argparse.Namespace) -> int:
    """Add a member, change a role, or remove a member. The operator must sign in."""
    import getpass

    from app.core.errors import UnauthorizedError
    from app.db.session import session_scope
    from app.modules.auth.service import RequestContext
    from app.modules.organizations import membership

    settings = get_settings()
    operation = membership.MemberOperation(args.members_command)
    context = RequestContext(ip_address=None, user_agent="cli")
    operator_email = input("Operator email: ").strip()
    password = getpass.getpass("Operator password: ")

    with session_scope() as session:
        try:
            operator = membership.authenticate_operator(
                session, settings, email=operator_email, password=password, context=context
            )
        except UnauthorizedError as exc:
            print(exc.message, file=sys.stderr)
            return 1

        def confirm(plan: membership.PlannedChange) -> bool:
            print(f"Operator:      {plan.operator.email} ({plan.operator_role.value})")
            print(f"Organization:  {plan.organization.name} ({plan.organization.slug})")
            print(f"Target user:   {plan.target.email}")
            print(f"Previous role: {plan.previous_role.value if plan.previous_role else 'none'}")
            print(f"New role:      {plan.new_role.value if plan.new_role else 'none (removed)'}")
            return input("Apply this change? Type 'yes' to confirm: ").strip().lower() == "yes"

        try:
            change = membership.change_member(
                session,
                operator=operator,
                operation=operation,
                organization_slug=args.org,
                email=args.email,
                role=getattr(args, "role", None),
                context=context,
                confirm=confirm,
            )
        except membership.MemberChangeDenied as exc:
            print(f"Refused: {exc.message}", file=sys.stderr)
            return 1

    if change is None:
        print("No change was made.")
        return 1
    print(f"Audit entry: {change.audit_id}")
    return 0


def _cmd_users_create(args: argparse.Namespace) -> int:
    """Create an account that belongs to no organization. The operator must sign in."""
    import getpass

    from app.core.errors import UnauthorizedError
    from app.db.session import session_scope
    from app.modules.auth import accounts
    from app.modules.auth.service import RequestContext
    from app.modules.organizations.membership import authenticate_operator

    settings = get_settings()
    context = RequestContext(ip_address=None, user_agent="cli")
    operator_email = input("Operator email: ").strip()
    password = getpass.getpass("Operator password: ")

    with session_scope() as session:
        try:
            operator = authenticate_operator(
                session, settings, email=operator_email, password=password, context=context
            )
        except UnauthorizedError as exc:
            print(exc.message, file=sys.stderr)
            return 1

        def confirm(plan: accounts.PlannedUser) -> bool:
            print(f"Operator:      {plan.operator.email} ({plan.operator_role.value})")
            print(f"Organization:  {plan.organization.name} ({plan.organization.slug})")
            print(f"New account:   {plan.email}")
            print(f"Full name:     {plan.full_name or '(not set)'}")
            print("Membership:    none (add it with `python -m app.cli members add`)")
            return input("Create this account? Type 'yes' to confirm: ").strip().lower() == "yes"

        try:
            created = accounts.create_unassigned_user(
                session,
                settings,
                operator=operator,
                email=args.email,
                full_name=args.full_name,
                context=context,
                confirm=confirm,
            )
        except accounts.UserCreationDenied as exc:
            print(f"Refused: {exc.message}", file=sys.stderr)
            return 1

    if created is None:
        print("No account was created.")
        return 1
    print(f"Audit entry: {created.audit_id}")
    print("The account cannot sign in until it is added to an organization.")
    print("The user sets their own password with 'Forgot password' on the sign-in page.")
    return 0


def _cmd_organizations_purge(_: argparse.Namespace) -> int:
    """Remove the data of every organization whose owner requested deletion."""
    from app.db.session import session_scope
    from app.modules.organizations import purge

    with session_scope() as session:
        results = purge.purge_pending(session)
    if not results:
        print("No organizations are pending deletion.")
        return 0
    for result in results:
        counts = ", ".join(f"{table} {count}" for table, count in result.deleted.items() if count)
        print(f"Purged {result.slug} ({result.organization_id}): {counts or 'no rows'}")
        print(f"Audit entry: {result.audit_id}")
    return 0


def _cmd_retention_run(_: argparse.Namespace) -> int:
    """Remove assessments and audit entries that are older than their retention period."""
    from sqlalchemy import select
    from sqlalchemy.exc import DBAPIError

    from app.db.session import admin_session_scope, session_scope
    from app.modules.audit.models import RetentionPolicy
    from app.modules.audit.retention import purge_audit_logs
    from app.modules.reports.storage import build_report_storage
    from app.modules.scans.retention import run_retention

    settings = get_settings()
    if not settings.RETENTION_DATABASE_URL:
        print("RETENTION_DATABASE_URL is required: the connection of the retention role.", file=sys.stderr)
        return 2

    with session_scope() as session:
        audit_months = session.scalar(select(RetentionPolicy.audit_months))
        session.rollback()
        results = run_retention(session, months=settings.SCAN_RETENTION_MONTHS, storage=build_report_storage(settings))
    failed = False
    print(f"Assessments older than {settings.SCAN_RETENTION_MONTHS} months:")
    for result in results:
        counts = [f"{table} {count}" for table, count in result.removed.items() if count]
        if result.challenges_expired:
            counts.append(f"challenges expired {result.challenges_expired}")
        if counts:
            print(f"  {result.slug} ({result.organization_id}): {', '.join(counts)}")
        if result.failed:
            failed = True
            print(f"  {result.slug} ({result.organization_id}): stopped by an error; see the log", file=sys.stderr)
    if not any(result.removed for result in results):
        print("  none removed")

    # The database takes the audit period from the policy that the first
    # migration stored, not from the environment.
    if audit_months != settings.AUDIT_RETENTION_MONTHS:
        print(
            f"Warning: AUDIT_RETENTION_MONTHS is {settings.AUDIT_RETENTION_MONTHS}, but the stored policy is "
            f"{audit_months} months. The stored policy applies.",
            file=sys.stderr,
        )
    try:
        with admin_session_scope(settings.RETENTION_DATABASE_URL) as session:
            removed = purge_audit_logs(session, batch_size=settings.AUDIT_PURGE_BATCH_SIZE)
    except DBAPIError as exc:
        print(f"The audit purge failed: {str(exc.orig).splitlines()[0]}", file=sys.stderr)
        return 1
    print(f"Audit entries older than {audit_months} months: {removed} removed")
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="CyberShield operator commands")
    subparsers = parser.add_subparsers(dest="command", required=True)

    db_parser = subparsers.add_parser("db", help="Database administration")
    db_subparsers = db_parser.add_subparsers(dest="db_command", required=True)
    bootstrap = db_subparsers.add_parser(
        "bootstrap", help="Create the application, worker, purger, and retention roles"
    )
    bootstrap.set_defaults(handler=_cmd_db_bootstrap)

    outbox_parser = subparsers.add_parser("outbox", help="Development mail outbox")
    outbox_subparsers = outbox_parser.add_subparsers(dest="outbox_command", required=True)
    latest = outbox_subparsers.add_parser("latest", help="Print the link from the newest message")
    latest.set_defaults(handler=_cmd_outbox_latest)

    members_parser = subparsers.add_parser("members", help="Membership changes (the operator must sign in)")
    members_subparsers = members_parser.add_subparsers(dest="members_command", required=True)
    for name, help_text, needs_role in (
        ("add", "Add an existing user to an organization", True),
        ("set-role", "Change the role of a member", True),
        ("remove", "Remove a member from an organization", False),
    ):
        command = members_subparsers.add_parser(name, help=help_text)
        command.add_argument("email", help="Email address of the user")
        command.add_argument("--org", required=True, help="Slug of the organization")
        if needs_role:
            command.add_argument("--role", required=True, help="owner, admin, analyst, or viewer")
        command.set_defaults(handler=_cmd_members)

    users_parser = subparsers.add_parser("users", help="User accounts (the operator must sign in)")
    users_subparsers = users_parser.add_subparsers(dest="users_command", required=True)
    create_command = users_subparsers.add_parser("create", help="Create an account that belongs to no organization")
    create_command.add_argument("email", help="Email address of the new account")
    create_command.add_argument("--full-name", default=None, help="Full name of the new user")
    create_command.set_defaults(handler=_cmd_users_create)

    organizations_parser = subparsers.add_parser("organizations", help="Organization maintenance")
    organizations_subparsers = organizations_parser.add_subparsers(dest="organizations_command", required=True)
    purge_command = organizations_subparsers.add_parser(
        "purge", help="Remove the data of organizations whose owner requested deletion"
    )
    purge_command.set_defaults(handler=_cmd_organizations_purge)

    retention_parser = subparsers.add_parser("retention", help="Retention periods")
    retention_subparsers = retention_parser.add_subparsers(dest="retention_command", required=True)
    run_command = retention_subparsers.add_parser(
        "run", help="Remove assessments and audit entries older than their retention period"
    )
    run_command.set_defaults(handler=_cmd_retention_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = get_settings()
    configure_logging(settings.LOG_LEVEL, settings.LOG_JSON)
    handler = getattr(args, "handler", None)
    if handler is None:  # pragma: no cover - argparse enforces a subcommand
        parser.print_help()
        return 2
    return int(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
