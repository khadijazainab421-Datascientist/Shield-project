"""Operator command line.

    python -m app.cli db bootstrap

The command line is a local process on the server. It is not mounted on any
HTTP route and has no network listener (plan Section 5.3).
"""

from __future__ import annotations

import argparse
import sys

from app.core.config import get_settings
from app.core.logging import configure_logging


def _cmd_db_bootstrap(_: argparse.Namespace) -> int:
    """Create the three database roles if they are missing (idempotent)."""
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
    )
    if created:
        print("Created roles: " + ", ".join(created))
    else:
        print("All roles already exist; nothing to create.")
    if not settings.DB_APP_PASSWORD or not settings.DB_RETENTION_PASSWORD:
        print(
            "Warning: DB_APP_PASSWORD or DB_RETENTION_PASSWORD is empty, so the role password was not set.",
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="CyberShield operator commands")
    subparsers = parser.add_subparsers(dest="command", required=True)

    db_parser = subparsers.add_parser("db", help="Database administration")
    db_subparsers = db_parser.add_subparsers(dest="db_command", required=True)
    bootstrap = db_subparsers.add_parser("bootstrap", help="Create the application, purger, and retention roles")
    bootstrap.set_defaults(handler=_cmd_db_bootstrap)

    outbox_parser = subparsers.add_parser("outbox", help="Development mail outbox")
    outbox_subparsers = outbox_parser.add_subparsers(dest="outbox_command", required=True)
    latest = outbox_subparsers.add_parser("latest", help="Print the link from the newest message")
    latest.set_defaults(handler=_cmd_outbox_latest)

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
