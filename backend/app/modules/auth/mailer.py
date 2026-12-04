"""Email delivery: one interface, two implementations (plan Section 5.3).

`SmtpMailer` is the production implementation. `OutboxMailer` is for
development and tests only: it sends nothing and writes the complete message to
a file in `.dev-outbox/` (one file per message, mode 0600, in a 0700
directory). No mailer logs the body, the token, or the link at any level.
"""

from __future__ import annotations

import os
import smtplib
import ssl
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import EmailMessage as MimeMessage
from email.utils import formataddr
from pathlib import Path
from typing import Protocol

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger("app.mailer")

VERIFY_PATH = "/verify-email"
RESET_PATH = "/reset-password"


@dataclass(frozen=True)
class EmailMessage:
    to: str
    subject: str
    body: str


class Mailer(Protocol):
    def send(self, message: EmailMessage) -> None: ...


def build_mime(message: EmailMessage, settings: Settings) -> MimeMessage:
    mime = MimeMessage()
    mime["From"] = formataddr((settings.SMTP_FROM_NAME, settings.SMTP_FROM_EMAIL))
    mime["To"] = message.to
    mime["Subject"] = message.subject
    mime["Date"] = datetime.now(UTC)
    mime.set_content(message.body)
    return mime


class OutboxMailer:
    """Development transport: write the message to a private file instead of sending it."""

    def __init__(self, directory: Path, settings: Settings) -> None:
        self.directory = directory
        self.settings = settings
        self.directory.mkdir(parents=True, exist_ok=True)
        self.directory.chmod(0o700)

    def send(self, message: EmailMessage) -> None:
        path = self.directory / f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex}.eml"
        data = build_mime(message, self.settings).as_bytes()
        # O_EXCL and mode 0600: the file is private from the moment it exists.
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, data)
        finally:
            os.close(descriptor)
        logger.info("development outbox: message written to %s", path)

    def latest_path(self) -> Path | None:
        files = sorted(self.directory.glob("*.eml"), key=lambda item: item.stat().st_mtime)
        return files[-1] if files else None


class SmtpMailer:
    """Production transport."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def send(self, message: EmailMessage) -> None:
        settings = self.settings
        mime = build_mime(message, settings)
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as smtp:
            if settings.SMTP_STARTTLS:
                smtp.starttls(context=ssl.create_default_context())
            if settings.SMTP_USERNAME:
                smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            smtp.send_message(mime)
        logger.info("email sent to %s", message.to)


def build_mailer(settings: Settings) -> Mailer:
    if settings.MAIL_TRANSPORT == "outbox":
        if settings.is_production:  # pragma: no cover - Settings refuses this combination first
            raise RuntimeError("The development outbox cannot be used in production.")
        return OutboxMailer(settings.OUTBOX_DIR, settings)
    return SmtpMailer(settings)


def verification_email(to: str, link: str, *, hours: int) -> EmailMessage:
    return EmailMessage(
        to=to,
        subject="Verify your CyberShield email address",
        body=(
            "Hello,\n\n"
            "Confirm your email address to start assessments in CyberShield:\n\n"
            f"{link}\n\n"
            f"This link expires in {hours} hours and can be used once.\n"
            "If you did not create an account, you can ignore this message.\n\n"
            "CyberShield\n"
        ),
    )


def password_reset_email(to: str, link: str, *, minutes: int) -> EmailMessage:
    return EmailMessage(
        to=to,
        subject="Reset your CyberShield password",
        body=(
            "Hello,\n\n"
            "Use this link to choose a new CyberShield password:\n\n"
            f"{link}\n\n"
            f"This link expires in {minutes} minutes and can be used once.\n"
            "If you did not request a password reset, you can ignore this message; "
            "your password has not changed.\n\n"
            "CyberShield\n"
        ),
    )


def verification_link(token: str, settings: Settings) -> str:
    return f"{settings.APP_BASE_URL}{VERIFY_PATH}?token={token}"


def password_reset_link(token: str, settings: Settings) -> str:
    return f"{settings.APP_BASE_URL}{RESET_PATH}?token={token}"
