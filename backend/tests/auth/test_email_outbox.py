"""Email verification, password reset, and the development outbox (acceptance gate).

Gate (plan Section 5.8): token hashing at rest, single use, expiry, no account
enumeration, log redaction, production refuses the outbox.

A recording mailer captures messages in memory, so no filesystem or network is
involved in the API tests. The outbox and SMTP transports are tested separately
with their own temporary directory and a fake SMTP server.
"""

from __future__ import annotations

import logging
import os
import stat
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import cli
from app.core.config import Settings
from app.core.security import sha256_hex
from app.modules.audit.models import AuditLog
from app.modules.auth.mailer import (
    EmailMessage,
    OutboxMailer,
    SmtpMailer,
    build_mailer,
    password_reset_link,
    verification_link,
)
from app.modules.auth.models import EmailToken, User
from tests.support.factories import now
from tests.support.http import (
    FORGOT_PASSWORD_URL,
    ME_URL,
    NEW_PASSWORD,
    REGISTER_URL,
    RESEND_VERIFICATION_URL,
    RESET_PASSWORD_URL,
    STRONG_PASSWORD,
    VERIFY_EMAIL_URL,
    register_payload,
    sign_in,
    unique_email,
)
from tests.support.mailer import RecordingMailer
from tests.support.settings import production_settings

INVALID = {"code": "invalid_token", "message": "This link is invalid or has expired."}
EMAIL_SENT = {"message": "If an account exists for that address, an email has been sent."}


# --- Tokens -----------------------------------------------------------------------


def test_verification_token_is_stored_only_as_a_hash(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    body = sign_in(client)
    token = mailer.last_token()
    assert len(token) >= 43  # 256 bits
    assert token not in str(body)  # the raw token appears only in the link

    row = admin_session.scalar(select(EmailToken))
    assert row is not None
    assert row.token_hash == sha256_hex(token)
    assert row.token_hash != token
    assert row.used_at is None
    assert row.expires_at > now()

    for table in ("email_tokens", "users", "sessions", "audit_logs"):
        dumped = admin_session.execute(text(f"SELECT to_jsonb(t)::text FROM {table} AS t")).scalars().all()
        assert dumped, table
        assert all(token not in value for value in dumped), table


def test_links_are_built_from_the_configured_base_url_never_the_host_header(
    client: TestClient, mailer: RecordingMailer
) -> None:
    response = client.post(REGISTER_URL, json=register_payload(), headers={"Host": "evil.example"})
    assert response.status_code == 201
    assert mailer.last_link().startswith("http://testserver/verify-email?token=")
    assert "evil.example" not in mailer.last.body

    assert verification_link(
        "abc", Settings(_env_file=None, DATABASE_URL="x", APP_BASE_URL="https://app.example/")
    ) == ("https://app.example/verify-email?token=abc")
    assert password_reset_link(
        "abc", Settings(_env_file=None, DATABASE_URL="x", APP_BASE_URL="https://app.example")
    ) == ("https://app.example/reset-password?token=abc")


def test_verification_succeeds_once_and_is_audited(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    body = sign_in(client)
    assert client.get(ME_URL).json()["user"]["email_verified"] is False
    token = mailer.last_token()

    response = client.post(VERIFY_EMAIL_URL, json={"token": token})
    assert response.status_code == 200
    assert response.json() == {"message": "Your email address has been verified."}
    assert client.get(ME_URL).json()["user"]["email_verified"] is True

    row = admin_session.scalar(select(EmailToken))
    assert row is not None
    admin_session.refresh(row)
    assert row.used_at is not None
    audit = admin_session.scalar(select(AuditLog).where(AuditLog.action == "auth.email_verified"))
    assert audit is not None
    assert audit.actor_user_id is not None
    assert str(audit.organization_id) == body["organization"]["id"]
    assert audit.meta == {}

    again = client.post(VERIFY_EMAIL_URL, json={"token": token})
    assert again.status_code == 400
    assert again.json()["error"] == {**INVALID, "request_id": again.json()["error"]["request_id"]}


def test_expired_unknown_and_malformed_tokens_are_refused_the_same_way(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    sign_in(client)
    token = mailer.last_token()
    row = admin_session.scalar(select(EmailToken))
    assert row is not None
    row.expires_at = now() - timedelta(seconds=1)
    admin_session.commit()

    for candidate in (token, "a" * 43, "short"):
        response = client.post(VERIFY_EMAIL_URL, json={"token": candidate})
        assert response.status_code in {400, 422}, candidate
        if response.status_code == 400:
            assert response.json()["error"]["code"] == INVALID["code"]
            assert response.json()["error"]["message"] == INVALID["message"]
    assert client.get(ME_URL).json()["user"]["email_verified"] is False
    admin_session.refresh(row)
    assert row.used_at is None


def test_issuing_a_new_token_invalidates_the_previous_one(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    body = sign_in(client)
    first = mailer.last_token()
    response = client.post(RESEND_VERIFICATION_URL, json={"email": body["user"]["email"]})
    assert response.status_code == 202
    second = mailer.last_token()
    assert second != first

    rows = admin_session.scalars(select(EmailToken).order_by(EmailToken.created_at)).all()
    assert len(rows) == 2
    assert [row.used_at is not None for row in rows] == [True, False]
    assert rows[1].token_hash == sha256_hex(second)

    assert client.post(VERIFY_EMAIL_URL, json={"token": first}).status_code == 400
    assert client.post(VERIFY_EMAIL_URL, json={"token": second}).status_code == 200
    assert admin_session.scalar(select(func.count()).select_from(EmailToken).where(EmailToken.used_at.is_(None))) == 0
    assert (
        admin_session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "auth.email_verification_sent")
        )
        == 1
    )


# --- No account enumeration ---------------------------------------------------------


@pytest.mark.parametrize(
    ("endpoint", "eligible"),
    [
        (RESEND_VERIFICATION_URL, 1),  # an unverified account
        (FORGOT_PASSWORD_URL, 2),  # any active account, verified or not
    ],
)
def test_the_response_is_the_same_for_every_address(
    unlimited_client: TestClient, admin_session: Session, mailer: RecordingMailer, endpoint: str, eligible: int
) -> None:
    unverified = unique_email()
    sign_in(unlimited_client, email=unverified)
    verified = unique_email()
    sign_in(unlimited_client, email=verified)
    unlimited_client.post(VERIFY_EMAIL_URL, json={"token": mailer.tokens()[1]})
    disabled = unique_email()
    sign_in(unlimited_client, email=disabled)
    user = admin_session.scalar(select(User).where(User.email == disabled))
    assert user is not None
    user.status = "disabled"
    admin_session.commit()
    unlimited_client.cookies.clear()
    sent = len(mailer.messages)

    answers = [
        unlimited_client.post(endpoint, json={"email": email}).json()
        for email in (unverified, verified, "nobody@example.com", disabled, unverified.upper())
    ]
    assert answers == [EMAIL_SENT] * 5
    assert [
        unlimited_client.post(endpoint, json={"email": email}).status_code
        for email in (unverified, "nobody@example.com")
    ] == [
        202,
        202,
    ]

    # Mail goes only to eligible accounts: once per request for them (lower case, upper case, lower case).
    assert len(mailer.messages) - sent == eligible + 2
    recipients = [message.to for message in mailer.messages[sent:]]
    assert recipients.count(unverified) == 3
    assert set(recipients) == ({unverified, verified} if eligible == 2 else {unverified})


def test_a_delivery_failure_never_changes_the_answer(
    client: TestClient, admin_session: Session, mailer: RecordingMailer
) -> None:
    body = sign_in(client)
    mailer.fail = True
    for endpoint in (RESEND_VERIFICATION_URL, FORGOT_PASSWORD_URL):
        response = client.post(endpoint, json={"email": body["user"]["email"]})
        assert response.status_code == 202
        assert response.json() == EMAIL_SENT
    # Neither the new token nor the invalidation of the old one was committed.
    rows = admin_session.scalars(select(EmailToken)).all()
    assert len(rows) == 1
    assert rows[0].used_at is None


# --- Logs and responses ---------------------------------------------------------------


def test_no_token_appears_in_any_log_record_or_response(
    client: TestClient, admin_session: Session, mailer: RecordingMailer, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    email = unique_email()
    registration = client.post(REGISTER_URL, json=register_payload(email=email))
    verification_token = mailer.last_token()
    client.post(RESEND_VERIFICATION_URL, json={"email": email})
    resent_token = mailer.last_token()
    client.post(FORGOT_PASSWORD_URL, json={"email": email})
    reset_token = mailer.last_token()
    responses = [
        registration,
        client.post(VERIFY_EMAIL_URL, json={"token": resent_token}),
        client.post(RESET_PASSWORD_URL, json={"token": reset_token, "new_password": NEW_PASSWORD}),
        client.post(VERIFY_EMAIL_URL, json={"token": verification_token}),
        client.post(RESET_PASSWORD_URL, json={"token": reset_token, "new_password": NEW_PASSWORD}),
    ]

    tokens = [verification_token, resent_token, reset_token]
    assert all(len(token) >= 43 for token in tokens)
    assert caplog.records, "the test captured no log records"
    for token in tokens:
        assert token not in caplog.text
        assert all(token not in str(response.content) for response in responses)
        assert all(token not in str(response.headers) for response in responses)
    assert "verify-email?token=" not in caplog.text
    assert "reset-password?token=" not in caplog.text
    # The requests themselves are logged, with their path and status.
    logged = {(getattr(record, "path", None), getattr(record, "status_code", None)) for record in caplog.records}
    assert ("/api/v1/auth/register", 201) in logged
    assert ("/api/v1/auth/verify-email", 400) in logged

    audit = admin_session.execute(text("SELECT metadata::text FROM audit_logs")).scalars().all()
    assert all(token not in value for value in audit for token in tokens)


def test_a_log_record_that_does_contain_a_link_is_redacted(caplog: pytest.LogCaptureFixture) -> None:
    from app.core.logging import RedactingFilter

    logger = logging.getLogger("app.test")
    logger.addFilter(RedactingFilter())
    with caplog.at_level(logging.INFO, logger="app.test"):
        logger.info("sending https://app.example/verify-email?token=%s", "secret-token-value")
        logger.info("Authorization: Bearer %s", "eyJhbGciOiJIUzI1NiJ9")
    assert "secret-token-value" not in caplog.text
    assert "eyJhbGciOiJIUzI1NiJ9" not in caplog.text
    assert "[REDACTED]" in caplog.text


# --- The development outbox -----------------------------------------------------------


def test_outbox_writes_one_private_file_per_message(
    tmp_path: Path, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="app.mailer")
    directory = tmp_path / "outbox"
    outbox = OutboxMailer(directory, settings)
    outbox.send(EmailMessage(to="a@example.com", subject="First", body="Link: https://app.example/x?token=first-token"))
    outbox.send(
        EmailMessage(to="b@example.com", subject="Second", body="Link: https://app.example/x?token=second-token")
    )

    files = sorted(directory.iterdir())
    assert len(files) == 2
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    for path in files:
        assert path.suffix == ".eml"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    contents = {path: path.read_text() for path in files}
    first = next(path for path, content in contents.items() if "first-token" in content)
    second = next(path for path, content in contents.items() if "second-token" in content)
    assert first != second
    assert "To: a@example.com" in contents[first] and "Subject: First" in contents[first]
    assert "second-token" not in contents[first]
    assert "To: b@example.com" in contents[second] and "Subject: Second" in contents[second]

    # The log shows the path of each file and nothing else.
    assert "first-token" not in caplog.text and "second-token" not in caplog.text
    assert all(str(path) in caplog.text for path in files)


def test_outbox_repairs_the_permissions_of_an_existing_directory(tmp_path: Path, settings: Settings) -> None:
    directory = tmp_path / "outbox"
    directory.mkdir()
    directory.chmod(0o755)
    OutboxMailer(directory, settings)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_outbox_latest_is_the_newest_file(tmp_path: Path, settings: Settings) -> None:
    outbox = OutboxMailer(tmp_path / "outbox", settings)
    assert outbox.latest_path() is None
    outbox.send(EmailMessage(to="a@example.com", subject="First", body="first"))
    outbox.send(EmailMessage(to="b@example.com", subject="Second", body="second"))
    first, second = sorted((tmp_path / "outbox").iterdir(), key=lambda path: path.stat().st_mtime)
    os.utime(first, (1_700_000_000, 1_700_000_000))
    assert outbox.latest_path() == second


def test_production_refuses_the_outbox() -> None:
    with pytest.raises(ValidationError) as info:
        Settings(**production_settings(MAIL_TRANSPORT="outbox"))
    assert "MAIL_TRANSPORT=outbox" in str(info.value)

    mailer = build_mailer(Settings(**production_settings()))
    assert isinstance(mailer, SmtpMailer)
    assert not isinstance(mailer, OutboxMailer)

    with pytest.raises(RuntimeError):
        build_mailer(Settings(**production_settings()).model_copy(update={"MAIL_TRANSPORT": "outbox"}))


def test_smtp_mailer_sends_over_starttls_without_logging_the_body(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    sent: list[Any] = []

    class FakeSmtp:
        def __init__(self, host: str, port: int, timeout: float | None = None) -> None:
            self.connection = (host, port, timeout)
            self.calls: list[str] = []

        def __enter__(self) -> FakeSmtp:
            return self

        def __exit__(self, *_: object) -> bool:
            return False

        def starttls(self, context: object = None) -> None:
            self.calls.append("starttls")

        def login(self, username: str, password: str) -> None:
            self.calls.append(f"login:{username}:{password}")

        def send_message(self, mime: Any) -> None:
            self.calls.append("send")
            sent.append(mime)

    monkeypatch.setattr("app.modules.auth.mailer.smtplib.SMTP", FakeSmtp)
    caplog.set_level(logging.INFO, logger="app.mailer")
    settings = Settings(
        **production_settings(SMTP_USERNAME="smtp-user", SMTP_PASSWORD="smtp-secret", SMTP_FROM_NAME="CyberShield")
    )
    mailer = SmtpMailer(settings)
    message = EmailMessage(to="a@example.com", subject="Verify", body="https://app.example/x?token=secret-token")
    mailer.send(message)

    assert len(sent) == 1
    assert sent[0]["To"] == "a@example.com"
    assert sent[0]["Subject"] == "Verify"
    assert sent[0]["From"] == "CyberShield <security@example.com>"
    assert "secret-token" in sent[0].get_content()
    assert "secret-token" not in caplog.text
    assert "smtp-secret" not in caplog.text


# --- The helper command ---------------------------------------------------------------


def test_cli_outbox_latest_prints_the_newest_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = Settings(_env_file=None, APP_ENV="test", DATABASE_URL="x", OUTBOX_DIR=tmp_path)  # type: ignore[call-arg]
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    outbox = OutboxMailer(tmp_path, settings)

    assert cli.main(["outbox", "latest"]) == 1
    assert "empty" in capsys.readouterr().out

    outbox.send(EmailMessage(to="a@example.com", subject="First", body="https://app.example/verify-email?token=first"))
    outbox.send(
        EmailMessage(to="b@example.com", subject="Second", body="https://app.example/reset-password?token=second")
    )
    first = next(path for path in tmp_path.iterdir() if "first" in path.read_text())
    os.utime(first, (1_700_000_000, 1_700_000_000))

    assert cli.main(["outbox", "latest"]) == 0
    assert capsys.readouterr().out.strip() == "https://app.example/reset-password?token=second"


def test_cli_outbox_latest_is_refused_in_production(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = Settings(**production_settings(OUTBOX_DIR=tmp_path))
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    OutboxMailer(tmp_path, settings).send(EmailMessage(to="a@example.com", subject="First", body="https://x/?token=t"))

    assert cli.main(["outbox", "latest"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not available in production" in captured.err


def test_an_unverified_account_can_sign_in_but_the_flag_is_visible(client: TestClient, mailer: RecordingMailer) -> None:
    body = sign_in(client, password=STRONG_PASSWORD)
    assert body["user"]["email_verified"] is False
    assert client.get(ME_URL).json()["user"]["email_verified"] is False
    client.post(VERIFY_EMAIL_URL, json={"token": mailer.last_token()})
    assert client.get(ME_URL).json()["user"]["email_verified"] is True
