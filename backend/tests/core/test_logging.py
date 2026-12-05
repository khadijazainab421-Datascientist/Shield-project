"""Secret redaction and structured logging (WP0)."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator

import pytest

from app.core.logging import JsonFormatter, RedactingFilter, TextFormatter, configure_logging
from app.core.redaction import redact_mapping, redact_text


@pytest.fixture()
def restore_root_logging() -> Iterator[None]:
    root = logging.getLogger()
    handlers = list(root.handlers)
    level = root.level
    yield
    for handler in list(root.handlers):
        root.removeHandler(handler)
    for handler in handlers:
        root.addHandler(handler)
    root.setLevel(level)


def make_record(message: str, args: tuple[object, ...] = ()) -> logging.LogRecord:
    return logging.getLogger("test.redaction").makeRecord(
        "test.redaction", logging.INFO, __file__, 1, message, args, None
    )


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("GET /verify-email?token=abc123def", "abc123def"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9", "eyJhbGciOiJIUzI1NiJ9"),
        ('{"password": "hunter2"}', "hunter2"),
        ("password=hunter2&remember=1", "hunter2"),
        ("Cookie: session=abc123", "abc123"),
        ("api_key=sk-123456", "sk-123456"),
        ("x-csrf-token: 9f8e7d", "9f8e7d"),
    ],
)
def test_redact_text_masks_secrets(text: str, secret: str) -> None:
    redacted = redact_text(text)
    assert secret not in redacted
    assert "[REDACTED]" in redacted


def test_redact_text_leaves_ordinary_text_alone() -> None:
    text = "assessment completed for example.com in 12s"
    assert redact_text(text) == text


def test_redact_mapping_removes_sensitive_keys_at_every_depth() -> None:
    cleaned = redact_mapping(
        {
            "password": "x",
            "nested": {"token": "y", "keep": 1},
            "list": [{"secret": "z", "name": "n"}],
        }
    )
    assert cleaned == {"nested": {"keep": 1}, "list": [{"name": "n"}]}


def test_logging_filter_rewrites_the_message() -> None:
    record = make_record("reset link: token=%s", ("abc123",))
    assert RedactingFilter().filter(record) is True
    assert "abc123" not in record.getMessage()
    assert "[REDACTED]" in record.getMessage()


def test_json_formatter_emits_one_object_per_record() -> None:
    record = make_record("request")
    record.request_id = "r-1"
    record.method = "GET"
    record.status_code = 200
    payload = json.loads(JsonFormatter().format(record))
    assert payload["message"] == "request"
    assert payload["level"] == "INFO"
    assert payload["logger"] == "test.redaction"
    assert payload["request_id"] == "r-1"
    assert payload["method"] == "GET"
    assert payload["status_code"] == 200
    assert "timestamp" in payload


def test_text_formatter_redacts() -> None:
    record = make_record("password=%s", ("hunter2",))
    assert "hunter2" not in TextFormatter("%(message)s").format(record)


def test_configure_logging_puts_the_redacting_filter_on_every_handler(restore_root_logging: None) -> None:
    configure_logging("INFO", json_logs=True)
    root = logging.getLogger()
    assert root.handlers
    assert all(any(isinstance(f, RedactingFilter) for f in handler.filters) for handler in root.handlers)
    assert isinstance(root.handlers[0].formatter, JsonFormatter)
