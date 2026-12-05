"""Redaction and bounding of attacker-controlled data before it is stored.

Header values, URLs, certificate fields, and DNS text are untrusted. Evidence
is truncated, stripped of control characters, and rendered as text only; a
secret must not survive into what the assessment stores.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from app.core.constants import MAX_EVIDENCE_BYTES, MAX_HEADER_VALUE_LENGTH, MAX_TEXT_LENGTH
from app.scanner.redact import bound_evidence, redact_url, sanitize_header_value, truncate

# ------------------------------------------------------------------- truncate


def test_truncate_keeps_short_text_unchanged() -> None:
    assert truncate("hello") == "hello"
    assert truncate("") == ""


def test_truncate_strips_control_characters() -> None:
    assert truncate("a\x00b\x07c\r\nd\te\x1bf") == "abcd\tef"


def test_truncate_cuts_long_text_and_marks_it() -> None:
    result = truncate("x" * (MAX_TEXT_LENGTH + 50))

    assert result == "x" * MAX_TEXT_LENGTH + "…[truncated]"


def test_truncate_honours_a_custom_limit() -> None:
    assert truncate("abcdefgh", 3) == "abc…[truncated]"


# ------------------------------------------------------- sanitize_header_value


def test_a_sensitive_header_is_replaced_entirely() -> None:
    for name in ("Authorization", "cookie", "Set-Cookie", "X-API-Key", "x-csrf-token", "Proxy-Authorization"):
        assert sanitize_header_value(name, "Bearer secret-token-value") == "[redacted]"


def test_an_ordinary_header_is_truncated_and_stripped() -> None:
    value = "nginx/1.25.3 " + "x" * (MAX_HEADER_VALUE_LENGTH + 100) + "\x00"

    result = sanitize_header_value("server", value)

    assert result == "nginx/1.25.3 " + "x" * (MAX_HEADER_VALUE_LENGTH - 13) + "…[truncated]"


def test_a_secret_pattern_in_an_ordinary_header_is_redacted() -> None:
    assert "hunter2" not in sanitize_header_value("x-powered-by", "PHP/8.2 password=hunter2")


# ------------------------------------------------------------------ redact_url


def test_credentials_and_the_fragment_are_removed() -> None:
    assert redact_url("https://admin:hunter2@example.com/a/b?x=1#frag") == "https://example.com/a/b"


def test_the_query_string_is_removed_by_default() -> None:
    assert redact_url("https://example.com/a?token=abc&page=2") == "https://example.com/a"


def test_the_query_string_is_kept_with_sensitive_keys_redacted() -> None:
    result = redact_url(
        "https://example.com/a?token=abc&api_key=def&page=2&session=xyz&access-token=q",
        keep_query=True,
    )

    assert (
        result
        == "https://example.com/a?token=[redacted]&api_key=[redacted]&page=2&session=[redacted]&access-token=[redacted]"
    )
    assert "abc" not in result and "def" not in result and "xyz" not in result


def test_a_default_port_is_dropped_and_another_port_is_kept() -> None:
    assert redact_url("https://example.com:443/a") == "https://example.com/a"
    assert redact_url("http://example.com:80/a") == "http://example.com/a"
    assert redact_url("https://example.com:8443/a") == "https://example.com:8443/a"


def test_an_ipv6_literal_is_bracketed() -> None:
    assert redact_url("https://[2606:4700::1111]:8443/a") == "https://[2606:4700::1111]:8443/a"


def test_an_empty_path_becomes_a_slash() -> None:
    assert redact_url("https://example.com") == "https://example.com/"


def test_a_long_url_is_truncated() -> None:
    result = redact_url("https://example.com/" + "a" * 5000)

    assert len(result) < 5000
    assert result.endswith("…[truncated]")


def test_a_url_that_cannot_be_split_is_truncated_as_text() -> None:
    assert redact_url("https://[::1") == "https://[::1"


# --------------------------------------------------------------- bound_evidence


def test_small_evidence_is_kept_as_it_is() -> None:
    evidence = {"a": 1, "b": ["x", "y"], "c": None, "d": True}

    assert bound_evidence(evidence) is evidence


def test_large_evidence_is_shrunk_to_the_size_bound() -> None:
    evidence = {"blob": "x" * (MAX_EVIDENCE_BYTES * 3), "small": "keep me", "count": 3}

    result = bound_evidence(evidence)

    assert len(json.dumps(result, ensure_ascii=False).encode()) <= MAX_EVIDENCE_BYTES
    assert result["small"] == "keep me"
    assert result["count"] == 3
    assert len(result["blob"]) < len(evidence["blob"])


def test_nested_lists_and_dicts_are_shrunk_too() -> None:
    evidence = {
        "items": [{"url": "https://example.com/" + "a" * 4000, "tag": "img"} for _ in range(50)],
        "note": "n" * 4000,
    }

    result = bound_evidence(evidence)

    assert len(json.dumps(result, ensure_ascii=False).encode()) <= MAX_EVIDENCE_BYTES
    assert result["items"][0]["tag"] == "img"


def test_a_value_that_is_not_json_is_rendered_as_text() -> None:
    evidence = {"when": datetime(2026, 12, 3, tzinfo=UTC), "blob": "x" * (MAX_EVIDENCE_BYTES * 2)}

    result = bound_evidence(evidence)

    assert len(json.dumps(result, ensure_ascii=False, default=str).encode()) <= MAX_EVIDENCE_BYTES


def test_evidence_that_cannot_be_shrunk_enough_is_replaced_by_a_marker() -> None:
    evidence = {f"key{index}": "value" * 20 for index in range(5000)}

    result = bound_evidence(evidence, max_bytes=200)

    assert result == {"truncated": True, "note": "evidence exceeded the size bound and was removed"}


def test_the_bound_is_configurable() -> None:
    evidence = {"a": "x" * 500, "b": "y" * 500}

    result = bound_evidence(evidence, max_bytes=300)

    assert len(json.dumps(result).encode()) <= 300
    assert set(result) == {"a", "b"}
