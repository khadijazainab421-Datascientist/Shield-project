"""Redaction helpers shared by logging, audit metadata, and scanner evidence."""

from __future__ import annotations

import re
from typing import Any

_SENSITIVE_QUERY = re.compile(r"(?i)([?&](?:token|code|password|secret|api[_-]?key)=)[^&\s\"'<>]+")
_SENSITIVE_HEADER = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-csrf-token|x-api-key)\b(\s*[:=]\s*)"
    r"(?:(?:bearer|basic|digest)\s+)?[^\s,;\"']+"
)
_SENSITIVE_JSON = re.compile(
    r"(?i)(\"(?:password|token|secret|authorization|cookie|csrf_token|password_hash|token_hash|api_key)\"\s*:\s*\")([^\"]*)(\")"
)
_SENSITIVE_FORM = re.compile(r"(?i)\b(password|token|secret|api[_-]?key)=([^\s&\"']+)")
_SENSITIVE_SCHEME = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "new_password",
        "current_password",
        "token",
        "token_hash",
        "password_hash",
        "secret",
        "authorization",
        "cookie",
        "set-cookie",
        "csrf_token",
        "api_key",
        "value",
    }
)


def redact_text(value: str) -> str:
    """Mask tokens, passwords, cookies, and authorization values in free text."""
    if not value:
        return value
    result = _SENSITIVE_QUERY.sub(r"\1[REDACTED]", value)
    result = _SENSITIVE_HEADER.sub(r"\1\2[REDACTED]", result)
    result = _SENSITIVE_JSON.sub(r"\1[REDACTED]\3", result)
    result = _SENSITIVE_FORM.sub(r"\1=[REDACTED]", result)
    result = _SENSITIVE_SCHEME.sub(r"\1 [REDACTED]", result)
    return result


def redact_mapping(data: Any, *, depth: int = 0) -> Any:
    """Return a copy of nested data with sensitive keys removed and strings redacted."""
    if depth > 6:
        return "[truncated]"
    if isinstance(data, dict):
        cleaned: dict[str, Any] = {}
        for key, value in data.items():
            if str(key).lower() in SENSITIVE_KEYS:
                continue
            cleaned[str(key)] = redact_mapping(value, depth=depth + 1)
        return cleaned
    if isinstance(data, (list, tuple)):
        return [redact_mapping(item, depth=depth + 1) for item in data]
    if isinstance(data, str):
        return redact_text(data)
    if isinstance(data, (int, float, bool)) or data is None:
        return data
    return redact_text(str(data))
