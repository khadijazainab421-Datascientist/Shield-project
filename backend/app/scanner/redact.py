"""Redaction and bounding of attacker-controlled data before it is stored.

Target data (headers, HTML, certificate fields, DNS text) is untrusted. Evidence
is truncated, stripped of control characters, and rendered as text only
(plan R7, Section 5.7).
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.core.constants import MAX_EVIDENCE_BYTES, MAX_HEADER_VALUE_LENGTH, MAX_TEXT_LENGTH, MAX_URL_LENGTH
from app.core.redaction import redact_text

# Everything except the tab character: line breaks are removed as well, so that
# stored evidence cannot carry a forged line into a text log.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)
_SENSITIVE_QUERY_KEYS = re.compile(
    r"(?i)^(?:token|code|password|secret|api[_-]?key|access[_-]?token|auth|session|sid|jwt)$"
)


def truncate(value: str, limit: int = MAX_TEXT_LENGTH) -> str:
    """Strip control characters and cut the string to `limit` characters."""
    cleaned = _CONTROL_CHARS.sub("", value)
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit] + "…[truncated]"


def sanitize_header_value(name: str, value: str, limit: int = MAX_HEADER_VALUE_LENGTH) -> str:
    """Header values for evidence: sensitive headers are replaced entirely."""
    if name.lower() in _SENSITIVE_HEADERS:
        return "[redacted]"
    return truncate(redact_text(value), limit)


def redact_url(url: str, *, keep_query: bool = False, limit: int = MAX_URL_LENGTH) -> str:
    """Return a URL without credentials, fragment, or (by default) query string."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return truncate(url, 200)
    host = parts.hostname or ""
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and not ((parts.scheme == "https" and port == 443) or (parts.scheme == "http" and port == 80)):
        netloc = f"{host}:{port}"
    query = ""
    if keep_query and parts.query:
        pairs = []
        for item in parts.query.split("&"):
            key = item.split("=", 1)[0]
            pairs.append(f"{key}=[redacted]" if _SENSITIVE_QUERY_KEYS.match(key) else item)
        query = "&".join(pairs)
    path = parts.path or "/"
    return truncate(urlunsplit((parts.scheme, netloc, path, query, "")), limit)


def bound_evidence(evidence: dict[str, Any], max_bytes: int = MAX_EVIDENCE_BYTES) -> dict[str, Any]:
    """Ensure the JSON form of the evidence fits within `max_bytes`.

    Strings are shortened progressively until the bound holds; if it still does
    not fit, a marker replaces the largest values.
    """
    payload = json.dumps(evidence, ensure_ascii=False, default=str)
    if len(payload.encode("utf-8")) <= max_bytes:
        return evidence
    for limit in (1000, 300, 100, 30):
        shrunk: dict[str, Any] = _shrink(evidence, limit)
        if len(json.dumps(shrunk, ensure_ascii=False, default=str).encode("utf-8")) <= max_bytes:
            return shrunk
    return {"truncated": True, "note": "evidence exceeded the size bound and was removed"}


def _shrink(value: Any, limit: int) -> Any:
    if isinstance(value, dict):
        return {str(key): _shrink(item, limit) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_shrink(item, limit) for item in value]
    if isinstance(value, str):
        return truncate(value, limit)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return truncate(str(value), limit)
