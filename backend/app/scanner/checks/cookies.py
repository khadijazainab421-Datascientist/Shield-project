"""The cookie group: Set-Cookie attributes on the HTTPS landing page.

Rules: CKI-001 (no Secure), CKI-002 (no HttpOnly), CKI-003 (no SameSite). All
three are informational: the assessment never authenticates, so it cannot
establish what a cookie holds, and a cookie's name is never treated as proof
that it is a session cookie.

The cookie value is never stored. Only the name, the attributes that were
present and absent, and the list entry the name matched become evidence.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.scanner.checks.base import CheckContext, GroupResult, not_assessed_group
from app.scanner.redact import truncate
from app.scanner.rules.cookie_names import (
    COOKIE_NAME_LIST_VERSION,
    KNOWN_NON_SESSION,
    SESSION_LIKE,
    classify_cookie_name,
)

RULES = ("CKI-001", "CKI-002", "CKI-003")

MAX_COOKIES = 50
MAX_NAME_LENGTH = 100
_ATTRIBUTES = (("secure", "CKI-001"), ("httponly", "CKI-002"), ("samesite", "CKI-003"))
# The values a browser acts on. Any other value is ignored by the browser, so
# the attribute is recorded as not effective (and its raw value as evidence).
_SAME_SITE_VALUES = frozenset({"strict", "lax", "none"})


@dataclass(frozen=True)
class SetCookie:
    name: str
    attributes: frozenset[str]
    same_site: str | None


def parse_set_cookie(value: str) -> SetCookie | None:
    """Parse one Set-Cookie header. Returns None when it is not a name=value pair."""
    parts = value.split(";")
    pair = parts[0].strip()
    name, separator, _ = pair.partition("=")
    name = name.strip()
    if not separator or not name:
        return None
    attributes: set[str] = set()
    same_site: str | None = None
    for part in parts[1:]:
        item = part.strip()
        if not item:
            continue
        key, _, raw = item.partition("=")
        key = key.strip().lower()
        if not key:
            continue
        if key == "samesite":
            same_site = raw.strip()[:20] or None
            if same_site is not None and same_site.lower() in _SAME_SITE_VALUES:
                attributes.add(key)
            continue
        attributes.add(key)
    return SetCookie(name=name, attributes=frozenset(attributes), same_site=same_site)


def run(ctx: CheckContext) -> GroupResult:
    response = ctx.landing if ctx.landing_usable else None
    if response is None:
        return not_assessed_group(ctx, "cookies", RULES)
    result = GroupResult()
    headers = response.header_values("set-cookie")
    if not headers:
        result.add_observation(ctx.host, "no_cookies_set", {})
        return result
    for raw in headers[:MAX_COOKIES]:
        cookie = parse_set_cookie(raw)
        if cookie is None:
            result.add_observation(ctx.host, "set_cookie_not_parsed", {"length": len(raw)})
            continue
        name = truncate(cookie.name, MAX_NAME_LENGTH)
        match = classify_cookie_name(cookie.name)
        if match.classification == KNOWN_NON_SESSION:
            result.add_observation(
                ctx.host,
                "known_non_session_cookie",
                {
                    "cookie": name,
                    "matched": match.entry,
                    "vendor": match.vendor,
                    "product": match.product,
                    "documented_by": match.documented_by,
                    "list_version": COOKIE_NAME_LIST_VERSION,
                },
            )
            continue
        present = sorted(attribute for attribute, _ in _ATTRIBUTES if attribute in cookie.attributes)
        for attribute, rule_id in _ATTRIBUTES:
            if attribute in cookie.attributes:
                continue
            evidence: dict[str, object] = {
                "cookie": name,
                "attributes_present": present,
                "attributes_absent": [attribute],
                "classification": match.classification,
                "matched": match.entry,
                "purpose_verified": False,
                "samesite": cookie.same_site,
                "list_version": COOKIE_NAME_LIST_VERSION,
            }
            if match.classification == SESSION_LIKE:
                evidence["review_note"] = "a session-like name is a reason to review, not proof"
            result.add_finding(rule_id, ctx.host, name, evidence)
    return result
