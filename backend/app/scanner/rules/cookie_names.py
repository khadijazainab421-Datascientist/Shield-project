"""Cookie-name lists used to decide what a cookie observation says.

A cookie's name is never proof of its purpose. Phase 1 never authenticates, so
it cannot establish what a cookie holds. Three cases (plan Section 5.3,
"Cookie classification (conservative)"):

1. A name on the documented non-session list produces no finding. An entry is
   added only when the vendor's own documentation states the cookie's purpose.
2. A session-like name is still only an indicator: the finding stays
   informational and adds a note that the name is a reason to review.
3. Every other name is informational, without the review note.

The lists are versioned; the version is stored with the evidence.
"""

from __future__ import annotations

from dataclasses import dataclass

COOKIE_NAME_LIST_VERSION = "2026-12-03.v1"

KNOWN_NON_SESSION = "known_non_session"
SESSION_LIKE = "session_like"
OTHER = "other"


@dataclass(frozen=True)
class KnownCookie:
    """A cookie whose purpose its vendor documents. `pattern` ends with `*` for a prefix."""

    pattern: str
    vendor: str
    product: str
    category: str
    documented_by: str


KNOWN_NON_SESSION_COOKIES: tuple[KnownCookie, ...] = (
    KnownCookie("_ga", "Google", "Google Analytics", "analytics", "Google Analytics: cookie usage on websites"),
    KnownCookie("_gid", "Google", "Google Analytics", "analytics", "Google Analytics: cookie usage on websites"),
    KnownCookie("_gcl_*", "Google", "Google Ads", "analytics", "Google Ads Help: conversion linker cookies"),
    KnownCookie("_clck", "Microsoft", "Microsoft Clarity", "analytics", "Microsoft Clarity: cookies"),
    KnownCookie("_clsk", "Microsoft", "Microsoft Clarity", "analytics", "Microsoft Clarity: cookies"),
    KnownCookie("_hj*", "Hotjar", "Hotjar", "analytics", "Hotjar: cookies"),
    KnownCookie("cookieyes-*", "CookieYes", "CookieYes", "consent", "CookieYes: cookies"),
    KnownCookie("optanonconsent", "OneTrust", "OneTrust", "consent", "OneTrust: cookie policy"),
)

# Names that are a reason to review, not proof (plan Section 5.3).
SESSION_LIKE_EXACT = frozenset(
    {
        "session",
        "sid",
        "token",
        "auth",
        "jwt",
        "connect.sid",
        "phpsessid",
        "jsessionid",
        "asp.net_sessionid",
    }
)
SESSION_LIKE_SUBSTRING = "session"


@dataclass(frozen=True)
class CookieNameMatch:
    classification: str
    entry: str | None = None
    vendor: str | None = None
    product: str | None = None
    category: str | None = None
    documented_by: str | None = None


def classify_cookie_name(name: str) -> CookieNameMatch:
    """Classify a cookie by its name alone. The result is never a vulnerability claim."""
    lowered = name.strip().lower()
    for known in KNOWN_NON_SESSION_COOKIES:
        matched = lowered.startswith(known.pattern[:-1]) if known.pattern.endswith("*") else lowered == known.pattern
        if matched:
            return CookieNameMatch(
                classification=KNOWN_NON_SESSION,
                entry=known.pattern,
                vendor=known.vendor,
                product=known.product,
                category=known.category,
                documented_by=known.documented_by,
            )
    if lowered in SESSION_LIKE_EXACT:
        return CookieNameMatch(classification=SESSION_LIKE, entry=lowered)
    if SESSION_LIKE_SUBSTRING in lowered:
        return CookieNameMatch(classification=SESSION_LIKE, entry=f"*{SESSION_LIKE_SUBSTRING}*")
    return CookieNameMatch(classification=OTHER)
