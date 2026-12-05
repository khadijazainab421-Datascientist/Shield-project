"""Redirect policy.

Every hop is re-validated for scheme, host, port, and resolved addresses. The
rules (plan Section 5.3, Assessment scope and cross-host redirects):

- Same-host redirects are followed, except a downgrade from HTTPS to HTTP.
- A cross-host redirect is followed only when its hostname is in the
  assessment's approved scope. Membership in the same organization is never a
  reason to follow one.
- A redirect to a port other than the default port of its scheme (443 for
  HTTPS, 80 for HTTP), to a non-HTTP scheme, or to a URL with credentials is
  not followed.
- A loop stops; the caller enforces the cap of five hops per fetch chain.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin

from app.core.constants import MAX_URL_LENGTH
from app.scanner.egress.policy import EgressPolicy, NormalizedUrl, normalize_url
from app.scanner.errors import EgressDenied
from app.scanner.models import Scope
from app.scanner.redact import redact_url, truncate

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class RedirectDecision:
    follow: bool
    url: NormalizedUrl | None
    reason: str
    resolved: str | None


def evaluate_redirect(
    current: NormalizedUrl,
    status_code: int,
    location: str | None,
    scope: Scope,
    visited: set[str],
    policy: EgressPolicy | None = None,
) -> RedirectDecision:
    """Decide whether a redirect may be followed. The next hop is re-validated by the caller."""
    if location is None or location.strip() == "":
        return RedirectDecision(False, None, "missing_location", None)
    if len(location) > MAX_URL_LENGTH or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in location):
        return RedirectDecision(False, None, "malformed_location", None)
    try:
        candidate_raw = urljoin(current.url, location.strip())
    except ValueError:
        return RedirectDecision(False, None, "malformed_location", truncate(location, 200))
    try:
        candidate = normalize_url(candidate_raw, policy)
    except EgressDenied as exc:
        return RedirectDecision(False, None, exc.reason, redact_url(candidate_raw))
    if candidate.port != candidate.default_port:
        return RedirectDecision(False, None, "non_default_port", candidate.url)
    if candidate.scheme == "http" and current.scheme == "https":
        return RedirectDecision(False, None, "https_downgrade", candidate.url)
    if candidate.host != current.host:
        if not scope.allows(candidate.host):
            return RedirectDecision(False, None, "cross_host_out_of_scope", candidate.url)
        reason = "cross_host_in_scope"
    else:
        reason = "same_host"
    if candidate.url in visited:
        return RedirectDecision(False, None, "redirect_loop", candidate.url)
    return RedirectDecision(True, candidate, reason, candidate.url)
