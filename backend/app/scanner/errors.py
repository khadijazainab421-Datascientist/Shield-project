"""Scanner errors.

Every failure carries a short machine-readable `reason` so that the assessment
can record "not assessed" with a precise cause instead of assuming absence
(plan Section 5.3, Suppression and "not assessed" rules).
"""

from __future__ import annotations


class ScannerError(Exception):
    """Base class for every scanner error."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


class EgressDenied(ScannerError):
    """The target URL, hostname, or one of its addresses is not permitted."""


class ResolutionError(ScannerError):
    """DNS resolution failed. Reasons: nxdomain, no_answer, timeout, resolver_error."""


class FetchError(ScannerError):
    """An HTTP fetch failed.

    Reasons: connection_failed, timeout, protocol_error, tls_verification_failed,
    tls_error, too_many_redirects, unsupported_content_encoding.
    """


class TlsProbeError(ScannerError):
    """A TLS probe could not be completed."""


class ScanCancelled(ScannerError):
    """The assessment was cancelled by the requester."""

    def __init__(self, detail: str = "") -> None:
        super().__init__("cancelled", detail)


# Reasons that may clear on their own. A worker may retry these with backoff.
# An egress denial, a scope violation, and a TLS verification failure are never
# retried: the target's configuration or the policy would have to change.
TRANSIENT_REASONS = frozenset(
    {
        "timeout",
        "connection_failed",
        "connection_refused",
        "protocol_error",
        "resolver_error",
        "no_answer",
    }
)


def is_transient(error: ScannerError) -> bool:
    """True when the failure is a network condition that a retry may clear."""
    return error.reason in TRANSIENT_REASONS
