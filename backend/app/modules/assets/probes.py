"""The two ownership probes: one DNS TXT lookup and one HTTPS file fetch.

Both are narrow interfaces (`TxtResolver`, `FileFetcher`) so that the
verification service can be tested without a network and so that the scanner's
guarded client can replace the file fetch when it is integrated (WP5). The
default implementations apply the limits the plan fixes for verification:

- DNS: only the exact name `_cybershield-challenge.<hostname>` is queried, and
  a value split into several strings is joined before comparison.
- HTTP: `https://<hostname>/.well-known/cybershield-verify.txt` on port 443
  only, no redirect is followed, any status other than 200 fails, the body is
  capped at 4 KB, no cookies or credentials are sent, and the User-Agent is
  fixed.

The file fetch goes through the scanner's guarded client (`SafeHttpClient`),
the same component the assessments use. The hostname is resolved once, every
address is classified by the egress policy, and the connection is pinned to a
validated address, so DNS rebinding cannot move it to an address the policy
did not validate. Proxy environment variables are never read.
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from app.core.constants import (
    DNS_CHALLENGE_LABEL,
    HTTP_CHALLENGE_PATH,
    VERIFICATION_CONNECT_TIMEOUT_SECONDS,
    VERIFICATION_DNS_TIMEOUT_SECONDS,
    VERIFICATION_MAX_BODY_BYTES,
    VERIFICATION_READ_TIMEOUT_SECONDS,
    VERIFICATION_USER_AGENT,
    VERIFICATION_VALUE_PREFIX,
)
from app.scanner.egress.client import ConnectFn, SafeHttpClient, default_connect
from app.scanner.egress.policy import EgressPolicy, classify_address, normalize_hostname
from app.scanner.errors import EgressDenied, FetchError, ResolutionError
from app.scanner.models import Budgets, Scope

RESOLVER_NAME = "system"


def record_name(hostname: str) -> str:
    """The only DNS name the TXT method queries."""
    return f"{DNS_CHALLENGE_LABEL}.{hostname}"


def file_url(hostname: str) -> str:
    """The only URL the HTTP file method fetches."""
    return f"https://{hostname}{HTTP_CHALLENGE_PATH}"


def challenge_value(token: str) -> str:
    """The exact value the owner publishes for a challenge."""
    return f"{VERIFICATION_VALUE_PREFIX}{token}"


# --- DNS TXT --------------------------------------------------------------------------


@dataclass(frozen=True)
class TxtLookup:
    """The TXT records at a name, or the reason none could be read.

    `error` is `None`, `"not_found"` (the name has no TXT record), or
    `"lookup_failed"` (timeout, server failure, or no resolver).
    """

    records: tuple[str, ...]
    error: str | None = None


class TxtResolver(Protocol):
    def resolve_txt(self, name: str) -> TxtLookup: ...


class SystemTxtResolver:
    """Reads TXT records through the operating system's resolver (dnspython)."""

    def __init__(self, *, timeout: float = VERIFICATION_DNS_TIMEOUT_SECONDS) -> None:
        self._timeout = timeout

    def resolve_txt(self, name: str) -> TxtLookup:
        import dns.exception
        import dns.resolver

        try:
            answer = dns.resolver.Resolver().resolve(name, "TXT", lifetime=self._timeout, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return TxtLookup((), "not_found")
        except dns.exception.DNSException:
            return TxtLookup((), "lookup_failed")
        # A provider may split one value into several strings; they are joined.
        records = tuple("".join(part.decode("utf-8", "replace") for part in rdata.strings) for rdata in answer)
        return TxtLookup(records)


# --- HTTPS file -------------------------------------------------------------------------


@dataclass(frozen=True)
class FileFetch:
    """The outcome of one file fetch.

    `error` is `None`, or one of `FETCH_ERRORS`. A response that was received
    carries its `status_code` and, for 200, its body.
    """

    status_code: int | None = None
    body: str | None = None
    error: str | None = None


FETCH_ERRORS = frozenset(
    {
        "destination_denied",
        "connection_refused",
        "connection_timeout",
        "connection_failed",
        "response_too_large",
        "invalid_url",
    }
)


class FileFetcher(Protocol):
    def fetch(self, url: str) -> FileFetch: ...


def resolve_addresses(hostname: str) -> list[str]:
    """Every address the hostname resolves to for HTTPS."""
    addresses = {str(info[4][0]) for info in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)}
    return sorted(addresses)


class _AddressResolver:
    """Adapts `resolve_addresses` to the guarded client's `Resolver` interface."""

    def __init__(self, resolve: Callable[[str], Sequence[str]]) -> None:
        self._resolve = resolve
        self._count = 0

    @property
    def query_count(self) -> int:
        return self._count

    def addresses(self, hostname: str, timeout: float) -> list[str]:
        self._count += 1
        try:
            return list(self._resolve(hostname))
        except OSError as exc:
            raise ResolutionError("resolver_error", str(exc) or "the name could not be resolved") from exc

    def records(self, name: str, rtype: str, timeout: float) -> list[str]:
        raise ResolutionError("resolver_error", "record lookups are not part of the file probe")


_FETCH_ERROR_BY_REASON = {"timeout": "connection_timeout", "connection_refused": "connection_refused"}


class HttpsFileFetcher:
    """Fetches the verification file once, through the guarded client.

    The connection goes to an address the egress policy validated for this
    fetch. A redirect is not followed, the body is capped at 4 KB, and the
    response is returned with its status code for the caller to interpret.
    """

    def __init__(
        self,
        *,
        resolve: Callable[[str], Sequence[str]] = resolve_addresses,
        connect: ConnectFn = default_connect,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._resolve = resolve
        self._connect = connect
        self._ssl_context = ssl_context

    def fetch(self, url: str) -> FileFetch:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return FileFetch(error="invalid_url")
        if parts.scheme != "https" or parts.hostname is None or port not in (None, 443):
            return FileFetch(error="invalid_url")
        if parts.username or parts.password:
            return FileFetch(error="invalid_url")
        try:
            hostname = normalize_hostname(parts.hostname)
        except EgressDenied:
            # An IP literal or a name that is not a hostname is not a verification target.
            return FileFetch(error="invalid_url")
        client = SafeHttpClient(
            resolver=_AddressResolver(self._resolve),
            policy=EgressPolicy(allowed_ports=frozenset({443})),
            budgets=Budgets(
                connect_timeout=VERIFICATION_CONNECT_TIMEOUT_SECONDS,
                read_timeout=VERIFICATION_READ_TIMEOUT_SECONDS,
                fetch_deadline=VERIFICATION_CONNECT_TIMEOUT_SECONDS + VERIFICATION_READ_TIMEOUT_SECONDS,
                dns_timeout=VERIFICATION_DNS_TIMEOUT_SECONDS,
                max_body_bytes=VERIFICATION_MAX_BODY_BYTES,
                max_decompressed_bytes=VERIFICATION_MAX_BODY_BYTES,
                max_redirects=0,
                max_requests_per_host=1,
            ),
            connect=self._connect,
            ssl_context=self._ssl_context,
            user_agent=VERIFICATION_USER_AGENT,
        )
        try:
            response = client.fetch(url, scope=Scope((hostname,)), follow_redirects=False)
        except EgressDenied:
            return FileFetch(error="destination_denied")
        except ResolutionError:
            return FileFetch(error="connection_failed")
        except FetchError as exc:
            return FileFetch(error=_FETCH_ERROR_BY_REASON.get(exc.reason, "connection_failed"))
        if response.status_code != 200:
            return FileFetch(status_code=response.status_code)
        if response.body_truncated:
            return FileFetch(status_code=200, error="response_too_large")
        return FileFetch(status_code=200, body=response.body.decode("utf-8", "replace"))


# --- Destination check ---------------------------------------------------------------------


def address_is_denied(address: str) -> bool:
    """True when an address is not a public destination. An unreadable address is denied.

    This is the scanner's egress policy (`classify_address`); the guarded
    client applies the same policy to every address of a hostname and fails
    closed when any one of them is denied.
    """
    return classify_address(address) is not None


# --- Dependencies ---------------------------------------------------------------------------


def get_txt_resolver() -> TxtResolver:
    return SystemTxtResolver()


def get_file_fetcher() -> FileFetcher:
    return HttpsFileFetcher()


__all__ = [
    "FETCH_ERRORS",
    "RESOLVER_NAME",
    "FileFetch",
    "FileFetcher",
    "HttpsFileFetcher",
    "SystemTxtResolver",
    "TxtLookup",
    "TxtResolver",
    "address_is_denied",
    "challenge_value",
    "file_url",
    "get_file_fetcher",
    "get_txt_resolver",
    "record_name",
    "resolve_addresses",
]
