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

Before connecting, every address the hostname resolves to is checked and the
fetch is refused if any of them is not a public address. That check is an
interim control for this module only: it is not a substitute for the scanner's
egress guard, which pins the connection to a validated address and is
integrated in WP5.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

import httpx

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


class HttpsFileFetcher:
    """Fetches the verification file once, with fixed limits and no redirect."""

    def __init__(
        self,
        *,
        resolve: Callable[[str], Sequence[str]] = resolve_addresses,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._resolve = resolve
        self._transport = transport

    def fetch(self, url: str) -> FileFetch:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname is None or parts.port not in (None, 443):
            return FileFetch(error="invalid_url")
        if parts.username or parts.password:
            return FileFetch(error="invalid_url")
        try:
            addresses = list(self._resolve(parts.hostname))
        except OSError:
            return FileFetch(error="connection_failed")
        # Fail closed: one denied address is enough to refuse the fetch.
        if not addresses or any(address_is_denied(address) for address in addresses):
            return FileFetch(error="destination_denied")

        timeout = httpx.Timeout(
            connect=VERIFICATION_CONNECT_TIMEOUT_SECONDS,
            read=VERIFICATION_READ_TIMEOUT_SECONDS,
            write=VERIFICATION_CONNECT_TIMEOUT_SECONDS,
            pool=VERIFICATION_CONNECT_TIMEOUT_SECONDS,
        )
        try:
            with (
                httpx.Client(
                    transport=self._transport,
                    follow_redirects=False,
                    timeout=timeout,
                    headers={"User-Agent": VERIFICATION_USER_AGENT},
                ) as client,
                client.stream("GET", url) as response,
            ):
                if response.status_code != 200:
                    return FileFetch(status_code=response.status_code)
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > VERIFICATION_MAX_BODY_BYTES:
                        return FileFetch(status_code=response.status_code, error="response_too_large")
        except httpx.TimeoutException:
            return FileFetch(error="connection_timeout")
        except httpx.ConnectError as exc:
            # The library reports a refused connection and a TLS failure as the same error.
            refused = "refused" in str(exc).lower()
            return FileFetch(error="connection_refused" if refused else "connection_failed")
        except httpx.HTTPError:
            return FileFetch(error="connection_failed")
        return FileFetch(status_code=200, body=body.decode("utf-8", "replace"))


# --- Destination check (interim; the scanner's egress guard replaces it in WP5) -------------

_DENIED_IPV4 = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",  # this network
        "10.0.0.0/8",  # private
        "100.64.0.0/10",  # carrier-grade NAT (cloud metadata endpoints live here too)
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local, including 169.254.169.254
        "172.16.0.0/12",  # private
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # documentation
        "192.88.99.0/24",  # 6to4 relay anycast
        "192.168.0.0/16",  # private
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # documentation
        "203.0.113.0/24",  # documentation
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, including 255.255.255.255
    )
)
_DENIED_IPV6 = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "::/128",  # unspecified
        "::1/128",  # loopback
        "64:ff9b:1::/48",  # local-use NAT64
        "100::/64",  # discard-only
        "2001::/32",  # Teredo
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4
        "fc00::/7",  # unique local
        "fe80::/10",  # link-local
        "ff00::/8",  # multicast
    )
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def address_is_denied(address: str) -> bool:
    """True when an address is not a public destination. An unreadable address is denied."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None:
            ip = ip.sixtofour
        elif ip in _NAT64:
            ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    networks = _DENIED_IPV4 if ip.version == 4 else _DENIED_IPV6
    return any(ip in network for network in networks)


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
