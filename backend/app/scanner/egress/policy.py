"""Egress policy: what the platform may connect to.

This is the single place that decides whether a URL, a hostname, and the
addresses it resolves to are permitted (plan D2, Section 5.7). The policy
fails closed: if any address of a hostname is denied, the whole target is
denied.

The production policy has no switch to allow private ranges. A test-only
policy that permits loopback exists for the local fixture server and is
refused by a production start.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import idna

from app.core.constants import MAX_URL_LENGTH
from app.scanner.errors import EgressDenied

Label = ipaddress.IPv4Network | ipaddress.IPv6Network

_IPV4_DENIED: tuple[tuple[str, str], ...] = (
    ("0.0.0.0/8", "unspecified or 'this network'"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "carrier-grade NAT"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "IETF protocol assignments"),
    ("192.0.2.0/24", "documentation"),
    ("192.88.99.0/24", "6to4 relay anycast"),
    ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "benchmarking"),
    ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("255.255.255.255/32", "broadcast"),
)

_IPV6_DENIED: tuple[tuple[str, str], ...] = (
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("::ffff:0:0/96", "IPv4-mapped IPv6"),
    ("64:ff9b::/96", "NAT64"),
    ("64:ff9b:1::/48", "NAT64"),
    ("100::/64", "discard-only"),
    ("2001::/32", "Teredo"),
    ("2001:db8::/32", "documentation"),
    ("2002::/16", "6to4"),
    ("fec0::/10", "site-local (deprecated)"),
    ("fc00::/7", "unique-local"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
)

_DENIED: dict[int, tuple[tuple[Label, str], ...]] = {
    4: tuple((ipaddress.ip_network(cidr), reason) for cidr, reason in _IPV4_DENIED),
    6: tuple((ipaddress.ip_network(cidr), reason) for cidr, reason in _IPV6_DENIED),
}

# Hostnames of well-known cloud metadata services. Their addresses are already
# inside denied ranges; this list also blocks the names themselves.
METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
    }
)

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def classify_address(
    address: str | ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool = False
) -> str | None:
    """Return the reason an address is denied, or None when it is allowed."""
    try:
        ip = ipaddress.ip_address(address) if isinstance(address, str) else address
    except ValueError:
        return "invalid address"
    for network, reason in _DENIED[ip.version]:
        if ip in network:
            if allow_loopback and reason == "loopback":
                continue
            return reason
    if ip.is_loopback:
        return None if allow_loopback else "loopback"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    if ip.is_private:
        return "private"
    if ip.is_link_local:
        return "link-local"
    if ip.is_unspecified:
        return "unspecified"
    return None


@dataclass(frozen=True)
class AddressPolicy:
    """Classifies resolved addresses. `allow_loopback` exists for tests only."""

    allow_loopback: bool = False
    denied_hostnames: frozenset[str] = METADATA_HOSTNAMES

    def check_hostname(self, hostname: str) -> None:
        if hostname.lower().rstrip(".") in self.denied_hostnames:
            raise EgressDenied("denied_hostname", hostname)

    def classify(self, address: str) -> str | None:
        return classify_address(address, allow_loopback=self.allow_loopback)

    def check(self, hostname: str, addresses: Sequence[str]) -> str:
        """Fail closed: every address must be allowed. Returns the address to connect to."""
        self.check_hostname(hostname)
        if not addresses:
            raise EgressDenied("no_addresses", hostname)
        denied = [(address, reason) for address in addresses if (reason := self.classify(address))]
        if denied:
            address, reason = denied[0]
            raise EgressDenied("denied_address_range", f"{hostname} resolves to {address} ({reason})")
        ipv4 = [address for address in addresses if ":" not in address]
        return (ipv4 or list(addresses))[0]


@dataclass(frozen=True)
class EgressPolicy:
    addresses: AddressPolicy = field(default_factory=AddressPolicy)
    allowed_ports: frozenset[int] = frozenset({80, 443})
    allowed_schemes: frozenset[str] = frozenset({"http", "https"})


@dataclass(frozen=True)
class NormalizedUrl:
    scheme: str
    host: str
    port: int
    path: str
    query: str = ""

    @property
    def default_port(self) -> int:
        return 443 if self.scheme == "https" else 80

    @property
    def url(self) -> str:
        authority = self.host if self.port == self.default_port else f"{self.host}:{self.port}"
        query = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{authority}{self.path}{query}"

    @property
    def origin(self) -> str:
        authority = self.host if self.port == self.default_port else f"{self.host}:{self.port}"
        return f"{self.scheme}://{authority}"

    @property
    def request_target(self) -> str:
        """The origin-form target, with non-ASCII characters percent-encoded."""
        from urllib.parse import quote

        target = quote(self.path, safe="/:@!$&'()*+,;=-._~%")
        if self.query:
            target += "?" + quote(self.query, safe="=&/:@!$'()*+,;-._~%")
        return target

    @property
    def request_url(self) -> str:
        """The URL handed to the HTTP library: same origin, encoded target."""
        authority = self.host if self.port == self.default_port else f"{self.host}:{self.port}"
        return f"{self.scheme}://{authority}{self.request_target}"


def normalize_hostname(name: str) -> str:
    """Lowercase, IDNA-encode, and validate a hostname. IP literals and wildcards are refused."""
    if not name or len(name) > 253:
        raise EgressDenied("invalid_hostname", "hostname is empty or too long")
    if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) == 0x7F for ch in name):
        raise EgressDenied("invalid_hostname", "hostname contains whitespace or control characters")
    candidate = name[:-1] if name.endswith(".") else name
    try:
        ascii_name = idna.encode(candidate.lower(), uts46=True).decode("ascii")
    except idna.IDNAError as exc:
        raise EgressDenied("invalid_hostname", str(exc)) from exc
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise EgressDenied("invalid_hostname", "a fully qualified hostname is required")
    for label in labels:
        if not _LABEL.match(label):
            raise EgressDenied("invalid_hostname", f"invalid label: {label[:40]!r}")
    try:
        ipaddress.ip_address(ascii_name)
    except ValueError:
        return ascii_name
    raise EgressDenied("ip_literal", "an IP address is not a valid assessment target")


def normalize_url(raw: str, policy: EgressPolicy | None = None) -> NormalizedUrl:
    """Validate and normalize a URL for the guarded client."""
    policy = policy or EgressPolicy()
    if not raw or len(raw) > MAX_URL_LENGTH:
        raise EgressDenied("invalid_url", "URL is empty or too long")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise EgressDenied("invalid_url", "URL contains whitespace or control characters")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise EgressDenied("invalid_url", str(exc)) from exc
    scheme = parts.scheme.lower()
    if scheme not in policy.allowed_schemes:
        raise EgressDenied("unsupported_scheme", scheme or "(none)")
    if parts.username is not None or parts.password is not None:
        raise EgressDenied("credentials_in_url", "a URL with a userinfo component is not permitted")
    host = normalize_hostname(parts.hostname or "")
    try:
        port = parts.port
    except ValueError as exc:
        raise EgressDenied("port_not_allowed", str(exc)) from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in policy.allowed_ports:
        raise EgressDenied("port_not_allowed", str(port))
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return NormalizedUrl(scheme=scheme, host=host, port=port, path=path, query=parts.query)
