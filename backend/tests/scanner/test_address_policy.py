"""The egress policy: which addresses, hostnames, and URLs the platform may contact.

These are the SSRF boundaries. Every case here is a destination that an
attacker who controls a verified hostname's DNS records, or a URL, would try
to make the platform reach.
"""

from __future__ import annotations

import pytest

from app.core.constants import MAX_URL_LENGTH
from app.scanner.egress.policy import (
    METADATA_HOSTNAMES,
    AddressPolicy,
    EgressPolicy,
    classify_address,
    normalize_hostname,
    normalize_url,
)
from app.scanner.errors import EgressDenied

PUBLIC_ADDRESSES = [
    "8.8.8.8",
    "1.1.1.1",
    "93.184.216.34",
    "172.15.0.1",
    "172.32.0.1",
    "100.63.255.255",
    "100.128.0.1",
    "192.0.1.1",
    "198.20.0.1",
    "223.255.255.255",
    "2606:4700:4700::1111",
    "2001:4860:4860::8844",
]

DENIED_ADDRESSES = [
    ("0.0.0.0", "unspecified or 'this network'"),
    ("0.1.2.3", "unspecified or 'this network'"),
    ("127.0.0.1", "loopback"),
    ("127.255.255.254", "loopback"),
    ("10.0.0.1", "private"),
    ("172.16.0.1", "private"),
    ("172.31.255.255", "private"),
    ("192.168.1.1", "private"),
    ("169.254.169.254", "link-local"),  # cloud metadata
    ("100.64.0.1", "carrier-grade NAT"),
    ("192.0.0.1", "IETF protocol assignments"),
    ("192.0.2.1", "documentation"),
    ("192.88.99.1", "6to4 relay anycast"),
    ("198.18.0.1", "benchmarking"),
    ("198.51.100.1", "documentation"),
    ("203.0.113.1", "documentation"),
    ("224.0.0.1", "multicast"),
    ("239.255.255.255", "multicast"),
    ("240.0.0.1", "reserved"),
    ("255.255.255.255", "reserved"),
    ("::", "unspecified"),
    ("::1", "loopback"),
    ("fe80::1", "link-local"),
    ("fc00::1", "unique-local"),
    ("fd12:3456::1", "unique-local"),
    ("fec0::1", "site-local (deprecated)"),
    ("ff02::1", "multicast"),
    ("2001:db8::1", "documentation"),
    ("2001::1", "Teredo"),
    ("2002::1", "6to4"),
    ("2002:0a00:0001::", "6to4"),  # 6to4 of 10.0.0.1
    ("100::1", "discard-only"),
    ("64:ff9b::7f00:1", "NAT64"),  # NAT64 of 127.0.0.1
    ("64:ff9b:1::1", "NAT64"),
    ("::ffff:127.0.0.1", "IPv4-mapped IPv6"),
    ("::ffff:10.0.0.1", "IPv4-mapped IPv6"),
    ("::ffff:169.254.169.254", "IPv4-mapped IPv6"),
    ("2001:20::1", "ORCHIDv2 (non-routable)"),
    # Ranges that are not on the explicit list but that the standard library
    # classifies as non-public: the policy's second layer still denies them.
    ("2001:2::1", "private"),  # benchmarking
    ("2001:4::1", "private"),  # AMT
    ("::2", "reserved"),
    ("5f00::1", "reserved"),
]


@pytest.mark.parametrize("address", PUBLIC_ADDRESSES)
def test_public_addresses_are_allowed(address: str) -> None:
    assert classify_address(address) is None


@pytest.mark.parametrize(("address", "reason"), DENIED_ADDRESSES)
def test_non_public_addresses_are_denied(address: str, reason: str) -> None:
    assert classify_address(address) == reason


@pytest.mark.parametrize("address", ["not-an-address", "", "example.com", "1.2.3.4.5", "999.1.1.1", "::ffff:1.2.3"])
def test_an_unreadable_address_is_denied(address: str) -> None:
    assert classify_address(address) == "invalid address"


def test_loopback_is_allowed_only_by_the_test_policy() -> None:
    assert classify_address("127.0.0.1") == "loopback"
    assert classify_address("::1") == "loopback"
    assert classify_address("127.0.0.1", allow_loopback=True) is None
    assert classify_address("::1", allow_loopback=True) is None
    # The test switch opens loopback only; every other denied range stays denied.
    assert classify_address("10.0.0.1", allow_loopback=True) == "private"
    assert classify_address("169.254.169.254", allow_loopback=True) == "link-local"


@pytest.mark.parametrize("hostname", sorted(METADATA_HOSTNAMES))
def test_metadata_hostnames_are_denied(hostname: str) -> None:
    with pytest.raises(EgressDenied) as raised:
        AddressPolicy().check_hostname(hostname)
    assert raised.value.reason == "denied_hostname"


@pytest.mark.parametrize("hostname", ["METADATA.GOOGLE.INTERNAL", "metadata.google.internal.", "Metadata"])
def test_metadata_hostnames_are_denied_in_any_case(hostname: str) -> None:
    with pytest.raises(EgressDenied):
        AddressPolicy().check_hostname(hostname)


def test_one_denied_address_denies_the_whole_hostname() -> None:
    policy = AddressPolicy()
    with pytest.raises(EgressDenied) as raised:
        policy.check("example.com", ["93.184.216.34", "127.0.0.1"])
    assert raised.value.reason == "denied_address_range"
    assert "127.0.0.1" in raised.value.detail


def test_a_hostname_without_addresses_is_denied() -> None:
    with pytest.raises(EgressDenied) as raised:
        AddressPolicy().check("example.com", [])
    assert raised.value.reason == "no_addresses"


def test_the_address_to_connect_to_is_an_ipv4_address_when_there_is_one() -> None:
    policy = AddressPolicy()
    assert policy.check("example.com", ["2606:4700::1111", "93.184.216.34"]) == "93.184.216.34"
    assert policy.check("example.com", ["2606:4700::1111"]) == "2606:4700::1111"


def test_the_production_policy_has_no_switch_for_private_ranges() -> None:
    policy = EgressPolicy()
    assert policy.addresses.allow_loopback is False
    assert policy.allowed_ports == frozenset({80, 443})
    assert policy.allowed_schemes == frozenset({"http", "https"})


# ------------------------------------------------------------------------ hostnames


def test_a_hostname_is_lower_cased_and_idna_encoded() -> None:
    assert normalize_hostname("Example.COM") == "example.com"
    assert normalize_hostname("example.com.") == "example.com"
    assert normalize_hostname("münchen.de") == "xn--mnchen-3ya.de"
    assert normalize_hostname("WWW.München.DE") == "www.xn--mnchen-3ya.de"


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        "localhost",
        "com",
        "example",
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "0x7f000001",
        "*.example.com",
        "www.*.example.com",
        "exa mple.com",
        "example.com\n",
        "example.com/path",
        "example.com:443",
        "-example.com",
        "example-.com",
        "exa_mple.com",
        "example..com",
        ".example.com",
        "a" * 64 + ".com",
        ("a" * 60 + ".") * 5 + "com" + "x" * 40,
    ],
)
def test_a_name_that_is_not_a_hostname_is_refused(hostname: str) -> None:
    with pytest.raises(EgressDenied) as raised:
        normalize_hostname(hostname)
    assert raised.value.reason in {"invalid_hostname", "ip_literal"}


def test_a_label_that_fails_the_second_validation_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """IDNA encoding is the first check; the label pattern is the second, and does not depend on it."""
    import idna

    monkeypatch.setattr(idna, "encode", lambda name, **kwargs: b"bad_label.example")
    with pytest.raises(EgressDenied) as raised:
        normalize_hostname("example.com")
    assert raised.value.reason == "invalid_hostname"
    assert "bad_label" in raised.value.detail


def test_an_ip_literal_is_refused_as_such() -> None:
    with pytest.raises(EgressDenied) as raised:
        normalize_hostname("93.184.216.34")
    assert raised.value.reason == "ip_literal"


# ----------------------------------------------------------------------------- URLs


def test_a_url_is_normalized() -> None:
    url = normalize_url("https://Example.com")
    assert (url.scheme, url.host, url.port, url.path, url.query) == ("https", "example.com", 443, "/", "")
    assert url.url == "https://example.com/"
    assert url.origin == "https://example.com"
    assert url.authority == "example.com"
    assert url.request_target == "/"

    with_query = normalize_url("http://example.com:80/a%20b/?x=1&y=2")
    assert with_query.url == "http://example.com/a%20b/?x=1&y=2"
    assert with_query.authority == "example.com"
    assert with_query.request_target == "/a%20b/?x=1&y=2"

    unicode_path = normalize_url("https://example.com/caf\u00e9")
    assert unicode_path.request_target == "/caf%C3%A9"


def test_a_non_default_port_is_kept_in_the_authority() -> None:
    policy = EgressPolicy(allowed_ports=frozenset({80, 443, 8080}))
    url = normalize_url("http://example.com:8080/x", policy)
    assert url.authority == "example.com:8080"
    assert url.request_url == "http://example.com:8080/x"


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("ftp://example.com/", "unsupported_scheme"),
        ("file:///etc/passwd", "unsupported_scheme"),
        ("gopher://example.com/", "unsupported_scheme"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("//example.com/", "unsupported_scheme"),
        ("/relative", "unsupported_scheme"),
        ("https://example.com:8443/", "port_not_allowed"),
        ("https://example.com:22/", "port_not_allowed"),
        ("https://example.com:0/", "port_not_allowed"),
        ("https://example.com:99999/", "port_not_allowed"),
        ("https://user:secret@example.com/", "credentials_in_url"),
        ("https://user@example.com/", "credentials_in_url"),
        ("https://127.0.0.1/", "ip_literal"),
        ("https://[::1]/", "invalid_hostname"),
        ("https://localhost/", "invalid_hostname"),
        ("https://*.example.com/", "invalid_hostname"),
        ("https://example.com/a\nb", "invalid_url"),
        ("https://example.com/a b", "invalid_url"),
        ("https://example.com/\x00", "invalid_url"),
        ("https://[::1/", "invalid_url"),
        ("", "invalid_url"),
        ("https://example.com/" + "a" * MAX_URL_LENGTH, "invalid_url"),
    ],
)
def test_a_url_outside_the_policy_is_refused(url: str, reason: str) -> None:
    with pytest.raises(EgressDenied) as raised:
        normalize_url(url)
    assert raised.value.reason == reason
