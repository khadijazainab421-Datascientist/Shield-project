"""The two ownership probes as units (plan Section 5.3, "Ownership verification").

No network is used here: the system resolver is replaced with a fake dnspython
resolver, and the file fetch runs against a local HTTPS fixture server through
the scanner's guarded client, with an injected resolver and connect function.
What is asserted is what the probes ask for (the exact name, URL, port,
headers), what they refuse (non-public destinations, redirects, oversized
bodies), and that the connection can only go to the address the egress policy
validated.
"""

from __future__ import annotations

import gzip
import socket
import ssl
from collections.abc import Callable, Sequence
from typing import Any, ClassVar

import dns.exception
import dns.resolver
import pytest

from app.core.constants import (
    HTTP_CHALLENGE_PATH,
    VERIFICATION_MAX_BODY_BYTES,
    VERIFICATION_USER_AGENT,
)
from app.modules.assets import probes
from app.modules.assets.probes import (
    FETCH_ERRORS,
    FileFetch,
    HttpsFileFetcher,
    SystemTxtResolver,
    TxtLookup,
    address_is_denied,
    challenge_value,
    file_url,
    get_file_fetcher,
    get_txt_resolver,
    record_name,
    resolve_addresses,
)
from tests.support.certs import CertificateAuthority, default_leaf, server_context, trusted_context
from tests.support.fixture_server import FixtureServer, Reply

PUBLIC = ["93.184.216.34"]
StartServer = Callable[..., FixtureServer]


# --- Names, URLs, values ------------------------------------------------------------------


def test_the_probe_targets_are_fixed() -> None:
    assert record_name("example.com") == "_cybershield-challenge.example.com"
    assert file_url("example.com") == "https://example.com/.well-known/cybershield-verify.txt"
    assert challenge_value("abc") == "cybershield-verification=abc"
    assert HTTP_CHALLENGE_PATH == "/.well-known/cybershield-verify.txt"


def test_the_probe_targets_use_the_normalized_hostname() -> None:
    assert record_name("xn--mnchen-3ya.de") == "_cybershield-challenge.xn--mnchen-3ya.de"
    assert file_url("xn--mnchen-3ya.de") == "https://xn--mnchen-3ya.de/.well-known/cybershield-verify.txt"


# --- DNS TXT --------------------------------------------------------------------------------


class _Rdata:
    def __init__(self, *strings: bytes) -> None:
        self.strings = list(strings)


class _Answer:
    def __init__(self, *rdatas: _Rdata) -> None:
        self._rdatas = rdatas

    def __iter__(self) -> Any:
        return iter(self._rdatas)


class _FakeResolver:
    """Stands in for `dns.resolver.Resolver`; records what it was asked."""

    calls: ClassVar[list[tuple[str, str, float, bool]]] = []
    outcome: ClassVar[Any] = _Answer()

    def __init__(self, *args: object, **kwargs: object) -> None:
        pass

    def resolve(self, name: str, rdtype: str, *, lifetime: float, raise_on_no_answer: bool) -> Any:
        type(self).calls.append((name, rdtype, lifetime, raise_on_no_answer))
        if isinstance(type(self).outcome, Exception):
            raise type(self).outcome
        return type(self).outcome


@pytest.fixture()
def fake_resolver(monkeypatch: pytest.MonkeyPatch) -> type[_FakeResolver]:
    _FakeResolver.calls = []
    _FakeResolver.outcome = _Answer()
    monkeypatch.setattr(dns.resolver, "Resolver", _FakeResolver)
    return _FakeResolver


def test_the_system_resolver_queries_only_the_txt_record_of_the_given_name(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.outcome = _Answer(_Rdata(b"cybershield-verification=abc"))

    lookup = SystemTxtResolver().resolve_txt("_cybershield-challenge.example.com")

    assert lookup == TxtLookup(("cybershield-verification=abc",))
    assert fake_resolver.calls == [("_cybershield-challenge.example.com", "TXT", 5.0, False)]


def test_the_system_resolver_joins_a_value_split_across_strings(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.outcome = _Answer(
        _Rdata(b"cybershield-verification=", b"abc"),
        _Rdata(b"v=spf1 -all"),
        _Rdata(b"\xff\xfe not utf-8"),
    )
    assert SystemTxtResolver().resolve_txt("name") == TxtLookup(
        ("cybershield-verification=abc", "v=spf1 -all", "\ufffd\ufffd not utf-8")
    )


def test_the_system_resolver_reports_an_empty_answer_without_an_error(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.outcome = _Answer()
    assert SystemTxtResolver().resolve_txt("name") == TxtLookup(())


@pytest.mark.parametrize(
    ("raised", "error"),
    [
        (dns.resolver.NXDOMAIN(), "not_found"),
        (dns.exception.Timeout(), "lookup_failed"),
        (dns.resolver.NoNameservers(), "lookup_failed"),
        (dns.exception.SyntaxError("bad name"), "lookup_failed"),
    ],
)
def test_the_system_resolver_reports_failures_as_reasons(
    fake_resolver: type[_FakeResolver], raised: Exception, error: str
) -> None:
    fake_resolver.outcome = raised
    assert SystemTxtResolver().resolve_txt("name") == TxtLookup((), error)


def test_the_system_resolver_uses_its_timeout(fake_resolver: type[_FakeResolver]) -> None:
    SystemTxtResolver(timeout=0.25).resolve_txt("name")
    assert fake_resolver.calls[0][2] == 0.25


# --- Destination check ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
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
    ],
)
def test_public_addresses_are_allowed(address: str) -> None:
    assert address_is_denied(address) is False


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",  # carrier-grade NAT
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "2001:db8::1",
        "2001::1",
        "2002::1",
        "100::1",
        "64:ff9b:1::1",
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "2002:0a00:0001::",  # 6to4 of 10.0.0.1
        "64:ff9b::7f00:1",  # NAT64 of 127.0.0.1
        "not-an-address",
        "",
        "example.com",
        "1.2.3.4.5",
    ],
)
def test_non_public_addresses_are_denied(address: str) -> None:
    assert address_is_denied(address) is True


def test_resolve_addresses_asks_for_the_https_port(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int, int]] = []

    def fake_getaddrinfo(host: str, port: int, *, type: int) -> list[tuple[Any, ...]]:
        calls.append((host, port, type))
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1111", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]

    monkeypatch.setattr(probes.socket, "getaddrinfo", fake_getaddrinfo)

    assert resolve_addresses("example.com") == ["2606:4700::1111", "93.184.216.34"]
    assert calls == [("example.com", 443, socket.SOCK_STREAM)]


# --- HTTPS file -----------------------------------------------------------------------------


def _no_connection(address: str, port: int, timeout: float | None) -> socket.socket:
    raise AssertionError("the probe must not connect")


def _fetcher(
    server: FixtureServer | None = None,
    *,
    addresses: Sequence[str] = PUBLIC,
    resolve_error: Exception | None = None,
    connect: Callable[[str, int, float | None], socket.socket] | None = None,
) -> tuple[HttpsFileFetcher, list[str]]:
    asked: list[str] = []

    def resolve(hostname: str) -> Sequence[str]:
        asked.append(hostname)
        if resolve_error is not None:
            raise resolve_error
        return addresses

    if connect is None:
        connect = server.connect if server is not None else _no_connection
    return HttpsFileFetcher(resolve=resolve, connect=connect, ssl_context=trusted_context()), asked


def _challenge_server(start_server: StartServer, reply: Reply) -> FixtureServer:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route(HTTP_CHALLENGE_PATH, reply)
    return server


def test_the_file_fetch_sends_one_plain_get_to_the_exact_url(start_server: StartServer) -> None:
    server = _challenge_server(start_server, Reply.text("cybershield-verification=abc\n"))
    fetcher, asked = _fetcher(server)

    result = fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt")

    assert result == FileFetch(status_code=200, body="cybershield-verification=abc\n")
    assert asked == ["example.com"]
    assert len(server.requests) == 1
    request = server.requests[0]
    assert request.method == "GET"
    assert request.target == HTTP_CHALLENGE_PATH
    assert request.host == "example.com"
    assert request.sni == "example.com"
    assert request.tls is True
    assert request.header("user-agent") == VERIFICATION_USER_AGENT
    assert not request.has("cookie")
    assert not request.has("authorization")


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/.well-known/cybershield-verify.txt",
        "https://example.com:8443/.well-known/cybershield-verify.txt",
        "https://example.com:80/.well-known/cybershield-verify.txt",
        "https://example.com:not-a-port/.well-known/cybershield-verify.txt",
        "https://user:secret@example.com/.well-known/cybershield-verify.txt",
        "https://user@example.com/.well-known/cybershield-verify.txt",
        "https:///.well-known/cybershield-verify.txt",
        "ftp://example.com/.well-known/cybershield-verify.txt",
        "example.com/.well-known/cybershield-verify.txt",
    ],
)
def test_the_file_fetch_refuses_a_url_that_is_not_https_on_443(url: str) -> None:
    fetcher, asked = _fetcher()

    assert fetcher.fetch(url) == FileFetch(error="invalid_url")
    assert asked == []


def test_the_file_fetch_allows_the_default_https_port_spelled_out(start_server: StartServer) -> None:
    server = _challenge_server(start_server, Reply.text("x"))
    fetcher, _ = _fetcher(server)

    assert fetcher.fetch("https://example.com:443/.well-known/cybershield-verify.txt").status_code == 200
    assert server.requests[0].host == "example.com"


@pytest.mark.parametrize(
    "addresses",
    [
        [],
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["169.254.169.254"],
        ["::1"],
        ["93.184.216.34", "127.0.0.1"],  # one denied address is enough
        ["93.184.216.34", "not-an-address"],
    ],
)
def test_the_file_fetch_refuses_a_non_public_destination(addresses: list[str]) -> None:
    fetcher, asked = _fetcher(addresses=addresses)

    assert fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(
        error="destination_denied"
    )
    assert asked == ["example.com"]  # nothing is connected to


@pytest.mark.parametrize(
    "url", ["https://127.0.0.1/.well-known/cybershield-verify.txt", "https://[::1]/.well-known/cybershield-verify.txt"]
)
def test_the_file_fetch_refuses_an_ip_literal(url: str) -> None:
    # An IP address is not a hostname: it is refused before any name is resolved.
    fetcher, asked = _fetcher()

    assert fetcher.fetch(url) == FileFetch(error="invalid_url")
    assert asked == []


def test_the_file_fetch_reports_a_name_that_cannot_be_resolved() -> None:
    fetcher, _ = _fetcher(resolve_error=OSError("Name or service not known"))

    assert fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(
        error="connection_failed"
    )


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 400, 401, 403, 404, 410, 429, 500, 503])
def test_the_file_fetch_does_not_follow_a_redirect_and_fails_on_any_other_status(
    start_server: StartServer, status: int
) -> None:
    location = "https://elsewhere.example/.well-known/cybershield-verify.txt"
    server = _challenge_server(start_server, Reply(status=status, reason="Status", headers=(("Location", location),)))
    fetcher, _ = _fetcher(server)

    result = fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt")

    assert result == FileFetch(status_code=status)  # the body is not read
    assert [request.target for request in server.requests] == [HTTP_CHALLENGE_PATH]  # one request only


def test_the_file_fetch_accepts_a_body_at_the_limit(start_server: StartServer) -> None:
    body = b"x" * VERIFICATION_MAX_BODY_BYTES
    server = _challenge_server(start_server, Reply(headers=(("Content-Type", "text/plain"),), body=body))
    fetcher, _ = _fetcher(server)

    result = fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt")

    assert result.status_code == 200 and result.error is None
    assert result.body is not None and len(result.body) == VERIFICATION_MAX_BODY_BYTES


def test_the_file_fetch_refuses_a_body_over_the_limit(start_server: StartServer) -> None:
    body = b"x" * (VERIFICATION_MAX_BODY_BYTES + 1)
    server = _challenge_server(start_server, Reply(headers=(("Content-Type", "text/plain"),), body=body))
    fetcher, _ = _fetcher(server)

    assert fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(
        status_code=200, error="response_too_large"
    )


def test_the_file_fetch_decodes_a_body_that_is_not_utf8(start_server: StartServer) -> None:
    server = _challenge_server(start_server, Reply(headers=(("Content-Type", "text/plain"),), body=b"\xff\xfe"))
    fetcher, _ = _fetcher(server)

    assert fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt").body == "\ufffd\ufffd"


def test_the_file_fetch_decodes_a_gzip_body_and_caps_the_decoded_size(start_server: StartServer) -> None:
    small = _challenge_server(start_server, Reply(headers=(("Content-Encoding", "gzip"),), body=gzip.compress(b"ok")))
    large = _challenge_server(
        start_server,
        Reply(headers=(("Content-Encoding", "gzip"),), body=gzip.compress(b"x" * (VERIFICATION_MAX_BODY_BYTES * 4))),
    )

    assert _fetcher(small)[0].fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(
        200, body="ok"
    )
    assert _fetcher(large)[0].fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(
        status_code=200, error="response_too_large"
    )


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (TimeoutError("timed out"), "connection_timeout"),
        (ConnectionRefusedError("[Errno 111] Connection refused"), "connection_refused"),
        (OSError("Network is unreachable"), "connection_failed"),
        (ssl.SSLError("TLS/SSL connection has been closed"), "connection_failed"),
    ],
)
def test_the_file_fetch_reports_transport_failures_as_reasons(error: Exception, reason: str) -> None:
    def connect(address: str, port: int, timeout: float | None) -> socket.socket:
        raise error

    fetcher, _ = _fetcher(connect=connect)

    assert fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(error=reason)
    assert reason in FETCH_ERRORS


def test_the_file_fetch_reports_a_certificate_that_is_not_trusted(start_server: StartServer) -> None:
    other = CertificateAuthority()
    server = start_server(ssl_context=server_context([other.issue("example.com")]))
    server.route(HTTP_CHALLENGE_PATH, Reply.text("x"))
    fetcher, _ = _fetcher(server)

    assert fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(
        error="connection_failed"
    )
    assert server.requests == []


@pytest.mark.parametrize("reply", [Reply(raw=b"this is not http\r\n\r\n"), Reply(drop=True)])
def test_the_file_fetch_reports_a_response_that_is_not_http(start_server: StartServer, reply: Reply) -> None:
    server = _challenge_server(start_server, reply)
    fetcher, _ = _fetcher(server)

    assert fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt") == FileFetch(
        error="connection_failed"
    )


def test_the_file_fetch_connects_only_to_the_validated_address(start_server: StartServer) -> None:
    """DNS rebinding: later answers that point at a private address are never used."""
    server = _challenge_server(start_server, Reply.text("cybershield-verification=abc"))
    answers = iter([["93.184.216.34"], ["127.0.0.1"], ["10.0.0.5"]])
    asked: list[str] = []
    connected: list[tuple[str, int]] = []

    def resolve(hostname: str) -> Sequence[str]:
        asked.append(hostname)
        return next(answers)

    def connect(address: str, port: int, timeout: float | None) -> socket.socket:
        connected.append((address, port))
        return server.connect(address, port, timeout)

    fetcher = HttpsFileFetcher(resolve=resolve, connect=connect, ssl_context=trusted_context())

    result = fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt")

    assert result == FileFetch(status_code=200, body="cybershield-verification=abc")
    assert asked == ["example.com"]  # the name is resolved once
    assert connected == [("93.184.216.34", 443)]  # and the socket goes to the validated address


def test_the_file_fetch_ignores_proxy_environment_variables(
    start_server: StartServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = _challenge_server(start_server, Reply.text("cybershield-verification=abc"))
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")  # a port nothing listens on
    fetcher, _ = _fetcher(server)

    result = fetcher.fetch("https://example.com/.well-known/cybershield-verify.txt")

    assert result == FileFetch(status_code=200, body="cybershield-verification=abc")
    assert len(server.requests) == 1


def test_every_fetch_error_is_a_documented_reason() -> None:
    assert {
        "destination_denied",
        "connection_refused",
        "connection_timeout",
        "connection_failed",
        "response_too_large",
        "invalid_url",
    } == FETCH_ERRORS


# --- Dependencies ---------------------------------------------------------------------------


def test_the_default_probes_are_the_system_implementations() -> None:
    assert isinstance(get_txt_resolver(), SystemTxtResolver)
    assert isinstance(get_file_fetcher(), HttpsFileFetcher)


def test_the_default_file_fetcher_resolves_with_the_system_resolver() -> None:
    fetcher = get_file_fetcher()
    assert isinstance(fetcher, HttpsFileFetcher)
    assert fetcher._resolve is resolve_addresses


def test_the_default_resolver_uses_the_dns_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns.resolver, "Resolver", _FakeResolver)
    _FakeResolver.calls = []
    _FakeResolver.outcome = _Answer()
    get_txt_resolver().resolve_txt("name")
    assert _FakeResolver.calls[0][2] == 5.0


def test_any_object_with_the_method_satisfies_the_resolver_protocol() -> None:
    # The service depends on the protocol, so any object with this method works.

    class OneRecord:
        def resolve_txt(self, name: str) -> TxtLookup:
            return TxtLookup((f"record-for-{name}",))

    resolver: probes.TxtResolver = OneRecord()
    assert resolver.resolve_txt("name").records == ("record-for-name",)
