"""IP pinning: the socket goes to the address the policy validated, and nowhere else.

Every test here is an SSRF attempt against the guarded client: a name that
resolves to a private address, an answer that changes after validation (DNS
rebinding), a proxy variable in the environment, a URL that names a host
outside the approved scope.
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Sequence
from contextlib import closing

import pytest

from app.scanner.egress.client import SafeHttpClient, default_connect
from app.scanner.egress.policy import AddressPolicy, EgressPolicy
from app.scanner.errors import EgressDenied, FetchError, ResolutionError
from app.scanner.models import Budgets, Scope
from tests.support.certs import default_leaf, server_context, trusted_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import LOOPBACK, PUBLIC, FakeResolver, default_tls_context, loopback_policy

StartServer = Callable[..., FixtureServer]

PRIVATE_ANSWERS = ["127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:127.0.0.1", "192.168.0.1"]


def _client(
    server: FixtureServer | None,
    resolver: FakeResolver,
    *,
    connect: Callable[[str, int, float | None], socket.socket] | None = None,
    policy: EgressPolicy | None = None,
    budgets: Budgets | None = None,
) -> tuple[SafeHttpClient, list[tuple[str, int]]]:
    connected: list[tuple[str, int]] = []

    def spy(address: str, port: int, timeout: float | None) -> socket.socket:
        connected.append((address, port))
        if server is None:
            raise AssertionError("nothing may be connected to")
        return server.connect(address, port, timeout)

    client = SafeHttpClient(
        resolver=resolver,
        policy=policy or loopback_policy(),
        budgets=budgets or Budgets(),
        connect=connect or spy,
        ssl_context=trusted_context(),
    )
    return client, connected


def test_the_socket_goes_to_the_validated_address_while_the_request_carries_the_hostname(
    start_server: StartServer,
) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("<h1>hello</h1>"))
    client, connected = _client(server, FakeResolver(addresses={"example.com": PUBLIC}))

    response = client.fetch("https://example.com/", scope=Scope(("example.com",)))

    assert response.status_code == 200
    assert connected == [("93.184.216.34", 443)]  # the address, not the name
    assert server.requests[0].host == "example.com"  # the Host header
    assert server.requests[0].sni == "example.com"  # and the SNI carry the hostname
    assert response.peer_ip == "93.184.216.34"


def test_dns_rebinding_cannot_move_the_connection(start_server: StartServer) -> None:
    """The name is resolved and validated once per fetch; later answers are not consulted."""
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("ok"))
    answers = iter([PUBLIC, [LOOPBACK], ["10.0.0.5"]])
    asked: list[str] = []

    def resolve(hostname: str) -> Sequence[str]:
        asked.append(hostname)
        return next(answers)

    client, connected = _client(server, FakeResolver(addresses={"example.com": resolve}))

    assert client.fetch("https://example.com/", scope=Scope(("example.com",))).status_code == 200
    assert asked == ["example.com"]
    assert connected == [("93.184.216.34", 443)]


def test_every_fetch_revalidates_the_answer(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("ok"))
    answers = iter([PUBLIC, ["10.0.0.5"]])
    client, connected = _client(server, FakeResolver(addresses={"example.com": lambda _: next(answers)}))

    assert client.fetch("https://example.com/", scope=Scope(("example.com",))).status_code == 200
    with pytest.raises(EgressDenied) as raised:
        client.fetch("https://example.com/", scope=Scope(("example.com",)))
    assert raised.value.reason == "denied_address_range"
    assert connected == [("93.184.216.34", 443)]  # the second fetch never connected


@pytest.mark.parametrize("answer", PRIVATE_ANSWERS)
def test_a_private_answer_is_never_connected_to(answer: str) -> None:
    client, connected = _client(None, FakeResolver(addresses={"example.com": [answer]}), policy=EgressPolicy())

    with pytest.raises(EgressDenied) as raised:
        client.fetch("https://example.com/", scope=Scope(("example.com",)))
    assert raised.value.reason == "denied_address_range"
    assert connected == []


def test_one_private_answer_among_public_ones_denies_the_host() -> None:
    resolver = FakeResolver(addresses={"example.com": [*PUBLIC, "127.0.0.1"]})
    client, connected = _client(None, resolver, policy=EgressPolicy())

    with pytest.raises(EgressDenied):
        client.fetch("https://example.com/", scope=Scope(("example.com",)))
    assert connected == []


def test_a_metadata_hostname_is_never_connected_to() -> None:
    client, connected = _client(None, FakeResolver(default_addresses=PUBLIC))

    with pytest.raises(EgressDenied) as raised:
        client.fetch("https://metadata.google.internal/", scope=Scope(("metadata.google.internal",)))
    assert raised.value.reason == "denied_hostname"
    assert connected == []


def test_a_name_that_does_not_resolve_is_never_connected_to() -> None:
    client, connected = _client(None, FakeResolver())

    with pytest.raises(ResolutionError):
        client.fetch("https://example.com/", scope=Scope(("example.com",)))
    assert connected == []


def test_proxy_environment_variables_are_ignored(start_server: StartServer, monkeypatch: pytest.MonkeyPatch) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("ok"))
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")  # a port nothing listens on
    client, connected = _client(server, FakeResolver(addresses={"example.com": PUBLIC}))

    assert client.fetch("https://example.com/", scope=Scope(("example.com",))).status_code == 200
    assert connected == [("93.184.216.34", 443)]
    assert len(server.requests) == 1


def test_no_cookie_is_stored_or_sent(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("ok", **{"Set-Cookie": "sid=secret; Path=/"}))
    client, _ = _client(server, FakeResolver(addresses={"example.com": PUBLIC}))

    client.fetch("https://example.com/", scope=Scope(("example.com",)))
    client.fetch("https://example.com/", scope=Scope(("example.com",)))

    assert len(server.requests) == 2
    assert all(not request.has("cookie") for request in server.requests)


def test_only_a_plain_get_without_credentials_is_sent(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("ok"))
    client, _ = _client(server, FakeResolver(addresses={"example.com": PUBLIC}))

    client.fetch("https://example.com/", scope=Scope(("example.com",)))

    request = server.requests[0]
    assert request.method == "GET"
    assert request.target == "/"
    assert request.header("user-agent") == "CyberShield-Assessment/1.0"
    assert not request.has("authorization")
    assert not request.has("cookie")
    assert request.body == b""


def test_the_first_url_must_be_inside_the_approved_scope() -> None:
    client, connected = _client(None, FakeResolver(default_addresses=PUBLIC))

    with pytest.raises(EgressDenied) as raised:
        client.fetch("https://other.example/", scope=Scope(("example.com",)))
    assert raised.value.reason == "out_of_scope"
    assert connected == []


def test_a_non_default_port_is_refused() -> None:
    policy = EgressPolicy(allowed_ports=frozenset({80, 443, 8443}), addresses=AddressPolicy(allow_loopback=True))
    client, connected = _client(None, FakeResolver(default_addresses=PUBLIC), policy=policy)

    with pytest.raises(EgressDenied) as raised:
        client.fetch("https://example.com:8443/", scope=Scope(("example.com",)))
    assert raised.value.reason == "port_not_allowed"
    assert connected == []


@pytest.mark.parametrize(
    "url", ["https://127.0.0.1/", "https://[::1]/", "https://localhost/", "https://169.254.169.254/"]
)
def test_a_url_that_is_not_a_public_hostname_is_refused(url: str) -> None:
    client, connected = _client(None, FakeResolver(default_addresses=PUBLIC))

    with pytest.raises(EgressDenied):
        client.fetch(url, scope=Scope(("127.0.0.1", "::1", "localhost", "169.254.169.254")))
    assert connected == []


def test_the_request_budget_is_counted_per_hostname(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.fallback(Reply.html("ok"))
    client, _ = _client(
        server,
        FakeResolver(addresses={"example.com": PUBLIC, "www.example.com": PUBLIC}),
        budgets=Budgets(max_requests_per_host=2),
    )

    client.fetch("https://example.com/", scope=Scope(("example.com", "www.example.com")))
    client.fetch("https://example.com/robots.txt", scope=Scope(("example.com", "www.example.com")))
    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/other", scope=Scope(("example.com", "www.example.com")))
    assert raised.value.reason == "request_budget_exhausted"
    # The budget of one hostname does not spend another hostname's budget.
    assert client.fetch("https://www.example.com/", scope=Scope(("example.com", "www.example.com"))).status_code == 200
    assert client.request_count == 3


def test_the_default_client_trusts_only_the_system_store(start_server: StartServer) -> None:
    """Without an injected context the client uses the system trust store and TLS 1.2 or later."""
    import ssl

    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("ok"))
    client = SafeHttpClient(
        resolver=FakeResolver(addresses={"example.com": PUBLIC}),
        policy=loopback_policy(),
        connect=server.connect,
    )

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=Scope(("example.com",)))
    assert raised.value.reason == "tls_verification_failed"
    context = client._ssl_context
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version is ssl.TLSVersion.TLSv1_2


def test_the_production_connect_opens_a_tcp_connection_to_the_given_address(start_server: StartServer) -> None:
    server = start_server()
    server.route("/", Reply.html("ok"))

    with closing(default_connect("127.0.0.1", server.port, 5.0)) as raw:
        raw.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in raw.recv(4096)
    assert server.requests[0].host == "example.com"


def test_a_tls_server_that_is_not_the_default_fixture_is_also_reachable(start_server: StartServer) -> None:
    server = start_server(ssl_context=default_tls_context())
    server.route("/", Reply.html("ok"))
    client, _ = _client(server, FakeResolver(addresses={"example.com": PUBLIC}))
    assert client.fetch("https://example.com/", scope=Scope(("example.com",))).status_code == 200
