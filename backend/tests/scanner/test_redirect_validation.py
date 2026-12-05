"""Redirect validation: every hop is re-checked for scheme, host, port, and address.

The unit tests exercise the decision function. The integration tests run the
decision through the guarded client against a local fixture server, so that a
hop the policy refuses is shown to produce no second request.
"""

from __future__ import annotations

import socket
from collections.abc import Callable

import pytest

from app.scanner.egress.client import SafeHttpClient
from app.scanner.egress.policy import normalize_url
from app.scanner.egress.redirects import REDIRECT_STATUSES, evaluate_redirect
from app.scanner.errors import EgressDenied, FetchError
from app.scanner.models import Budgets, Scope
from tests.support.certs import default_leaf, server_context, trusted_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import PUBLIC, FakeResolver, loopback_policy

StartServer = Callable[..., FixtureServer]
SCOPE = Scope(("example.com", "www.example.com"))
HERE = normalize_url("https://example.com/start")


# ------------------------------------------------------------------ decision unit


def test_a_same_host_redirect_is_followed() -> None:
    decision = evaluate_redirect(HERE, 301, "/next", SCOPE, {HERE.url})

    assert decision.follow is True
    assert decision.reason == "same_host"
    assert decision.url is not None and decision.url.url == "https://example.com/next"


def test_a_relative_location_is_resolved_against_the_current_url() -> None:
    here = normalize_url("https://example.com/a/b")
    decision = evaluate_redirect(here, 302, "../c", SCOPE, {here.url})

    assert decision.url is not None and decision.url.url == "https://example.com/c"


def test_a_cross_host_redirect_to_a_listed_hostname_is_followed() -> None:
    decision = evaluate_redirect(HERE, 302, "https://www.example.com/", SCOPE, {HERE.url})

    assert decision.follow is True
    assert decision.reason == "cross_host_in_scope"


def test_a_cross_host_redirect_to_an_unlisted_hostname_is_refused() -> None:
    decision = evaluate_redirect(HERE, 302, "https://evil.example/", SCOPE, {HERE.url})

    assert decision.follow is False
    assert decision.reason == "cross_host_out_of_scope"
    assert decision.url is None


def test_a_same_organization_is_never_a_reason_to_follow() -> None:
    """Membership in the scope list is the only reason; look-alike names do not count."""
    for host in ("example.com.evil.example", "notexample.com", "www.example.com.evil.example"):
        decision = evaluate_redirect(HERE, 302, f"https://{host}/", SCOPE, {HERE.url})
        assert decision.follow is False
        assert decision.reason == "cross_host_out_of_scope"


def test_an_https_to_http_downgrade_is_refused() -> None:
    decision = evaluate_redirect(HERE, 301, "http://example.com/", SCOPE, {HERE.url})

    assert decision.follow is False
    assert decision.reason == "https_downgrade"


def test_an_http_to_https_upgrade_is_followed() -> None:
    here = normalize_url("http://example.com/")
    decision = evaluate_redirect(here, 301, "https://example.com/", SCOPE, {here.url})

    assert decision.follow is True


def test_an_http_to_http_redirect_is_followed() -> None:
    here = normalize_url("http://example.com/")
    decision = evaluate_redirect(here, 301, "http://example.com/a", SCOPE, {here.url})

    assert decision.follow is True


@pytest.mark.parametrize("port", [8443, 8080, 4443, 81])
def test_a_non_default_port_is_refused(port: int) -> None:
    decision = evaluate_redirect(HERE, 302, f"https://example.com:{port}/", SCOPE, {HERE.url})

    assert decision.follow is False
    assert decision.reason == "port_not_allowed"


def test_a_default_port_written_out_is_followed() -> None:
    decision = evaluate_redirect(HERE, 302, "https://example.com:443/next", SCOPE, {HERE.url})

    assert decision.follow is True
    assert decision.url is not None and decision.url.url == "https://example.com/next"


def test_a_non_http_scheme_is_refused() -> None:
    for location in ("ftp://example.com/x", "file:///etc/passwd", "gopher://example.com/"):
        decision = evaluate_redirect(HERE, 302, location, SCOPE, {HERE.url})
        assert decision.follow is False
        assert decision.reason == "unsupported_scheme"


def test_an_ip_literal_target_is_refused() -> None:
    for location in ("https://127.0.0.1/", "https://169.254.169.254/latest/meta-data/"):
        decision = evaluate_redirect(HERE, 302, location, SCOPE, {HERE.url})
        assert decision.follow is False
        assert decision.reason in {"ip_literal", "invalid_hostname"}


def test_credentials_in_a_location_are_refused() -> None:
    decision = evaluate_redirect(HERE, 302, "https://user:pass@www.example.com/", SCOPE, {HERE.url})

    assert decision.follow is False
    assert decision.reason == "credentials_in_url"


def test_a_loop_is_not_followed() -> None:
    decision = evaluate_redirect(HERE, 302, "/start", SCOPE, {HERE.url, "https://example.com/next"})

    assert decision.follow is False
    assert decision.reason == "redirect_loop"


@pytest.mark.parametrize("location", [None, "", "   "])
def test_a_missing_location_is_not_followed(location: str | None) -> None:
    decision = evaluate_redirect(HERE, 302, location, SCOPE, {HERE.url})

    assert decision.follow is False
    assert decision.reason == "missing_location"


@pytest.mark.parametrize("location", ["/a\nb", "/a b", "/a\x00b", "/a\r\nX-Injected: 1", "/x" + "y" * 9000])
def test_a_malformed_location_is_not_followed(location: str) -> None:
    decision = evaluate_redirect(HERE, 302, location, SCOPE, {HERE.url})

    assert decision.follow is False
    assert decision.reason == "malformed_location"


def test_a_secret_in_a_refused_location_is_not_returned() -> None:
    decision = evaluate_redirect(HERE, 302, "https://admin:hunter2@evil.example/", SCOPE, {HERE.url})

    assert decision.follow is False
    assert "hunter2" not in str(decision)


def test_every_redirect_status_is_recognised() -> None:
    assert frozenset({301, 302, 303, 307, 308}) == REDIRECT_STATUSES


# ------------------------------------------------------------- guarded client, end to end


def _client(
    server: FixtureServer | None,
    *,
    addresses: dict[str, list[str]] | None = None,
    budgets: Budgets | None = None,
) -> tuple[SafeHttpClient, list[tuple[str, int]]]:
    connected: list[tuple[str, int]] = []

    def spy(address: str, port: int, timeout: float | None) -> socket.socket:
        connected.append((address, port))
        if server is None:
            raise AssertionError("nothing may be connected to")
        return server.connect(address, port, timeout)

    client = SafeHttpClient(
        resolver=FakeResolver(addresses=addresses or {"example.com": PUBLIC, "www.example.com": PUBLIC}),
        policy=loopback_policy(),
        budgets=budgets or Budgets(),
        connect=spy,
        ssl_context=trusted_context(),
    )
    return client, connected


def _tls_server(start_server: StartServer) -> FixtureServer:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.fallback(Reply.html("<h1>arrived</h1>"))
    return server


def test_a_same_host_redirect_is_followed_and_recorded(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("/next"))
    client, _ = _client(server)

    response = client.fetch("https://example.com/start", scope=SCOPE)

    assert response.status_code == 200
    assert response.final_url == "https://example.com/next"
    assert [(hop.status_code, hop.from_url) for hop in response.hops] == [(301, "https://example.com/start")]
    assert [request.target for request in server.requests] == ["/start", "/next"]


def test_a_redirect_to_a_listed_hostname_is_followed_with_the_new_host_header(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("https://www.example.com/landing"))
    client, connected = _client(server)

    response = client.fetch("https://example.com/start", scope=SCOPE)

    assert response.final_url == "https://www.example.com/landing"
    assert [request.host for request in server.requests] == ["example.com", "www.example.com"]
    assert [request.sni for request in server.requests] == ["example.com", "www.example.com"]
    assert len(connected) == 2


def test_a_redirect_to_an_unlisted_hostname_is_not_requested(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("https://evil.example/steal"))
    client, connected = _client(server, addresses={"example.com": PUBLIC})

    response = client.fetch("https://example.com/start", scope=SCOPE)

    assert response.status_code == 301  # the redirect itself is returned as evidence, not followed
    assert response.hops[-1].followed is False
    assert response.hops[-1].reason == "cross_host_out_of_scope"
    assert [request.target for request in server.requests] == ["/start"]
    assert len(connected) == 1


def test_a_redirect_to_a_private_address_is_not_requested(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("https://www.example.com/internal"))
    client, connected = _client(server, addresses={"example.com": PUBLIC, "www.example.com": ["10.0.0.5"]})

    with pytest.raises(EgressDenied) as raised:
        client.fetch("https://example.com/start", scope=SCOPE)
    assert raised.value.reason == "denied_address_range"
    assert [request.target for request in server.requests] == ["/start"]
    assert len(connected) == 1


def test_a_redirect_to_a_metadata_address_is_not_requested(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("https://www.example.com/latest/meta-data/"))
    client, connected = _client(server, addresses={"example.com": PUBLIC, "www.example.com": ["169.254.169.254"]})

    with pytest.raises(EgressDenied):
        client.fetch("https://example.com/start", scope=SCOPE)
    assert len(connected) == 1


def test_a_redirect_to_a_non_default_port_is_not_requested(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("https://example.com:8443/admin"))
    client, connected = _client(server)

    response = client.fetch("https://example.com/start", scope=SCOPE)

    assert response.hops[-1].followed is False
    assert response.hops[-1].reason == "port_not_allowed"
    assert [request.target for request in server.requests] == ["/start"]
    assert len(connected) == 1


def test_an_https_to_http_downgrade_is_not_requested(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("http://example.com/plain"))
    client, connected = _client(server)

    response = client.fetch("https://example.com/start", scope=SCOPE)

    assert response.hops[-1].followed is False
    assert response.hops[-1].reason == "https_downgrade"
    assert [request.target for request in server.requests] == ["/start"]
    assert len(connected) == 1


def test_a_redirect_loop_stops(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/a", Reply.redirect("/b", status=302))
    server.route("/b", Reply.redirect("/a", status=302))
    client, _ = _client(server)

    response = client.fetch("https://example.com/a", scope=SCOPE)

    assert response.hops[-1].followed is False
    assert response.hops[-1].reason == "redirect_loop"
    assert [request.target for request in server.requests] == ["/a", "/b"]


def test_redirects_can_be_disabled(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("/next"))
    client, _ = _client(server)

    response = client.fetch("https://example.com/start", scope=SCOPE, follow_redirects=False)

    assert response.status_code == 301
    assert response.header("location") == "/next"
    assert [request.target for request in server.requests] == ["/start"]


def test_the_redirect_cap_is_configurable(start_server: StartServer) -> None:
    server = _tls_server(start_server)
    server.route("/start", Reply.redirect("/a"))
    server.route("/a", Reply.redirect("/b"))
    client, _ = _client(server, budgets=Budgets(max_redirects=1))

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/start", scope=SCOPE)
    assert raised.value.reason == "too_many_redirects"
    assert [request.target for request in server.requests] == ["/start", "/a"]
