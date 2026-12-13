"""TLS hostname validation on the guarded connection (plan Section 5.8, gate "Scanner security").

The connection that carries an assessment's HTTP requests must verify the
certificate chain and the hostname against the asset's hostname, with that
hostname as SNI, although the socket goes to a pinned address. Every case here
drives `SafeHttpClient` against a local fixture server that presents a generated
certificate, through a client context that trusts only the test authority.
Nothing reaches the network.

The TLS probe's own handshakes are a separate context with verification
disabled, by design: they read a certificate in order to describe it, never to
trust it (`test_tls_probe.py`). This module is about the guarded fetch.
"""

from __future__ import annotations

import datetime as dt
import ssl
from collections.abc import Callable, Sequence

import pytest

from app.scanner.egress.client import SafeHttpClient
from app.scanner.errors import FetchError
from app.scanner.models import Scope
from tests.support.certs import (
    CertificateAuthority,
    self_signed_leaf,
    server_context,
    shared_ca,
    trusted_context,
)
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import PUBLIC, FakeResolver, loopback_policy

StartServer = Callable[..., FixtureServer]

HOST = "example.com"

# The X509_V_ERR_* codes Python's ssl module reports on the verification error.
X509_V_ERR_CERT_HAS_EXPIRED = 10
X509_V_ERR_SELF_SIGNED_CERT = 18
X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY = 20
X509_V_ERR_HOSTNAME_MISMATCH = 62


def _client(server: FixtureServer, *hosts: str, ca: CertificateAuthority | None = None) -> SafeHttpClient:
    """The guarded client for `hosts`, pinned to a public address that the fixture answers."""
    return SafeHttpClient(
        resolver=FakeResolver(addresses=dict.fromkeys(hosts or (HOST,), PUBLIC)),
        policy=loopback_policy(),
        connect=server.connect,
        ssl_context=trusted_context(ca),
    )


def _verification_error(error: BaseException) -> ssl.SSLCertVerificationError:
    """The certificate verification error behind a `FetchError`, through the exception chain."""
    current: BaseException | None = error
    while current is not None:
        if isinstance(current, ssl.SSLCertVerificationError):
            return current
        current = current.__cause__
    raise AssertionError(f"no certificate verification error behind {error!r}")


def _assert_refused(client: SafeHttpClient, server: FixtureServer, hostname: str, *, code: int) -> None:
    """The fetch of `hostname` fails on certificate verification, and no request is sent."""
    with pytest.raises(FetchError) as raised:
        client.fetch(f"https://{hostname}/", scope=Scope((hostname,)))
    assert raised.value.reason == "tls_verification_failed"
    error = _verification_error(raised.value)
    assert error.verify_code == code, error.verify_message
    assert server.handshakes[-1] == hostname  # the server saw the attempt, with the hostname as SNI
    assert hostname not in [request.host for request in server.requests]


def test_a_valid_certificate_for_the_hostname_is_accepted(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([shared_ca().issue(HOST)]))
    server.route("/", Reply.html("<h1>hello</h1>"))
    client = _client(server)

    response = client.fetch(f"https://{HOST}/", scope=Scope((HOST,)))

    assert response.status_code == 200
    assert response.body == b"<h1>hello</h1>"
    assert response.peer_ip == PUBLIC[0]  # the socket went to the pinned address
    assert server.handshakes == [HOST]  # while the handshake carried the hostname
    assert server.requests[0].sni == HOST
    assert server.requests[0].host == HOST


def test_a_certificate_for_another_name_is_a_hostname_mismatch(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([shared_ca().issue("other.example")]))
    server.route("/", Reply.html("ok"))
    client = _client(server)

    _assert_refused(client, server, HOST, code=X509_V_ERR_HOSTNAME_MISMATCH)
    assert server.requests == []


def test_an_expired_certificate_is_refused(start_server: StartServer) -> None:
    now = dt.datetime.now(dt.UTC)
    expired = shared_ca().issue(HOST, not_before=now - dt.timedelta(days=2), not_after=now - dt.timedelta(days=1))
    server = start_server(ssl_context=server_context([expired]))
    server.route("/", Reply.html("ok"))
    client = _client(server)

    _assert_refused(client, server, HOST, code=X509_V_ERR_CERT_HAS_EXPIRED)
    assert server.requests == []


def test_a_self_signed_certificate_is_refused(start_server: StartServer) -> None:
    """The name is right and the dates are valid; the chain is not trusted."""
    server = start_server(ssl_context=server_context([self_signed_leaf(HOST)]))
    server.route("/", Reply.html("ok"))
    client = _client(server)

    _assert_refused(client, server, HOST, code=X509_V_ERR_SELF_SIGNED_CERT)
    assert server.requests == []


def test_a_certificate_from_an_unknown_authority_is_refused(start_server: StartServer) -> None:
    other_authority = CertificateAuthority("CyberShield Other Root")
    server = start_server(ssl_context=server_context([other_authority.issue(HOST)]))
    server.route("/", Reply.html("ok"))
    client = _client(server)  # trusts the shared test authority, not the other one

    _assert_refused(client, server, HOST, code=X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY)
    assert server.requests == []


def test_an_ip_only_subject_alternative_name_does_not_match_a_hostname(start_server: StartServer) -> None:
    """The certificate is valid for the pinned address; the target is a hostname."""
    server = start_server(ssl_context=server_context([shared_ca().issue_ip_only(PUBLIC[0])]))
    server.route("/", Reply.html("ok"))
    client = _client(server)

    _assert_refused(client, server, HOST, code=X509_V_ERR_HOSTNAME_MISMATCH)
    assert server.requests == []


def test_a_wildcard_matches_one_label_only(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([shared_ca().issue("*.example.com")]))
    server.route("/", Reply.html("ok"))
    hosts = ("www.example.com", HOST, "a.b.example.com")
    client = _client(server, *hosts)

    assert client.fetch("https://www.example.com/", scope=Scope(("www.example.com",))).status_code == 200
    # Neither the apex nor a deeper name is covered by one wildcard label.
    _assert_refused(client, server, HOST, code=X509_V_ERR_HOSTNAME_MISMATCH)
    _assert_refused(client, server, "a.b.example.com", code=X509_V_ERR_HOSTNAME_MISMATCH)
    assert [request.host for request in server.requests] == ["www.example.com"]


def test_the_server_observes_the_hostname_as_sni_on_every_handshake(start_server: StartServer) -> None:
    """The name verified, and the name the server sees, are the URL's hostname, not the pinned address."""
    server = start_server(ssl_context=server_context([shared_ca().issue(HOST, "www.example.com")]))
    server.route("/", Reply.html("ok"))
    hosts: Sequence[str] = (HOST, "www.example.com")
    client = _client(server, *hosts)

    for hostname in hosts:
        response = client.fetch(f"https://{hostname}/", scope=Scope((hostname,)))
        assert response.peer_ip == PUBLIC[0]
        assert response.final_url == f"https://{hostname}/"

    assert server.handshakes == [HOST, "www.example.com"]
    assert [request.sni for request in server.requests] == [HOST, "www.example.com"]
    assert [request.host for request in server.requests] == [HOST, "www.example.com"]
