"""Response limits: body caps, decompression caps, header caps, redirect caps, and timeouts."""

from __future__ import annotations

import gzip
import socket
import ssl
import time
import zlib
from collections.abc import Callable

import pytest

from app.scanner.egress.client import SafeHttpClient, decode_body
from app.scanner.errors import FetchError
from app.scanner.models import Budgets, Scope
from tests.support.certs import default_leaf, server_context, trusted_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import PUBLIC, FakeResolver, loopback_policy

StartServer = Callable[..., FixtureServer]
SCOPE = Scope(("example.com",))


def _client(
    server: FixtureServer | None,
    *,
    budgets: Budgets | None = None,
    connect: Callable[[str, int, float | None], socket.socket] | None = None,
) -> tuple[SafeHttpClient, list[tuple[str, int]]]:
    connected: list[tuple[str, int]] = []

    def spy(address: str, port: int, timeout: float | None) -> socket.socket:
        connected.append((address, port))
        if server is None:
            raise AssertionError("nothing may be connected to")
        return server.connect(address, port, timeout)

    client = SafeHttpClient(
        resolver=FakeResolver(addresses={"example.com": PUBLIC}),
        policy=loopback_policy(),
        budgets=budgets or Budgets(),
        connect=connect or spy,
        ssl_context=trusted_context(),
    )
    return client, connected


def _tls(start_server: StartServer) -> FixtureServer:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.fallback(Reply.html("<h1>ok</h1>"))
    return server


# ----------------------------------------------------------------------- body caps


def test_a_body_at_the_cap_is_kept_whole(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("Content-Type", "text/plain"),), body=b"x" * 1000))
    client, _ = _client(server, budgets=Budgets(max_body_bytes=1000))

    response = client.fetch("https://example.com/", scope=SCOPE)

    assert response.body == b"x" * 1000
    assert response.body_truncated is False


def test_a_body_over_the_cap_is_truncated(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("Content-Type", "text/plain"),), body=b"x" * 1001))
    client, _ = _client(server, budgets=Budgets(max_body_bytes=1000))

    response = client.fetch("https://example.com/", scope=SCOPE)

    assert response.body == b"x" * 1000
    assert response.body_truncated is True


def test_the_default_cap_is_256_kib(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("Content-Type", "text/plain"),), body=b"x" * (256 * 1024 + 1)))
    client, _ = _client(server)

    response = client.fetch("https://example.com/", scope=SCOPE)

    assert len(response.body) == 256 * 1024
    assert response.body_truncated is True


def test_a_chunked_body_is_capped(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("Content-Type", "text/plain"),), body=b"abcdefghij" * 500, chunked=True))
    client, _ = _client(server, budgets=Budgets(max_body_bytes=1000))

    response = client.fetch("https://example.com/", scope=SCOPE)

    assert len(response.body) == 1000
    assert response.body_truncated is True


def test_a_body_without_a_content_length_is_capped(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("Content-Type", "text/plain"),), body=b"y" * 5000, content_length=False))
    client, _ = _client(server, budgets=Budgets(max_body_bytes=1000))

    response = client.fetch("https://example.com/", scope=SCOPE)

    assert len(response.body) == 1000
    assert response.body_truncated is True


def test_a_gzip_body_is_decoded_and_capped_after_decompression(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route(
        "/",
        Reply(
            headers=(("Content-Type", "text/plain"), ("Content-Encoding", "gzip")),
            body=gzip.compress(b"z" * 2_000_000),
        ),
    )
    client, _ = _client(server, budgets=Budgets(max_body_bytes=100_000, max_decompressed_bytes=1000))

    response = client.fetch("https://example.com/", scope=SCOPE)

    assert response.body == b"z" * 1000
    assert response.body_truncated is True
    assert response.body_decoded is True


def test_a_small_gzip_body_is_decoded_whole(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("Content-Encoding", "gzip"),), body=gzip.compress(b"hello")))
    client, _ = _client(server)

    assert client.fetch("https://example.com/", scope=SCOPE).body == b"hello"


def test_an_encoding_the_scanner_does_not_decode_leaves_the_body_unavailable(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("Content-Encoding", "br"),), body=b"\x00\x01\x02"))
    client, _ = _client(server)

    response = client.fetch("https://example.com/", scope=SCOPE)

    assert response.body == b""
    assert response.body_decoded is False
    assert response.body_truncated is False


# -------------------------------------------------------------------- header caps


def test_a_header_block_over_the_cap_is_refused(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("X-Big", "a" * 70_000),), body=b"ok"))
    client, _ = _client(server)

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "response_headers_too_large"


def test_a_header_block_under_the_cap_is_accepted(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("X-Big", "a" * 60_000),), body=b"ok"))
    client, _ = _client(server)

    assert client.fetch("https://example.com/", scope=SCOPE).status_code == 200


def test_the_header_cap_is_configurable(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(headers=(("X-Big", "a" * 2000),), body=b"ok"))
    client, _ = _client(server, budgets=Budgets(max_response_header_bytes=1024))

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "response_headers_too_large"


# ------------------------------------------------------------------ redirect caps


def test_five_redirects_are_followed(start_server: StartServer) -> None:
    server = _tls(start_server)
    for index in range(5):
        server.route(f"/hop{index}", Reply.redirect(f"/hop{index + 1}"))
    server.route("/hop5", Reply.html("arrived"))
    client, _ = _client(server)

    response = client.fetch("https://example.com/hop0", scope=SCOPE)

    assert response.status_code == 200
    assert response.final_url == "https://example.com/hop5"
    assert len(response.hops) == 5
    assert client.request_count == 6


def test_a_sixth_redirect_is_refused(start_server: StartServer) -> None:
    server = _tls(start_server)
    for index in range(6):
        server.route(f"/hop{index}", Reply.redirect(f"/hop{index + 1}"))
    server.route("/hop6", Reply.html("arrived"))
    client, _ = _client(server)

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/hop0", scope=SCOPE)
    assert raised.value.reason == "too_many_redirects"
    assert client.request_count == 6  # the initial request and five hops


# ------------------------------------------------------------------------ timeouts


def test_a_response_that_never_arrives_hits_the_fetch_deadline(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(delay=1.0, body=b"late"))
    client, _ = _client(server, budgets=Budgets(fetch_deadline=0.2))

    started = time.monotonic()
    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "timeout"
    assert time.monotonic() - started < 1.0


def test_a_slow_body_hits_the_read_timeout(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(body=b"late", body_delay=1.0))
    client, _ = _client(server, budgets=Budgets(read_timeout=0.2))

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "timeout"


def test_a_slow_connection_hits_the_connect_timeout() -> None:
    def slow(address: str, port: int, timeout: float | None) -> socket.socket:
        time.sleep(timeout or 0)
        raise TimeoutError("timed out")

    client, _ = _client(None, budgets=Budgets(connect_timeout=0.2), connect=slow)

    started = time.monotonic()
    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "timeout"
    assert time.monotonic() - started >= 0.2  # the configured connect timeout was passed to the transport


def test_an_expired_deadline_stops_the_fetch_before_connecting() -> None:
    client, connected = _client(None)

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE, deadline=time.monotonic() - 1)
    assert raised.value.reason == "timeout"
    assert connected == []


def test_a_body_that_arrives_after_the_fetch_deadline_is_abandoned(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(body=b"late", body_delay=1.0))
    client, _ = _client(server, budgets=Budgets(fetch_deadline=0.2))

    started = time.monotonic()
    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "timeout"
    assert time.monotonic() - started < 1.0


def test_a_transport_tls_error_is_reported_as_such() -> None:
    def broken(address: str, port: int, timeout: float | None) -> socket.socket:
        raise ssl.SSLError("the TLS layer failed before a handshake")

    client, _ = _client(None, connect=broken)

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "tls_error"


def test_a_refused_connection_is_reported_as_such() -> None:
    def refuse(address: str, port: int, timeout: float | None) -> socket.socket:
        raise ConnectionRefusedError("nothing listens here")

    client, _ = _client(None, connect=refuse)

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "connection_refused"


def test_a_response_that_is_not_http_is_a_protocol_error(start_server: StartServer) -> None:
    server = _tls(start_server)
    server.route("/", Reply(raw=b"HTTP/1.1 200 OK\r\nContent-Length: not-a-number\r\n\r\n"))
    client, _ = _client(server)

    with pytest.raises(FetchError) as raised:
        client.fetch("https://example.com/", scope=SCOPE)
    assert raised.value.reason == "protocol_error"


# -------------------------------------------------------------------- decode_body


def test_decode_body_returns_an_unencoded_body_unchanged() -> None:
    assert decode_body(b"plain", None, 100) == (b"plain", False, True)
    assert decode_body(b"plain", "", 100) == (b"plain", False, True)
    assert decode_body(b"plain", "identity", 100) == (b"plain", False, True)


def test_decode_body_handles_gzip_and_both_deflate_forms() -> None:
    assert decode_body(gzip.compress(b"hello"), "gzip", 100) == (b"hello", False, True)
    assert decode_body(gzip.compress(b"hello"), "x-gzip", 100) == (b"hello", False, True)
    assert decode_body(zlib.compress(b"hello"), "deflate", 100) == (b"hello", False, True)
    raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    assert decode_body(raw.compress(b"hello") + raw.flush(), "deflate", 100) == (b"hello", False, True)


def test_decode_body_caps_the_decoded_size() -> None:
    body, truncated, decoded = decode_body(gzip.compress(b"x" * 10_000), "gzip", 500)
    assert (body, truncated, decoded) == (b"x" * 500, True, True)


def test_decode_body_reports_an_encoding_or_a_stream_it_cannot_decode() -> None:
    assert decode_body(b"whatever", "br", 100) == (b"", False, False)
    assert decode_body(b"not gzip", "gzip", 100) == (b"", False, False)
