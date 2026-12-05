"""The HTTPS group: TLS-001, HTTP-001, HTTP-002.

Each rule is exercised once where it fires and once where it stays silent.
The group's other job is also tested here: deciding whether the HTTPS-dependent
groups may run, and saying why they may not.
"""

from __future__ import annotations

from collections.abc import Callable

from app.scanner.checks import https
from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.models import Budgets, Scope
from tests.support.certs import default_leaf, server_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import (
    assert_fires,
    assert_silent,
    covers,
    dual_connect,
    make_context,
    not_assessed_rules,
    refusing_connect,
    resolver_for,
    rule_ids,
    secure_headers,
)

StartServer = Callable[..., FixtureServer]
HOST = "example.com"


def _tls(start_server: StartServer) -> FixtureServer:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/", Reply.html("<h1>home</h1>", **secure_headers()))
    return server


def _run(
    tls: FixtureServer,
    plain: FixtureServer | None = None,
    **kwargs: object,
) -> tuple[GroupResult, CheckContext]:
    ctx = make_context(HOST, tls, resolver_for(HOST), connect=dual_connect(tls, plain), **kwargs)  # type: ignore[arg-type]
    return https.run(ctx), ctx


# ------------------------------------------------------------------- TLS-001


@covers("TLS-001", "fires")
def test_tls_001_fires_when_port_443_refuses_the_connection(start_server: StartServer) -> None:
    server = _tls(start_server)
    ctx = make_context(HOST, server, resolver_for(HOST), connect=refusing_connect("connection_refused"))

    result = https.run(ctx)

    finding = assert_fires(result, "TLS-001")
    assert finding.evidence["reason"] == "connection_refused"
    assert finding.evidence["port"] == 443
    assert finding.evidence["suppressed"] == ["HTTP-001"]
    assert ctx.https_available is False
    assert rule_ids(result) == {"TLS-001"}  # nothing else is claimed without evidence


@covers("TLS-001", "fires")
def test_tls_001_fires_when_the_handshake_times_out(start_server: StartServer) -> None:
    server = _tls(start_server)
    ctx = make_context(HOST, server, resolver_for(HOST), connect=refusing_connect("timeout"))

    result = https.run(ctx)

    assert assert_fires(result, "TLS-001").evidence["reason"] == "timeout"
    assert ctx.https_available is False


@covers("TLS-001", "fires")
def test_tls_001_fires_when_port_443_answers_in_clear_text(start_server: StartServer) -> None:
    plain = start_server()
    plain.route("/", Reply.html("not tls"))
    ctx = make_context(HOST, plain, resolver_for(HOST), connect=plain.connect)

    result = https.run(ctx)

    assert_fires(result, "TLS-001")
    assert ctx.https_available is False
    assert ctx.landing is None
    assert plain.requests == []  # nothing was sent to a server that is not speaking TLS


@covers("TLS-001", "silent")
def test_tls_001_is_silent_when_https_works(start_server: StartServer) -> None:
    result, ctx = _run(_tls(start_server))

    assert_silent(result, "TLS-001")
    assert ctx.https_available is True
    assert ctx.landing_usable is True
    assert ctx.landing is not None and ctx.landing.status_code == 200
    assert ctx.landing_reason is None


# ------------------------------------------------------------------ HTTP-001


@covers("HTTP-001", "fires")
def test_http_001_fires_when_port_80_serves_content(start_server: StartServer) -> None:
    tls = _tls(start_server)
    plain = start_server()
    plain.route("/", Reply.html("<h1>clear text</h1>"))

    result, _ = _run(tls, plain)

    finding = assert_fires(result, "HTTP-001")
    assert finding.evidence["status_code"] == 200
    assert finding.evidence["content_type"] == "text/html"
    assert [request.target for request in plain.requests] == ["/"]  # exactly one request, no following


@covers("HTTP-001", "fires")
def test_http_001_fires_when_port_80_redirects_to_another_clear_text_url(start_server: StartServer) -> None:
    tls = _tls(start_server)
    plain = start_server()
    plain.route("/", Reply.redirect("http://example.com/other"))

    result, _ = _run(tls, plain)

    finding = assert_fires(result, "HTTP-001")
    assert finding.evidence["reason"] == "redirects_to_clear_text"
    assert len(plain.requests) == 1


@covers("HTTP-001", "fires")
def test_http_001_fires_when_port_80_redirects_to_itself(start_server: StartServer) -> None:
    tls = _tls(start_server)
    plain = start_server()
    plain.route("/", Reply.redirect("http://example.com/"))

    result, _ = _run(tls, plain)

    assert assert_fires(result, "HTTP-001").evidence["reason"] == "redirect_loop"


@covers("HTTP-001", "silent")
def test_http_001_is_silent_when_port_80_redirects_to_https(start_server: StartServer) -> None:
    tls = _tls(start_server)
    plain = start_server()
    plain.route("/", Reply.redirect("https://example.com/"))

    result, _ = _run(tls, plain)

    assert_silent(result, "HTTP-001")
    assert [observation.kind for observation in result.observations] == ["port_80_redirects_to_https"]
    assert len(plain.requests) == 1


@covers("HTTP-001", "silent")
def test_http_001_is_silent_when_nothing_listens_on_port_80(start_server: StartServer) -> None:
    result, _ = _run(_tls(start_server), None)

    assert_silent(result, "HTTP-001")
    assert [observation.kind for observation in result.observations] == ["port_80_not_listening"]
    assert not_assessed_rules(result) == {}


def test_http_001_is_not_assessed_when_port_80_redirects_out_of_scope(start_server: StartServer) -> None:
    tls = _tls(start_server)
    plain = start_server()
    plain.route("/", Reply.redirect("https://other.example/"))

    result, _ = _run(tls, plain)

    assert_silent(result, "HTTP-001")
    assert not_assessed_rules(result) == {"HTTP-001": "port_80_redirect_cross_host_out_of_scope"}
    assert len(plain.requests) == 1


def test_http_001_is_not_assessed_when_port_80_redirects_to_a_non_default_port(start_server: StartServer) -> None:
    tls = _tls(start_server)
    plain = start_server()
    plain.route("/", Reply.redirect("https://example.com:8443/"))

    result, _ = _run(tls, plain)

    assert not_assessed_rules(result) == {"HTTP-001": "port_80_redirect_port_not_allowed"}


def test_http_001_is_not_assessed_when_port_80_times_out(start_server: StartServer) -> None:
    tls = _tls(start_server)
    # A server that accepts the connection and answers too late.
    slow = start_server()
    slow.route("/", Reply(delay=1.0, body=b"late"))
    ctx = make_context(
        HOST,
        tls,
        resolver_for(HOST),
        connect=dual_connect(tls, slow),
        budgets=Budgets(read_timeout=0.2),
    )

    result = https.run(ctx)

    assert not_assessed_rules(result) == {"HTTP-001": "port_80_timeout"}


def test_http_001_is_suppressed_when_https_is_unavailable(start_server: StartServer) -> None:
    """TLS-001 already states the root problem; the port 80 request is not even made."""
    plain = start_server()
    plain.route("/", Reply.html("clear text"))
    ctx = make_context(HOST, plain, resolver_for(HOST), connect=dual_connect(plain, plain))

    result = https.run(ctx)

    assert rule_ids(result) == {"TLS-001"}
    assert plain.requests == []


# ------------------------------------------------------------------ HTTP-002


@covers("HTTP-002", "fires")
def test_http_002_fires_when_the_https_landing_page_redirects_to_http(start_server: StartServer) -> None:
    tls = _tls(start_server)
    tls.route("/", Reply.redirect("http://example.com/plain"))

    result, ctx = _run(tls)

    finding = assert_fires(result, "HTTP-002")
    assert finding.evidence["from_url"] == "https://example.com/"
    assert finding.evidence["resolved_url"] == "http://example.com/plain"
    assert finding.evidence["status_code"] == 301
    assert ctx.landing_usable is False
    assert ctx.landing_reason == "https_downgrade_redirect"
    assert [request.target for request in tls.requests] == ["/"]  # the clear-text hop was not requested


@covers("HTTP-002", "fires")
def test_http_002_fires_after_a_same_host_https_redirect_that_downgrades(start_server: StartServer) -> None:
    tls = _tls(start_server)
    tls.route("/", Reply.redirect("/secure"))
    tls.route("/secure", Reply.redirect("http://example.com/plain", status=302))

    result, ctx = _run(tls)

    assert_fires(result, "HTTP-002")
    assert ctx.landing_usable is False
    assert [request.target for request in tls.requests] == ["/", "/secure"]


@covers("HTTP-002", "silent")
def test_http_002_is_silent_for_a_same_host_https_redirect(start_server: StartServer) -> None:
    tls = _tls(start_server)
    tls.route("/", Reply.redirect("/secure"))
    tls.route("/secure", Reply.html("<h1>secure</h1>", **secure_headers()))

    result, ctx = _run(tls)

    assert_silent(result, "HTTP-002")
    assert ctx.landing_usable is True
    assert ctx.landing is not None and ctx.landing.final_url == "https://example.com/secure"


@covers("HTTP-002", "silent")
def test_http_002_is_silent_for_a_cross_host_redirect_to_a_listed_hostname(start_server: StartServer) -> None:
    tls = _tls(start_server)
    tls.route("/", Reply.redirect("https://www.example.com/"))
    tls.route("/", Reply.html("<h1>www</h1>", **secure_headers()), host="www.example.com")
    ctx = make_context(
        HOST,
        tls,
        resolver_for(HOST, "www.example.com"),
        scope=Scope((HOST, "www.example.com")),
        connect=tls.connect,
    )

    result = https.run(ctx)

    assert_silent(result, "HTTP-002")
    assert ctx.landing_usable is False
    assert ctx.landing_reason == "landing_redirected_to_other_host"
    assert [request.host for request in tls.requests] == [HOST, "www.example.com"]


def test_a_redirect_to_an_unlisted_hostname_is_recorded_and_not_followed(start_server: StartServer) -> None:
    tls = _tls(start_server)
    tls.route("/", Reply.redirect("https://evil.example/"))

    result, ctx = _run(tls)

    assert_silent(result, "HTTP-002")
    assert ctx.landing_usable is False
    assert ctx.landing_reason == "redirect_not_followed:cross_host_out_of_scope"
    assert [request.host for request in tls.requests] == [HOST]
    hop = next(observation for observation in result.observations if observation.kind == "redirect_hop")
    assert hop.detail["followed"] is False
    assert hop.detail["reason"] == "cross_host_out_of_scope"


def test_a_landing_page_that_cannot_be_fetched_produces_no_finding(start_server: StartServer) -> None:
    tls = _tls(start_server)
    tls.route("/", Reply(headers=(("X-Big", "a" * 70_000),), body=b"ok"))

    result, ctx = _run(tls)

    assert rule_ids(result) == set()
    assert ctx.landing_usable is False
    assert ctx.landing_reason == "https_fetch_failed:response_headers_too_large"
    failed = next(observation for observation in result.observations if observation.kind == "landing_fetch_failed")
    assert failed.detail["reason"] == "response_headers_too_large"


def test_the_group_uses_two_of_the_four_fetch_chains_of_a_hostname(start_server: StartServer) -> None:
    tls = _tls(start_server)
    plain = start_server()
    plain.route("/", Reply.redirect("https://example.com/"))

    _, ctx = _run(tls, plain)

    assert ctx.client.request_count == 2
