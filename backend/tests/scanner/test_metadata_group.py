"""The metadata group: technology hints, and never a finding.

Server software, frameworks, CDN hints, generators, libraries, and documented
third-party cookies are informational components. The tests check what is
detected, that nothing becomes a vulnerability claim, and that the evidence is
bounded.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from app.scanner.checks import metadata
from app.scanner.checks.base import GroupResult
from tests.support.certs import default_leaf, server_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import (
    context_with_landing,
    make_context,
    resolver_for,
    rule_ids,
    secure_headers,
)

StartServer = Callable[..., FixtureServer]
HOST = "example.com"


def _run(start_server: StartServer, body: str = "<html><body></body></html>", **headers: str | None) -> GroupResult:
    """The landing page with the secure headers, plus `headers`. A `None` value removes a header."""
    # The `Server` header is a component, so it is left out unless a test asks for one.
    values = {name: value for name, value in secure_headers().items() if name not in headers and name != "Server"}
    values.update({name: value for name, value in headers.items() if value is not None})
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = context_with_landing(HOST, server, resolver_for(HOST), Reply.html(body, **values))
    return metadata.run(ctx)


def _components(result: GroupResult) -> dict[tuple[str, str], tuple[str | None, str]]:
    return {(item.category, item.name): (item.version, item.detection_source) for item in result.components}


def test_the_server_header_is_a_component_not_a_finding(start_server: StartServer) -> None:
    result = _run(start_server, Server="nginx/1.25.3")

    assert rule_ids(result) == set()
    assert _components(result)[("web_server", "nginx")] == ("1.25.3", "server_header")
    evidence = next(item.evidence for item in result.components)
    assert evidence == {"value": "nginx/1.25.3"}


def test_a_cloudflare_server_header_is_also_a_cdn_hint(start_server: StartServer) -> None:
    result = _run(start_server, Server="cloudflare")

    assert _components(result) == {
        ("web_server", "cloudflare"): (None, "server_header"),
        ("cdn", "Cloudflare"): (None, "server_header"),
    }


def test_the_powered_by_and_aspnet_headers_are_framework_hints(start_server: StartServer) -> None:
    result = _run(
        start_server,
        **{"X-Powered-By": "Express", "X-AspNet-Version": "4.0.30319"},
    )

    assert _components(result) == {
        ("application_framework", "Express"): (None, "x-powered-by_header"),
        ("application_framework", "ASP.NET"): ("4.0.30319", "x-aspnet-version_header"),
    }


def test_infrastructure_headers_are_hints(start_server: StartServer) -> None:
    result = _run(
        start_server,
        **{"CF-Ray": "8a1b2c3d4e5f", "X-Amz-Cf-Id": "abc", "X-Akamai-Transformed": "9 0", "X-Varnish": "123"},
    )

    assert _components(result) == {
        ("cdn", "Cloudflare"): (None, "cf-ray_header"),
        ("cdn", "Amazon CloudFront"): (None, "x-amz-cf-id_header"),
        ("cdn", "Akamai"): (None, "x-akamai-transformed_header"),
        ("proxy", "Varnish"): (None, "x-varnish_header"),
    }


def test_a_generator_meta_tag_is_a_cms_hint(start_server: StartServer) -> None:
    body = '<html><head><meta name="generator" content="WordPress 6.4.1"></head><body></body></html>'
    result = _run(start_server, body)

    assert _components(result)[("cms", "WordPress")] == ("6.4.1", "meta_generator")

    plain = _run(start_server, '<html><head><meta name="generator" content="Hugo"></head></html>')
    assert _components(plain)[("cms", "Hugo")] == (None, "meta_generator")


def test_known_libraries_are_read_from_asset_urls(start_server: StartServer) -> None:
    body = (
        "<html><head>"
        '<script src="/static/jquery-3.7.1.min.js"></script>'
        '<script src="https://cdn.example/bootstrap.min.js"></script>'
        '<link rel="stylesheet" href="/css/bootstrap.min.css">'
        '<script src="/js/react-18.2.0.js"></script>'
        '<script src="/js/app.bundle.js"></script>'
        "</head></html>"
    )
    result = _run(start_server, body)

    assert _components(result) == {
        ("web_library", "jQuery"): ("3.7.1", "asset_url"),
        ("web_library", "Bootstrap"): (None, "asset_url"),
        ("web_library", "React"): ("18.2.0", "asset_url"),
    }


def test_a_documented_third_party_cookie_is_a_component(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    reply = Reply(
        headers=(
            ("Content-Type", "text/html"),
            ("Set-Cookie", "_ga=GA1.2.1; Path=/"),
            ("Set-Cookie", "_clck=abc; Path=/"),
            ("Set-Cookie", "sid=secret; Path=/"),
        ),
        body=b"<html><body></body></html>",
    )
    ctx = context_with_landing(HOST, server, resolver_for(HOST), reply)

    result = metadata.run(ctx)

    assert rule_ids(result) == set()
    assert _components(result) == {
        ("analytics", "Google Analytics"): (None, "cookie"),
        ("analytics", "Microsoft Clarity"): (None, "cookie"),
    }
    stored = str([item.evidence for item in result.components])
    assert "GA1.2.1" not in stored and "secret" not in stored


def test_a_component_is_reported_once(start_server: StartServer) -> None:
    body = (
        "<html><head>"
        '<script src="/a/jquery.min.js"></script>'
        '<script src="/b/jquery.min.js"></script>'
        '<script src="/c/jquery-3.7.1.min.js"></script>'
        "</head></html>"
    )
    result = _run(start_server, body)

    assert len(result.components) == 1


def test_the_component_list_is_capped(start_server: StartServer, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(metadata, "_MAX_COMPONENTS", 2)
    body = '<html><head><script src="/js/jquery.min.js"></script><script src="/js/react.min.js"></script></head></html>'
    result = _run(
        start_server,
        body,
        **{"Server": "nginx", "X-Powered-By": "Express", "X-Varnish": "1"},
    )

    assert [item.name for item in result.components] == ["nginx", "Express"]


def test_a_meta_content_security_policy_is_an_observation(start_server: StartServer) -> None:
    body = (
        "<html><head>"
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
        '<meta http-equiv="Content-Security-Policy-Report-Only" content="default-src \'none\'">'
        "</head></html>"
    )
    result = _run(start_server, body)

    assert [item.kind for item in result.observations] == ["meta_content_security_policy"]
    assert result.observations[0].detail == {"count": 2}


def test_evidence_is_bounded_and_free_of_control_characters(start_server: StartServer) -> None:
    result = _run(start_server, Server="nginx/1.25.3 " + "x" * 5000)

    evidence = next(item.evidence for item in result.components)
    assert len(str(evidence["value"])) <= 1024 + len("…[truncated]")


def test_nothing_is_detected_on_a_bare_page(start_server: StartServer) -> None:
    result = _run(start_server)

    assert result.components == []
    assert result.observations == []
    assert rule_ids(result) == set()


def test_the_group_is_not_assessed_without_a_usable_landing_page(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = make_context(HOST, server, resolver_for(HOST))
    ctx.https_available = True
    ctx.landing_reason = "https_fetch_failed:connection_refused"

    result = metadata.run(ctx)

    assert result.components == []
    assert result.not_assessed[0].reason == "https_fetch_failed:connection_refused"
    assert result.not_assessed[0].rules == ()
