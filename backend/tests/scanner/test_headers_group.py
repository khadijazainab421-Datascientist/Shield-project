"""The header group: HTTP-003 to HTTP-006 and HDR-001 to HDR-009.

Every rule is exercised once where it fires and once where it stays silent.
Header values are untrusted input, so the tests also check that what reaches
the evidence is bounded and free of control characters.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from app.core.constants import HSTS_BENCHMARK_MAX_AGE_SECONDS, MAX_HEADER_VALUE_LENGTH
from app.scanner.checks import headers
from app.scanner.checks.base import GroupResult
from app.scanner.errors import FetchError
from tests.support.certs import default_leaf, server_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import (
    assert_fires,
    assert_silent,
    context_with_landing,
    covers,
    make_context,
    not_assessed_rules,
    resolver_for,
    rule_ids,
    secure_headers,
)

StartServer = Callable[..., FixtureServer]
HOST = "example.com"
PAGE = "<html><head><title>Home</title></head><body><h1>Home</h1></body></html>"


def _run(start_server: StartServer, reply: Reply | None = None, **kwargs: object) -> GroupResult:
    server = start_server(ssl_context=server_context([default_leaf()]))
    if reply is None:
        reply = Reply.html(PAGE, **secure_headers())
    ctx = context_with_landing(HOST, server, resolver_for(HOST), reply, **kwargs)  # type: ignore[arg-type]
    return headers.run(ctx)


def _page(**overrides: str) -> Reply:
    """The landing page with the secure headers, minus the ones named with a `None` value."""
    values = {name: value for name, value in secure_headers().items() if overrides.get(name, "") is not None}
    values.update({name: value for name, value in overrides.items() if value is not None})
    return Reply.html(PAGE, **values)


def _without(header: str) -> Reply:
    return _page(**{header: None})  # type: ignore[arg-type]


# ------------------------------------------------------------------ HTTP-003


@covers("HTTP-003", "fires")
def test_http_003_fires_when_hsts_is_missing(start_server: StartServer) -> None:
    result = _run(start_server, _without("Strict-Transport-Security"))

    finding = assert_fires(result, "HTTP-003")
    assert finding.evidence["present"] is False
    assert_silent(result, "HTTP-004")


@covers("HTTP-003", "fires")
def test_http_003_fires_when_a_browser_would_ignore_the_header(start_server: StartServer) -> None:
    cases = {
        "max-age=soon": "max_age_not_numeric",
        "max-age=31536000; max-age=0": "max_age_repeated",
        "includeSubDomains; preload": "max_age_missing",
        "max-age=0": "max_age_zero",
        "max-age=+31536000": "max_age_not_numeric",
        "max-age": "max_age_not_numeric",
    }
    for value, problem in cases.items():
        result = _run(start_server, _page(**{"Strict-Transport-Security": value}))
        finding = assert_fires(result, "HTTP-003")
        assert finding.evidence["problem"] == problem, value
        assert_silent(result, "HTTP-004")


@covers("HTTP-003", "silent")
def test_http_003_is_silent_for_a_valid_hsts_header(start_server: StartServer) -> None:
    for value in ("max-age=31536000", "max-age=31536000; includeSubDomains; preload", "MAX-AGE=31536000"):
        result = _run(start_server, _page(**{"Strict-Transport-Security": value}))
        assert_silent(result, "HTTP-003")
        assert_silent(result, "HTTP-004")


# ------------------------------------------------------------------ HTTP-004


@covers("HTTP-004", "fires")
def test_http_004_fires_for_a_short_max_age(start_server: StartServer) -> None:
    result = _run(start_server, _page(**{"Strict-Transport-Security": "max-age=86400"}))

    finding = assert_fires(result, "HTTP-004")
    assert finding.evidence["max_age"] == 86400
    assert finding.evidence["benchmark_seconds"] == HSTS_BENCHMARK_MAX_AGE_SECONDS
    assert_silent(result, "HTTP-003")


@covers("HTTP-004", "silent")
def test_http_004_is_silent_at_the_benchmark_and_above(start_server: StartServer) -> None:
    for value in (str(HSTS_BENCHMARK_MAX_AGE_SECONDS), "31536000"):
        result = _run(start_server, _page(**{"Strict-Transport-Security": f"max-age={value}"}))
        assert_silent(result, "HTTP-004")


# ----------------------------------------------------------- HTTP-005, HTTP-006


@covers("HTTP-005", "fires")
def test_http_005_fires_for_active_mixed_content(start_server: StartServer) -> None:
    body = (
        "<html><head>"
        '<script src="http://cdn.example/app.js"></script>'
        '<link rel="stylesheet" href="http://cdn.example/site.css">'
        '<link rel="preload" as="font" href="http://cdn.example/font.woff2">'
        "</head><body>"
        '<iframe src="http://cdn.example/frame"></iframe>'
        '<object data="http://cdn.example/thing"></object>'
        '<img src="https://cdn.example/logo.png">'
        "</body></html>"
    )
    result = _run(start_server, Reply.html(body, **secure_headers()))

    finding = assert_fires(result, "HTTP-005")
    assert finding.evidence["count"] == 5
    assert {example["tag"] for example in finding.evidence["examples"]} == {
        "script",
        "link",
        "iframe",
        "object",
    }
    assert_silent(result, "HTTP-006")


@covers("HTTP-005", "silent")
def test_http_005_is_silent_when_every_active_resource_is_https(start_server: StartServer) -> None:
    body = (
        "<html><head>"
        '<script src="https://cdn.example/app.js"></script>'
        '<script>console.log("inline")</script>'
        '<link rel="stylesheet" href="//cdn.example/site.css">'
        "</head><body></body></html>"
    )
    result = _run(start_server, Reply.html(body, **secure_headers()))

    assert_silent(result, "HTTP-005")
    assert_silent(result, "HTTP-006")


@covers("HTTP-006", "fires")
def test_http_006_fires_for_passive_mixed_content(start_server: StartServer) -> None:
    body = (
        "<html><body>"
        '<img src="http://cdn.example/logo.png">'
        '<img srcset="http://cdn.example/a.png 1x, https://cdn.example/b.png 2x">'
        '<video src="http://cdn.example/v.mp4" poster="http://cdn.example/p.jpg"></video>'
        '<audio src="http://cdn.example/a.mp3"></audio>'
        "</body></html>"
    )
    result = _run(start_server, Reply.html(body, **secure_headers()))

    finding = assert_fires(result, "HTTP-006")
    assert finding.evidence["count"] == 5
    assert_silent(result, "HTTP-005")


@covers("HTTP-006", "silent")
def test_http_006_is_silent_when_every_displayed_resource_is_https(start_server: StartServer) -> None:
    body = '<html><body><img src="https://cdn.example/logo.png"><img src="/local.png"></body></html>'
    result = _run(start_server, Reply.html(body, **secure_headers()))

    assert_silent(result, "HTTP-006")


def test_a_control_character_in_a_resource_url_cannot_hide_clear_text(start_server: StartServer) -> None:
    body = '<html><body><img src="ht\ntp://cdn.example/logo.png"></body></html>'
    result = _run(start_server, Reply.html(body, **secure_headers()))

    finding = assert_fires(result, "HTTP-006")
    assert finding.evidence["examples"] == [{"tag": "img", "url": "http://cdn.example/logo.png"}]


def test_mixed_content_is_not_assessed_when_the_landing_page_is_not_html(start_server: StartServer) -> None:
    reply = Reply(
        headers=(("Content-Type", "application/json"), *tuple(secure_headers().items())),
        body=b'{"hello": "world"}',
    )
    result = _run(start_server, reply)

    assert not_assessed_rules(result) == {"HTTP-005": "landing_not_html", "HTTP-006": "landing_not_html"}
    assert_silent(result, "HTTP-005")
    assert rule_ids(result) == set()  # every other header rule is satisfied


def test_mixed_content_is_not_assessed_when_the_body_could_not_be_decoded(start_server: StartServer) -> None:
    reply = Reply(
        headers=(("Content-Type", "text/html"), ("Content-Encoding", "br"), *tuple(secure_headers().items())),
        body=b"\x00\x01\x02",
    )
    result = _run(start_server, reply)

    assert not_assessed_rules(result) == {"HTTP-005": "body_not_decoded", "HTTP-006": "body_not_decoded"}


def test_mixed_content_evidence_is_bounded(start_server: StartServer) -> None:
    body = "".join(f'<img src="http://cdn.example/{index}.png">' for index in range(200))
    result = _run(start_server, Reply.html(f"<html><body>{body}</body></html>", **secure_headers()))

    finding = assert_fires(result, "HTTP-006")
    assert finding.evidence["count"] == 200
    assert len(finding.evidence["examples"]) == 10


# ------------------------------------------------------------------- HDR-001


@covers("HDR-001", "fires")
def test_hdr_001_fires_when_the_csp_header_is_missing(start_server: StartServer) -> None:
    result = _run(start_server, _without("Content-Security-Policy"))

    finding = assert_fires(result, "HDR-001")
    assert finding.evidence == {"present": False, "report_only_present": False}


@covers("HDR-001", "silent")
def test_hdr_001_is_silent_when_a_csp_header_is_present(start_server: StartServer) -> None:
    assert_silent(_run(start_server), "HDR-001")


# ------------------------------------------------------------------- HDR-002


@covers("HDR-002", "fires")
def test_hdr_002_fires_for_unsafe_script_directives(start_server: StartServer) -> None:
    cases = {
        "default-src 'self'; script-src 'self' 'unsafe-inline'": ("script-src", ["'unsafe-inline'"]),
        "script-src 'unsafe-eval'": ("script-src", ["'unsafe-eval'"]),
        "default-src *": ("default-src", ["*"]),
        "script-src https:": ("script-src", ["https:"]),
        "script-src data:": ("script-src", ["data:"]),
        "script-src *://*": ("script-src", ["*://*"]),
        "script-src-attr 'unsafe-inline'": ("script-src-attr", ["'unsafe-inline'"]),
    }
    for policy, (directive, unsafe) in cases.items():
        result = _run(start_server, _page(**{"Content-Security-Policy": policy}))
        finding = assert_fires(result, "HDR-002")
        assert finding.evidence["directives"][0]["directive"] == directive, policy
        assert finding.evidence["directives"][0]["unsafe"] == unsafe, policy


@covers("HDR-002", "silent")
def test_hdr_002_is_silent_for_a_strict_policy(start_server: StartServer) -> None:
    policies = (
        "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "script-src 'self' 'nonce-abc123' 'unsafe-inline'",
        "script-src 'self' 'sha256-abc' 'unsafe-inline'",
        "script-src 'strict-dynamic' 'unsafe-inline'",
        "script-src 'self'; script-src-elem 'self'",
        "default-src 'self'; img-src *; style-src https:",
        "default-src 'self'; script-src 'self'; script-src-attr 'none'",
    )
    for policy in policies:
        result = _run(start_server, _page(**{"Content-Security-Policy": policy}))
        assert_silent(result, "HDR-002"), policy


def test_every_enforcing_policy_is_read(start_server: StartServer) -> None:
    reply = Reply(
        headers=(
            ("Content-Type", "text/html; charset=utf-8"),
            *tuple((name, value) for name, value in secure_headers().items() if name != "Content-Security-Policy"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("Content-Security-Policy", "script-src 'unsafe-eval'"),
            ("Content-Security-Policy-Report-Only", "default-src 'self'"),
        ),
        body=PAGE.encode(),
    )
    result = _run(start_server, reply)

    finding = assert_fires(result, "HDR-002")
    assert finding.evidence["policies"] == 2
    assert_silent(result, "HDR-003")  # a report-only policy beside an enforcing one is not a finding


# ------------------------------------------------------------------- HDR-003


@covers("HDR-003", "fires")
def test_hdr_003_fires_when_the_only_policy_is_report_only(start_server: StartServer) -> None:
    reply = Reply.html(
        PAGE,
        **{
            **{name: value for name, value in secure_headers().items() if name != "Content-Security-Policy"},
            "Content-Security-Policy-Report-Only": "default-src 'self'",
        },
    )
    result = _run(start_server, reply)

    finding = assert_fires(result, "HDR-003")
    assert finding.evidence["present"] is True
    assert finding.evidence["value"] == "default-src 'self'"
    assert_fires(result, "HDR-001")  # nothing is enforced


@covers("HDR-003", "silent")
def test_hdr_003_is_silent_when_an_enforcing_policy_is_present(start_server: StartServer) -> None:
    assert_silent(_run(start_server), "HDR-003")


# ------------------------------------------------------------------- HDR-004


@covers("HDR-004", "fires")
def test_hdr_004_fires_when_nosniff_is_missing_or_wrong(start_server: StartServer) -> None:
    missing = _run(start_server, _without("X-Content-Type-Options"))
    assert assert_fires(missing, "HDR-004").evidence == {"present": False, "value": None}

    wrong = _run(start_server, _page(**{"X-Content-Type-Options": "sniff"}))
    finding = assert_fires(wrong, "HDR-004")
    assert finding.evidence == {"present": True, "value": "sniff"}


@covers("HDR-004", "silent")
def test_hdr_004_is_silent_for_nosniff_in_any_case(start_server: StartServer) -> None:
    for value in ("nosniff", "NOSNIFF", " nosniff "):
        assert_silent(_run(start_server, _page(**{"X-Content-Type-Options": value})), "HDR-004")


# ------------------------------------------------------------------- HDR-005


@covers("HDR-005", "fires")
def test_hdr_005_fires_without_frame_protection(start_server: StartServer) -> None:
    reply = Reply.html(
        PAGE,
        **{
            **secure_headers(),
            "X-Frame-Options": "ALLOW-FROM https://partner.example",
            "Content-Security-Policy": "default-src 'self'; script-src 'self'",
        },
    )
    result = _run(start_server, reply)

    finding = assert_fires(result, "HDR-005")
    assert finding.evidence["x_frame_options"] == "ALLOW-FROM https://partner.example"
    assert finding.evidence["csp_frame_ancestors"] is False


@covers("HDR-005", "silent")
def test_hdr_005_is_silent_with_x_frame_options_or_frame_ancestors(start_server: StartServer) -> None:
    for value in ("DENY", "sameorigin", "SAMEORIGIN"):
        assert_silent(_run(start_server, _page(**{"X-Frame-Options": value})), "HDR-005")

    reply = Reply.html(
        PAGE,
        **{
            **{name: value for name, value in secure_headers().items() if name != "X-Frame-Options"},
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        },
    )
    assert_silent(_run(start_server, reply), "HDR-005")


# ------------------------------------------------------- HDR-006, HDR-007, HDR-008


@covers("HDR-006", "fires")
def test_hdr_006_fires_when_referrer_policy_is_missing(start_server: StartServer) -> None:
    finding = assert_fires(_run(start_server, _without("Referrer-Policy")), "HDR-006")
    assert finding.evidence == {"header": "referrer-policy", "present": False}


@covers("HDR-006", "silent")
def test_hdr_006_is_silent_when_referrer_policy_is_present(start_server: StartServer) -> None:
    assert_silent(_run(start_server), "HDR-006")


@covers("HDR-007", "fires")
def test_hdr_007_fires_when_permissions_policy_is_missing(start_server: StartServer) -> None:
    finding = assert_fires(_run(start_server, _without("Permissions-Policy")), "HDR-007")
    assert finding.evidence == {"header": "permissions-policy", "present": False}


@covers("HDR-007", "silent")
def test_hdr_007_is_silent_when_permissions_policy_is_present(start_server: StartServer) -> None:
    assert_silent(_run(start_server), "HDR-007")


@covers("HDR-008", "fires")
def test_hdr_008_fires_when_cross_origin_opener_policy_is_missing(start_server: StartServer) -> None:
    finding = assert_fires(_run(start_server, _without("Cross-Origin-Opener-Policy")), "HDR-008")
    assert finding.evidence == {"header": "cross-origin-opener-policy", "present": False}


@covers("HDR-008", "silent")
def test_hdr_008_is_silent_when_cross_origin_opener_policy_is_present(start_server: StartServer) -> None:
    assert_silent(_run(start_server), "HDR-008")


def test_an_empty_header_value_does_not_count_as_present(start_server: StartServer) -> None:
    assert_fires(_run(start_server, _page(**{"Referrer-Policy": "  "})), "HDR-006")


# ------------------------------------------------------------------- HDR-009


@covers("HDR-009", "fires")
def test_hdr_009_fires_when_a_version_is_disclosed(start_server: StartServer) -> None:
    cases = {
        "Server": "nginx/1.25.3",
        "X-Powered-By": "PHP/8.2.1",
        "X-AspNet-Version": "4.0.30319",
        "X-AspNetMvc-Version": "5.2.7",
        "X-Generator": "Hugo 0.121.2",
    }
    for header, value in cases.items():
        result = _run(start_server, _page(**{header: value}))
        finding = assert_fires(result, "HDR-009")
        assert finding.discriminator == header.lower()
        assert finding.evidence["header"] == header.lower()
        assert finding.evidence["value"] == value
        assert finding.evidence["versions"]


@covers("HDR-009", "silent")
def test_hdr_009_is_silent_without_a_version(start_server: StartServer) -> None:
    for header, value in {"Server": "nginx", "X-Powered-By": "Express", "X-Generator": "Hugo"}.items():
        assert_silent(_run(start_server, _page(**{header: value})), "HDR-009")


# ------------------------------------------------------------- evidence safety


def test_a_hostile_header_value_is_bounded_before_it_becomes_evidence(start_server: StartServer) -> None:
    hostile = "max-age=1; " + "x" * 5000
    result = _run(start_server, _page(**{"Strict-Transport-Security": hostile}))

    finding = assert_fires(result, "HTTP-004")
    value = finding.evidence["value"]
    assert isinstance(value, str)
    assert len(value) <= MAX_HEADER_VALUE_LENGTH + len("…[truncated]")


def test_a_header_line_with_control_characters_is_refused_by_the_client(start_server: StartServer) -> None:
    """h11 rejects the response; the assessment never sees a smuggled header."""
    reply = Reply(
        headers=(("Content-Type", "text/html"), ("X-Test", "ok\x00\x07injected")),
        body=PAGE.encode(),
    )
    with pytest.raises(FetchError) as raised:
        _run(start_server, reply)
    assert raised.value.reason == "protocol_error"


def test_a_secret_in_a_header_value_is_redacted_before_it_becomes_evidence(start_server: StartServer) -> None:
    result = _run(start_server, _page(**{"X-Powered-By": "PHP/8.2.1 password=hunter2"}))

    finding = assert_fires(result, "HDR-009")
    assert "hunter2" not in str(finding.evidence)


def test_the_group_is_not_assessed_without_a_usable_landing_page(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = make_context(HOST, server, resolver_for(HOST))
    ctx.https_available = True
    ctx.landing_reason = "https_downgrade_redirect"

    result = headers.run(ctx)

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == dict.fromkeys(headers.RULES, "https_downgrade_redirect")


def test_a_fully_hardened_landing_page_raises_no_header_finding(start_server: StartServer) -> None:
    result = _run(start_server)

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == {}
