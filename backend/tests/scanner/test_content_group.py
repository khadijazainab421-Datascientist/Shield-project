"""The content group: CFG-001 (security.txt) and CFG-002 (directory listing).

Every rule is exercised once where it fires and once where it stays silent.
`/robots.txt` is fetched within the request budget and is only ever an
observation; the tests check that nothing in it can become a finding, and that
the group requests no path other than the two well-known ones.
"""

from __future__ import annotations

from collections.abc import Callable

from app.scanner.checks import content
from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.models import Scope
from tests.support.certs import default_leaf, server_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import (
    assert_fires,
    assert_silent,
    context_with_landing,
    covers,
    not_assessed_rules,
    resolver_for,
    rule_ids,
    secure_headers,
)

StartServer = Callable[..., FixtureServer]
HOST = "example.com"
PAGE = "<html><head><title>Home</title></head><body><h1>Home</h1></body></html>"


def _prepare(
    start_server: StartServer,
    landing: Reply | None = None,
    *,
    robots: Reply | None = None,
    security_txt: Reply | None = None,
) -> tuple[FixtureServer, CheckContext]:
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route("/robots.txt", robots or Reply.not_found())
    server.route(content.SECURITY_TXT_PATH, security_txt or Reply.not_found())
    ctx = context_with_landing(
        HOST,
        server,
        resolver_for(HOST),
        landing or Reply.html(PAGE, **secure_headers()),
    )
    return server, ctx


def _run(start_server: StartServer, **kwargs: object) -> GroupResult:
    _, ctx = _prepare(start_server, **kwargs)  # type: ignore[arg-type]
    return content.run(ctx)


def _observation(result: GroupResult, kind: str) -> dict[str, object]:
    return next(item.detail for item in result.observations if item.kind == kind)


# ------------------------------------------------------------------- CFG-001


@covers("CFG-001", "fires")
def test_cfg_001_fires_when_security_txt_is_missing(start_server: StartServer) -> None:
    result = _run(start_server, security_txt=Reply.not_found())

    finding = assert_fires(result, "CFG-001")
    assert finding.evidence == {"status_code": 404, "path": "/.well-known/security.txt"}
    assert "security_txt_present" not in [item.kind for item in result.observations]


@covers("CFG-001", "silent")
def test_cfg_001_is_silent_when_security_txt_is_present(start_server: StartServer) -> None:
    result = _run(start_server, security_txt=Reply.text("Contact: mailto:security@example.com\n"))

    assert_silent(result, "CFG-001")
    assert _observation(result, "security_txt_present") == {"status_code": 200}


def test_cfg_001_is_not_assessed_for_any_other_status(start_server: StartServer) -> None:
    for status in (403, 500, 503):
        reply = Reply(status=status, reason="Other", headers=(("Content-Type", "text/plain"),), body=b"x")
        result = _run(start_server, security_txt=reply)
        assert not_assessed_rules(result)["CFG-001"] == f"unexpected_status:{status}"
        assert_silent(result, "CFG-001")

    redirect_without_location = Reply(status=301, reason="Moved", body=b"")
    result = _run(start_server, security_txt=redirect_without_location)
    assert not_assessed_rules(result)["CFG-001"] == "redirect_not_followed:missing_location"


def test_cfg_001_is_not_assessed_when_the_redirect_is_not_followed(start_server: StartServer) -> None:
    reply = Reply(status=301, reason="Moved", headers=(("Location", "https://evil.example/security.txt"),), body=b"")
    result = _run(start_server, security_txt=reply)

    assert not_assessed_rules(result)["CFG-001"] == "redirect_not_followed:cross_host_out_of_scope"


def test_cfg_001_is_not_assessed_when_the_request_fails(start_server: StartServer) -> None:
    result = _run(start_server, security_txt=Reply(drop=True))

    assert not_assessed_rules(result)["CFG-001"] == "fetch_failed:protocol_error"


def test_cfg_001_is_not_assessed_when_security_txt_redirects_to_another_listed_host(start_server: StartServer) -> None:
    reply = Reply(status=302, reason="Found", headers=(("Location", "https://www.example.com/security.txt"),), body=b"")
    server = start_server(ssl_context=server_context([default_leaf()]))
    server.route(content.SECURITY_TXT_PATH, reply)
    server.route("/security.txt", Reply.text("Contact: mailto:security@example.com\n"), host="www.example.com")
    ctx = context_with_landing(
        HOST,
        server,
        resolver_for(HOST, "www.example.com"),
        Reply.html(PAGE, **secure_headers()),
        scope=Scope((HOST, "www.example.com")),
    )

    result = content.run(ctx)

    assert not_assessed_rules(result)["CFG-001"] == "redirected_to_other_host"


# ------------------------------------------------------------------- CFG-002


@covers("CFG-002", "fires")
def test_cfg_002_fires_for_a_directory_index(start_server: StartServer) -> None:
    body = (
        "<html><head><title>Index of /uploads</title></head><body>"
        "<h1>Index of /uploads</h1>"
        '<a href="../">../</a><a href="report.pdf">report.pdf</a><a href="notes.txt">notes.txt</a>'
        "</body></html>"
    )
    result = _run(start_server, landing=Reply.html(body, **secure_headers()))

    finding = assert_fires(result, "CFG-002")
    assert finding.evidence["marker"] == "Index of /uploads"
    assert finding.evidence["title"] == "Index of /uploads"
    assert finding.evidence["links"] == 3
    assert finding.evidence["status_code"] == 200


@covers("CFG-002", "silent")
def test_cfg_002_is_silent_for_an_ordinary_page(start_server: StartServer) -> None:
    assert_silent(_run(start_server), "CFG-002")


@covers("CFG-002", "silent")
def test_cfg_002_is_silent_without_both_a_marker_and_links(start_server: StartServer) -> None:
    marker_only = "<html><head><title>Index of /</title></head><body><h1>Index of /</h1></body></html>"
    links_only = '<html><head><title>Uploads</title></head><body><h1>Uploads</h1><a href="a.pdf">a</a></body></html>'
    word_in_text = (
        '<html><head><title>Home</title></head><body><p>Index of / is a film.</p><a href="/x">x</a></body></html>'
    )

    for body in (marker_only, links_only, word_in_text):
        assert_silent(_run(start_server, landing=Reply.html(body, **secure_headers())), "CFG-002")


def test_cfg_002_is_not_assessed_when_the_landing_page_is_not_html(start_server: StartServer) -> None:
    reply = Reply(
        headers=(("Content-Type", "application/json"), *tuple(secure_headers().items())),
        body=b'{"index": "of /"}',
    )
    result = _run(start_server, landing=reply)

    assert not_assessed_rules(result)["CFG-002"] == "landing_not_html"
    assert_silent(result, "CFG-002")


def test_cfg_002_is_not_assessed_when_the_body_could_not_be_decoded(start_server: StartServer) -> None:
    reply = Reply(
        headers=(("Content-Type", "text/html"), ("Content-Encoding", "br"), *tuple(secure_headers().items())),
        body=b"\x00\x01",
    )
    result = _run(start_server, landing=reply)

    assert not_assessed_rules(result)["CFG-002"] == "body_not_decoded"


# ------------------------------------------------------------------ robots.txt


def test_robots_txt_is_only_an_observation(start_server: StartServer) -> None:
    present = _run(start_server, robots=Reply.text("User-agent: *\nDisallow: /admin\nDisallow: /backup\n"))
    assert _observation(present, "robots_txt") == {"status_code": 200, "present": True}
    assert rule_ids(present) == {"CFG-001"}

    absent = _run(start_server, robots=Reply.not_found())
    assert _observation(absent, "robots_txt") == {"status_code": 404, "present": False}
    assert rule_ids(absent) == {"CFG-001"}


def test_an_unavailable_robots_txt_is_recorded_and_changes_nothing(start_server: StartServer) -> None:
    result = _run(start_server, robots=Reply(drop=True))

    assert _observation(result, "robots_txt_unavailable") == {"reason": "protocol_error"}
    assert rule_ids(result) == {"CFG-001"}
    assert "robots_txt" not in [item.kind for item in result.observations]


def test_the_group_requests_only_the_two_well_known_paths(start_server: StartServer) -> None:
    server, ctx = _prepare(start_server)
    server.clear()
    before = ctx.client.request_count

    content.run(ctx)

    assert sorted(request.target for request in server.requests) == [
        "/.well-known/security.txt",
        "/robots.txt",
    ]
    assert ctx.client.request_count - before == 2


def test_the_group_is_not_assessed_without_a_usable_landing_page(start_server: StartServer) -> None:
    server, ctx = _prepare(start_server)
    ctx.landing = None
    ctx.landing_usable = False
    ctx.landing_reason = "landing_redirected_to_other_host"
    server.clear()

    result = content.run(ctx)

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == dict.fromkeys(content.RULES, "landing_redirected_to_other_host")
    assert server.requests == []  # no request is made without a landing page
