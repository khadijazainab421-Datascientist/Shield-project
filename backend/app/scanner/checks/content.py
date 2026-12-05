"""The content group: the landing page's structure and two well-known files.

Rules: CFG-001 (`/.well-known/security.txt` missing) and CFG-002 (directory
listing on the landing page).

`/robots.txt` is fetched within the approved request budget and recorded as an
observation only; nothing in it becomes a finding.
"""

from __future__ import annotations

from app.scanner.checks.base import CheckContext, GroupResult, not_assessed_group
from app.scanner.checks.headers import charset_of
from app.scanner.errors import FetchError
from app.scanner.html import parse_html
from app.scanner.models import HttpResponse
from app.scanner.redact import redact_url, truncate

RULES = ("CFG-001", "CFG-002")

SECURITY_TXT_PATH = "/.well-known/security.txt"
ROBOTS_TXT_PATH = "/robots.txt"
_DIRECTORY_MARKERS = ("index of /", "directory listing for /")


def run(ctx: CheckContext) -> GroupResult:
    response = ctx.landing if ctx.landing_usable else None
    if response is None:
        return not_assessed_group(ctx, "content", RULES)
    result = GroupResult()
    _directory_listing(ctx, result, response)
    _robots(ctx, result)
    _security_txt(ctx, result)
    return result


def _directory_listing(ctx: CheckContext, result: GroupResult, response: HttpResponse) -> None:
    if not response.body_decoded:
        result.add_not_assessed(ctx.host, "content", "body_not_decoded", ("CFG-002",))
        return
    if not response.is_html:
        result.add_not_assessed(ctx.host, "content", "landing_not_html", ("CFG-002",))
        return
    document = parse_html(response.body, charset_of(response))
    if not document.ok:
        result.add_not_assessed(ctx.host, "content", "html_parse_failed", ("CFG-002",))
        return
    markers = [
        text
        for text in (document.title, *document.headings)
        if any(marker in text.lower() for marker in _DIRECTORY_MARKERS)
    ]
    if not markers or not document.anchors:
        return
    result.add_finding(
        "CFG-002",
        ctx.host,
        "",
        {
            "marker": truncate(markers[0], 200),
            "title": truncate(document.title, 200),
            "links": len(document.anchors),
            "status_code": response.status_code,
        },
    )


def _robots(ctx: CheckContext, result: GroupResult) -> None:
    url = f"{ctx.target.origin}{ROBOTS_TXT_PATH}"
    try:
        response = ctx.client.fetch(url, scope=ctx.scope, deadline=ctx.deadline)
    except FetchError as exc:
        result.add_observation(ctx.host, "robots_txt_unavailable", {"reason": exc.reason})
        return
    detail: dict[str, object] = {"status_code": response.status_code, "present": response.status_code == 200}
    if response.final_url != url:
        detail["final_url"] = redact_url(response.final_url)
    result.add_observation(ctx.host, "robots_txt", detail)


def _security_txt(ctx: CheckContext, result: GroupResult) -> None:
    try:
        response = ctx.client.fetch(f"{ctx.target.origin}{SECURITY_TXT_PATH}", scope=ctx.scope, deadline=ctx.deadline)
    except FetchError as exc:
        result.add_not_assessed(ctx.host, "content", f"fetch_failed:{exc.reason}", ("CFG-001",))
        return
    blocked = response.blocked_redirect
    if blocked is not None:
        result.add_not_assessed(ctx.host, "content", f"redirect_not_followed:{blocked.reason}", ("CFG-001",))
        return
    if response.final_host != ctx.host:
        result.add_not_assessed(ctx.host, "content", "redirected_to_other_host", ("CFG-001",))
        return
    if response.status_code == 200:
        result.add_observation(ctx.host, "security_txt_present", {"status_code": 200})
        return
    if response.status_code == 404:
        result.add_finding("CFG-001", ctx.host, "", {"status_code": 404, "path": SECURITY_TXT_PATH})
        return
    result.add_not_assessed(ctx.host, "content", f"unexpected_status:{response.status_code}", ("CFG-001",))
