"""The HTTPS group: is HTTPS available, and what does port 80 do?

Rules: TLS-001 (HTTPS is not available on port 443), HTTP-001 (port 80 serves
content without redirecting to HTTPS), HTTP-002 (a redirect chain downgrades
from HTTPS to HTTP).

The group also decides whether the HTTPS-dependent groups can run. When HTTPS
is unavailable it records TLS-001 and nothing else: HTTP-001 is suppressed
because TLS-001 already states the root problem, and the TLS, header, cookie,
content, and metadata groups are recorded as not assessed by the runner.
"""

from __future__ import annotations

from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.egress.policy import normalize_url
from app.scanner.egress.redirects import REDIRECT_STATUSES, evaluate_redirect
from app.scanner.errors import FetchError
from app.scanner.redact import redact_url, truncate

RULES = ("TLS-001", "HTTP-001", "HTTP-002")


def run(ctx: CheckContext) -> GroupResult:
    result = GroupResult()
    host = ctx.host
    inspection = ctx.tls.inspect()
    ctx.inspection = inspection
    ctx.https_available = inspection.ok
    if not inspection.ok:
        result.add_finding(
            "TLS-001",
            host,
            "",
            {
                "port": 443,
                "reason": inspection.error,
                "detail": truncate(inspection.detail, 300),
                "suppressed": ["HTTP-001"],
            },
        )
        return result
    _fetch_landing(ctx, result)
    _check_port_80(ctx, result)
    return result


def _fetch_landing(ctx: CheckContext, result: GroupResult) -> None:
    """Fetch the landing page over HTTPS through the guarded client."""
    host = ctx.host
    try:
        response = ctx.client.fetch(ctx.target.landing_url, scope=ctx.scope, deadline=ctx.deadline)
    except FetchError as exc:
        ctx.landing_reason = f"https_fetch_failed:{exc.reason}"
        result.add_observation(
            host, "landing_fetch_failed", {"reason": exc.reason, "detail": truncate(exc.detail, 300)}
        )
        return
    ctx.landing = response
    for hop in response.hops:
        result.add_observation(
            host,
            "redirect_hop",
            {
                "hop": hop.index,
                "from_url": hop.from_url,
                "status_code": hop.status_code,
                "location": hop.location,
                "followed": hop.followed,
                "reason": hop.reason,
            },
        )
    blocked = response.blocked_redirect
    if blocked is not None:
        if blocked.reason == "https_downgrade":
            result.add_finding(
                "HTTP-002",
                host,
                "",
                {
                    "hop": blocked.index,
                    "from_url": blocked.from_url,
                    "status_code": blocked.status_code,
                    "location": blocked.location,
                    "resolved_url": blocked.resolved_url,
                },
            )
            ctx.landing_reason = "https_downgrade_redirect"
        else:
            ctx.landing_reason = f"redirect_not_followed:{blocked.reason}"
        return
    if response.final_host != host:
        # The page belongs to another approved hostname, which is assessed on
        # its own; findings are attributed to the hostname they were observed on.
        ctx.landing_reason = "landing_redirected_to_other_host"
        return
    ctx.landing_usable = True


def _check_port_80(ctx: CheckContext, result: GroupResult) -> None:
    """One request to port 80. The redirect is evaluated but never followed."""
    host = ctx.host
    url = f"http://{host}/"
    try:
        response = ctx.client.fetch(url, scope=ctx.scope, follow_redirects=False, deadline=ctx.deadline)
    except FetchError as exc:
        if exc.reason == "connection_refused":
            ctx.port_80 = "closed"
            result.add_observation(host, "port_80_not_listening", {})
        else:
            result.add_not_assessed(host, "https", f"port_80_{exc.reason}", ("HTTP-001",))
        return
    ctx.port_80 = "open"
    if response.status_code not in REDIRECT_STATUSES:
        result.add_finding(
            "HTTP-001",
            host,
            "",
            {"status_code": response.status_code, "content_type": response.content_type},
        )
        return
    current = normalize_url(url, ctx.client.policy)
    decision = evaluate_redirect(
        current,
        response.status_code,
        response.header("location"),
        ctx.scope,
        {current.url},
        ctx.client.policy,
    )
    location = redact_url(decision.resolved) if decision.resolved else truncate(response.header("location") or "", 300)
    if not decision.follow:
        if decision.reason == "redirect_loop":
            # Port 80 redirects to itself: a visitor never reaches HTTPS.
            result.add_finding(
                "HTTP-001",
                host,
                "",
                {"status_code": response.status_code, "location": location, "reason": "redirect_loop"},
            )
            return
        result.add_observation(
            host,
            "port_80_redirect_not_followed",
            {"status_code": response.status_code, "location": location, "reason": decision.reason},
        )
        result.add_not_assessed(host, "https", f"port_80_redirect_{decision.reason}", ("HTTP-001",))
        return
    assert decision.url is not None
    if decision.url.scheme == "https":
        result.add_observation(
            host,
            "port_80_redirects_to_https",
            {"status_code": response.status_code, "location": location},
        )
        return
    result.add_finding(
        "HTTP-001",
        host,
        "",
        {"status_code": response.status_code, "location": location, "reason": "redirects_to_clear_text"},
    )
