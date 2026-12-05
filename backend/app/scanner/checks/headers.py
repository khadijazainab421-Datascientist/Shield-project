"""The header group: security headers on the HTTPS landing page.

Rules: HTTP-003 to HTTP-006 and HDR-001 to HDR-009.

Every rule reads the response the guarded client received for the landing page
of this hostname. A header value is untrusted input: it is sanitized and
truncated before it becomes evidence.
"""

from __future__ import annotations

import re

from app.core.constants import HSTS_BENCHMARK_MAX_AGE_SECONDS
from app.scanner.checks.base import CheckContext, GroupResult, not_assessed_group
from app.scanner.html import parse_html
from app.scanner.models import HttpResponse
from app.scanner.redact import redact_url, sanitize_header_value

RULES = (
    "HTTP-003",
    "HTTP-004",
    "HTTP-005",
    "HTTP-006",
    "HDR-001",
    "HDR-002",
    "HDR-003",
    "HDR-004",
    "HDR-005",
    "HDR-006",
    "HDR-007",
    "HDR-008",
    "HDR-009",
)

_DIGITS = re.compile(r"^[0-9]{1,20}$")
_HOST_WILDCARD = re.compile(r"^(?:\*|[a-z][a-z0-9+.-]*)://\*(?::[0-9]{1,5})?$|^\*(?::[0-9]{1,5})?$")
_SCHEME_SOURCE = re.compile(r"^[a-z][a-z0-9+.-]*:$")
_VERSION = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)*")

# Headers whose value may disclose a software version (rule HDR-009).
VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")

# Script-governing directives, most specific first (CSP3 fallback chain).
_SCRIPT_ELEMENT_CHAIN = ("script-src-elem", "script-src", "default-src")
_SCRIPT_ATTRIBUTE_CHAIN = ("script-src-attr", "script-src", "default-src")
_NONCE_OR_HASH = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


def run(ctx: CheckContext) -> GroupResult:
    response = ctx.landing if ctx.landing_usable else None
    if response is None:
        return not_assessed_group(ctx, "headers", RULES)
    result = GroupResult()
    _hsts(ctx, result, response)
    _mixed_content(ctx, result, response)
    policies = _csp(ctx, result, response)
    _clickjacking(ctx, result, response, policies)
    _presence(ctx, result, response)
    _version_disclosure(ctx, result, response)
    return result


# ------------------------------------------------------------------------- HSTS


def parse_hsts(value: str) -> tuple[int | None, str | None]:
    """Return (max-age, problem). A problem means a browser would ignore the header."""
    max_age: int | None = None
    seen = 0
    for directive in value.split(";"):
        item = directive.strip()
        if not item:
            continue
        name, _, raw = item.partition("=")
        if name.strip().lower() != "max-age":
            continue
        seen += 1
        candidate = raw.strip()
        if not _DIGITS.match(candidate):
            return None, "max_age_not_numeric"
        max_age = int(candidate)
    if seen == 0:
        return None, "max_age_missing"
    if seen > 1:
        return None, "max_age_repeated"
    return max_age, None


def _hsts(ctx: CheckContext, result: GroupResult, response: HttpResponse) -> None:
    values = response.header_values("strict-transport-security")
    if not values:
        result.add_finding("HTTP-003", ctx.host, "", {"present": False})
        return
    raw = values[0].strip()
    evidence: dict[str, object] = {
        "present": True,
        "value": sanitize_header_value("strict-transport-security", raw),
        "header_count": len(values),
    }
    max_age, problem = parse_hsts(raw)
    if problem is not None:
        result.add_finding("HTTP-003", ctx.host, "", {**evidence, "problem": problem})
        return
    if max_age == 0:
        result.add_finding("HTTP-003", ctx.host, "", {**evidence, "max_age": 0, "problem": "max_age_zero"})
        return
    if max_age is not None and max_age < HSTS_BENCHMARK_MAX_AGE_SECONDS:
        result.add_finding(
            "HTTP-004",
            ctx.host,
            "",
            {**evidence, "max_age": max_age, "benchmark_seconds": HSTS_BENCHMARK_MAX_AGE_SECONDS},
        )


# ----------------------------------------------------------------- mixed content


def charset_of(response: HttpResponse) -> str | None:
    """The charset parameter of the Content-Type header, if there is one."""
    raw = response.header("content-type") or ""
    for parameter in raw.split(";")[1:]:
        name, _, value = parameter.partition("=")
        if name.strip().lower() == "charset":
            return value.strip().strip("\"'") or None
    return None


def _is_clear_text(url: str) -> bool:
    return url.lower().startswith("http://")


def _mixed_content(ctx: CheckContext, result: GroupResult, response: HttpResponse) -> None:
    rules = ("HTTP-005", "HTTP-006")
    if not response.body_decoded:
        result.add_not_assessed(ctx.host, "headers", "body_not_decoded", rules)
        return
    if not response.is_html:
        result.add_not_assessed(ctx.host, "headers", "landing_not_html", rules)
        return
    document = parse_html(response.body, charset_of(response))
    if not document.ok:
        result.add_not_assessed(ctx.host, "headers", "html_parse_failed", rules)
        return
    active = [item for item in document.subresources if item.active and _is_clear_text(item.url)]
    passive = [item for item in document.subresources if not item.active and _is_clear_text(item.url)]
    for rule_id, items in (("HTTP-005", active), ("HTTP-006", passive)):
        if not items:
            continue
        result.add_finding(
            rule_id,
            ctx.host,
            "",
            {
                "count": len(items),
                "examples": [{"tag": item.tag, "url": redact_url(item.url)} for item in items[:10]],
                "body_truncated": response.body_truncated,
            },
        )


# -------------------------------------------------------------------------- CSP


def parse_csp(value: str) -> dict[str, list[str]]:
    """Split a policy into directives. Names are lower-cased; sources keep their order."""
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = tokens[1:]
    return directives


def _effective(directives: dict[str, list[str]], chain: tuple[str, ...]) -> tuple[str | None, list[str]]:
    for name in chain:
        if name in directives:
            return name, directives[name]
    return None, []


def _unsafe_sources(sources: list[str]) -> list[str]:
    lowered = [source.lower() for source in sources]
    problems: list[str] = []

    def add(problem: str) -> None:
        if problem not in problems:
            problems.append(problem)

    nonce_or_hash = any(source.startswith(_NONCE_OR_HASH) for source in lowered)
    strict_dynamic = "'strict-dynamic'" in lowered
    if "'unsafe-inline'" in lowered and not nonce_or_hash and not strict_dynamic:
        add("'unsafe-inline'")
    if "'unsafe-eval'" in lowered:
        add("'unsafe-eval'")
    if "data:" in lowered:
        add("data:")
    for source in lowered:
        if _HOST_WILDCARD.match(source) or _SCHEME_SOURCE.match(source):
            add(source)
    return problems


def _csp(ctx: CheckContext, result: GroupResult, response: HttpResponse) -> list[str]:
    enforcing = [value.strip() for value in response.header_values("content-security-policy") if value.strip()]
    report_only = [
        value.strip() for value in response.header_values("content-security-policy-report-only") if value.strip()
    ]
    if not enforcing:
        result.add_finding("HDR-001", ctx.host, "", {"present": False, "report_only_present": bool(report_only)})
    if report_only and not enforcing:
        result.add_finding(
            "HDR-003",
            ctx.host,
            "",
            {"present": True, "value": sanitize_header_value("content-security-policy-report-only", report_only[0])},
        )
    if enforcing:
        unsafe: dict[str, dict[str, object]] = {}
        for policy in enforcing:
            directives = parse_csp(policy)
            for chain in (_SCRIPT_ELEMENT_CHAIN, _SCRIPT_ATTRIBUTE_CHAIN):
                name, sources = _effective(directives, chain)
                if name is None:
                    continue
                problems = _unsafe_sources(sources)
                if problems and name not in unsafe:
                    unsafe[name] = {"directive": name, "sources": sources[:20], "unsafe": problems}
        if unsafe:
            result.add_finding(
                "HDR-002", ctx.host, "", {"policies": len(enforcing), "directives": list(unsafe.values())}
            )
    return enforcing


def _clickjacking(ctx: CheckContext, result: GroupResult, response: HttpResponse, policies: list[str]) -> None:
    frame_options = [value.strip() for value in response.header_values("x-frame-options") if value.strip()]
    valid = any(value.lower() in {"deny", "sameorigin"} for value in frame_options)
    frame_ancestors = any("frame-ancestors" in parse_csp(policy) for policy in policies)
    if valid or frame_ancestors:
        return
    result.add_finding(
        "HDR-005",
        ctx.host,
        "",
        {
            "x_frame_options": sanitize_header_value("x-frame-options", frame_options[0]) if frame_options else None,
            "csp_frame_ancestors": False,
        },
    )


# ------------------------------------------------------------- simple presence


def _present(response: HttpResponse, name: str) -> bool:
    return any(value.strip() for value in response.header_values(name))


def _presence(ctx: CheckContext, result: GroupResult, response: HttpResponse) -> None:
    values = [value.strip() for value in response.header_values("x-content-type-options") if value.strip()]
    if not any(value.lower() == "nosniff" for value in values):
        result.add_finding(
            "HDR-004",
            ctx.host,
            "",
            {
                "present": bool(values),
                "value": sanitize_header_value("x-content-type-options", values[0]) if values else None,
            },
        )
    for rule_id, header in (
        ("HDR-006", "referrer-policy"),
        ("HDR-007", "permissions-policy"),
        ("HDR-008", "cross-origin-opener-policy"),
    ):
        if not _present(response, header):
            result.add_finding(rule_id, ctx.host, "", {"header": header, "present": False})


def _version_disclosure(ctx: CheckContext, result: GroupResult, response: HttpResponse) -> None:
    for header in VERSION_HEADERS:
        for value in response.header_values(header):
            versions = _VERSION.findall(value)
            if not versions:
                continue
            result.add_finding(
                "HDR-009",
                ctx.host,
                header,
                {
                    "header": header,
                    "value": sanitize_header_value(header, value),
                    "versions": versions[:5],
                },
            )
            break
