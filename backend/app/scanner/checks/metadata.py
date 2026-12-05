"""The metadata group: technology hints for the asset's component list.

This group produces no findings. Server software, frameworks, CDN hints,
generators, and documented third-party cookies are informational components;
they never become a vulnerability claim in Phase 1.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.scanner.checks.base import CheckContext, GroupResult, not_assessed_group
from app.scanner.checks.cookies import MAX_COOKIES, parse_set_cookie
from app.scanner.checks.headers import charset_of
from app.scanner.html import parse_html
from app.scanner.redact import sanitize_header_value, truncate
from app.scanner.rules.cookie_names import KNOWN_NON_SESSION, classify_cookie_name

RULES: tuple[str, ...] = ()

_PRODUCT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,63}$")
_PRODUCT_VERSION = re.compile(r"^[0-9][0-9A-Za-z._-]{0,31}$")
_LIBRARY = re.compile(
    r"^(?P<name>jquery|bootstrap|react|vue|angular)"
    r"(?:[-.](?P<version>[0-9]+\.[0-9]+(?:\.[0-9]+)?))?"
    r"(?:\.min)?\.(?:js|css)$",
    re.IGNORECASE,
)
_LIBRARY_NAMES = {
    "jquery": "jQuery",
    "bootstrap": "Bootstrap",
    "react": "React",
    "vue": "Vue.js",
    "angular": "Angular",
}
_INFRASTRUCTURE_HEADERS = (
    ("cf-ray", "cdn", "Cloudflare"),
    ("x-amz-cf-id", "cdn", "Amazon CloudFront"),
    ("x-akamai-transformed", "cdn", "Akamai"),
    ("x-fastly-request-id", "cdn", "Fastly"),
    ("x-varnish", "proxy", "Varnish"),
)
_MAX_COMPONENTS = 40


def run(ctx: CheckContext) -> GroupResult:
    response = ctx.landing if ctx.landing_usable else None
    if response is None:
        return not_assessed_group(ctx, "metadata", RULES)
    result = GroupResult()
    seen: set[tuple[str, str]] = set()

    def add(category: str, name: str, version: str | None, source: str, evidence: dict[str, object]) -> None:
        key = (category, name)
        if key in seen or len(seen) >= _MAX_COMPONENTS:
            return
        seen.add(key)
        result.add_component(ctx.host, category, name, version, source, evidence)

    server = response.header("server")
    if server:
        product = split_product(server)
        if product:
            add(
                "web_server",
                product[0],
                product[1],
                "server_header",
                {"value": sanitize_header_value("server", server)},
            )
        if "cloudflare" in server.lower():
            add("cdn", "Cloudflare", None, "server_header", {"value": sanitize_header_value("server", server)})
    powered_by = response.header("x-powered-by")
    if powered_by:
        product = split_product(powered_by)
        if product:
            add(
                "application_framework",
                product[0],
                product[1],
                "x-powered-by_header",
                {"value": sanitize_header_value("x-powered-by", powered_by)},
            )
    aspnet = response.header("x-aspnet-version")
    if aspnet:
        version = aspnet.strip() if _PRODUCT_VERSION.match(aspnet.strip()) else None
        add(
            "application_framework",
            "ASP.NET",
            version,
            "x-aspnet-version_header",
            {"value": sanitize_header_value("x-aspnet-version", aspnet)},
        )
    for header, category, name in _INFRASTRUCTURE_HEADERS:
        if response.header(header):
            add(category, name, None, f"{header}_header", {"header": header, "present": True})

    if response.body_decoded and response.is_html:
        document = parse_html(response.body, charset_of(response))
        if document.ok:
            if document.generator:
                product = split_generator(document.generator)
                if product:
                    add("cms", product[0], product[1], "meta_generator", {"content": truncate(document.generator, 200)})
            for url in (*document.script_sources, *document.stylesheets):
                library = _library(url)
                if library:
                    add(
                        "web_library",
                        library[0],
                        library[1],
                        "asset_url",
                        {"url": truncate(url, 300)},
                    )
            if document.meta_policies:
                result.add_observation(ctx.host, "meta_content_security_policy", {"count": len(document.meta_policies)})

    for raw in response.header_values("set-cookie")[:MAX_COOKIES]:
        cookie = parse_set_cookie(raw)
        if cookie is None:
            continue
        match = classify_cookie_name(cookie.name)
        if match.classification != KNOWN_NON_SESSION or match.product is None or match.category is None:
            continue
        add(
            match.category,
            match.product,
            None,
            "cookie",
            {
                "cookie": truncate(cookie.name, 100),
                "matched": match.entry,
                "vendor": match.vendor,
                "documented_by": match.documented_by,
            },
        )
    return result


def split_product(value: str) -> tuple[str, str | None] | None:
    """`"Apache/2.4.57 (Ubuntu)"` -> `("Apache", "2.4.57")`. None when the name is not a product name."""
    tokens = value.split()
    if not tokens:
        return None
    name, _, version = tokens[0].partition("/")
    name = name.strip()
    if not _PRODUCT_NAME.match(name):
        return None
    version = version.strip()
    return name, (version if _PRODUCT_VERSION.match(version) else None)


def split_generator(value: str) -> tuple[str, str | None] | None:
    """`"WordPress 6.4.1"` -> `("WordPress", "6.4.1")`."""
    text = " ".join(value.split())
    if not text:
        return None
    name, _, version = text.rpartition(" ")
    if name and _PRODUCT_VERSION.match(version):
        candidate = name.strip()
        if _PRODUCT_NAME.match(candidate):
            return candidate, version
    return (text, None) if _PRODUCT_NAME.match(text) else None


def _library(url: str) -> tuple[str, str | None] | None:
    path = urlsplit(url).path
    filename = path.rsplit("/", 1)[-1]
    match = _LIBRARY.match(filename)
    if not match:
        return None
    return _LIBRARY_NAMES[match.group("name").lower()], match.group("version")
