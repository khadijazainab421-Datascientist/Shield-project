"""A small, dependency-free HTML reader for the content checks.

Only what the checks need is extracted: subresources (to find mixed content),
anchors and headings (to recognise a directory index), the generator meta tag,
script and stylesheet URLs (for technology metadata), and meta policies.

The parser is the standard library's `html.parser`. It never executes anything,
never resolves a URL, and bounds every list it collects.
"""

from __future__ import annotations

import codecs
import re
from dataclasses import dataclass
from html.parser import HTMLParser

MAX_ITEMS = 500
MAX_TEXT = 300

_URL_NOISE = re.compile(r"[\t\n\r\x00-\x1f\x7f]")

# (tag, attribute) pairs that load a subresource, and whether it can run code
# or style the page ("active", rule HTTP-005) or is only displayed ("passive",
# rule HTTP-006). `link` is handled separately because it depends on `rel`.
_ACTIVE_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "script": ("src",),
    "iframe": ("src",),
    "frame": ("src",),
    "embed": ("src",),
    "object": ("data",),
}
_PASSIVE_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "img": ("src", "srcset"),
    "video": ("src", "poster"),
    "audio": ("src",),
    "source": ("src",),
}
_ACTIVE_LINK_RELS = frozenset({"stylesheet", "preload", "modulepreload"})
_ACTIVE_PRELOAD_KINDS = frozenset({"script", "style", "font", "fetch", "worker", "embed", "object"})


@dataclass(frozen=True)
class Subresource:
    tag: str
    attribute: str
    url: str
    active: bool


@dataclass(frozen=True)
class HtmlDocument:
    ok: bool
    title: str = ""
    headings: tuple[str, ...] = ()
    subresources: tuple[Subresource, ...] = ()
    anchors: tuple[str, ...] = ()
    generator: str | None = None
    script_sources: tuple[str, ...] = ()
    stylesheets: tuple[str, ...] = ()
    meta_policies: tuple[str, ...] = ()


def _clean_url(value: str) -> str:
    """Strip whitespace and control characters the way a browser does before using a URL."""
    return _URL_NOISE.sub("", value).strip()


def _safe_charset(name: str | None) -> str | None:
    if not name:
        return None
    try:
        codec = codecs.lookup(name.strip())
    except (LookupError, ValueError):
        return None
    if codec.name.startswith(("utf-7", "utf-16", "utf-32")):
        return None
    return codec.name


def parse_html(body: bytes, charset: str | None = None) -> HtmlDocument:
    """Parse a capped response body. `ok` is False when the document could not be read."""
    encoding = _safe_charset(charset) or "utf-8"
    text = body.decode(encoding, "replace")
    parser = _Reader()
    try:
        parser.feed(text)
        parser.close()
    except Exception:  # malformed markup must never fail the assessment
        return HtmlDocument(ok=False)
    return parser.document()


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._title: list[str] = []
        self._headings: list[str] = []
        self._capture: str | None = None
        self._captured: list[str] = []
        self._subresources: list[Subresource] = []
        self._anchors: list[str] = []
        self._generator: str | None = None
        self._scripts: list[str] = []
        self._stylesheets: list[str] = []
        self._meta_policies: list[str] = []

    # ------------------------------------------------------------- HTMLParser

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._start(tag, attrs)
        if tag in ("title", "h1") and self._capture is None:
            self._capture = tag
            self._captured = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._start(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag != self._capture:
            return
        text = " ".join("".join(self._captured).split())[:MAX_TEXT]
        if tag == "title":
            self._title.append(text)
        else:
            self._headings.append(text)
        self._capture = None
        self._captured = []

    def handle_data(self, data: str) -> None:
        if self._capture is not None:
            self._captured.append(data)

    # ----------------------------------------------------------------- private

    def _start(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name.lower(): (value or "") for name, value in attrs}
        if tag == "a" and "href" in attributes and len(self._anchors) < MAX_ITEMS:
            self._anchors.append(_clean_url(attributes["href"])[:MAX_TEXT])
        elif tag == "meta":
            self._meta(attributes)
        elif tag == "link":
            self._link(attributes)
        for attribute in _ACTIVE_ATTRIBUTES.get(tag, ()):
            self._subresource(tag, attribute, attributes.get(attribute), active=True)
        for attribute in _PASSIVE_ATTRIBUTES.get(tag, ()):
            self._subresource(tag, attribute, attributes.get(attribute), active=False)

    def _meta(self, attributes: dict[str, str]) -> None:
        if attributes.get("name", "").strip().lower() == "generator" and self._generator is None:
            content = " ".join(attributes.get("content", "").split())[:MAX_TEXT]
            self._generator = content or None
        equivalent = attributes.get("http-equiv", "").strip().lower()
        if equivalent in ("content-security-policy", "content-security-policy-report-only"):
            content = attributes.get("content", "").strip()
            if content and len(self._meta_policies) < MAX_ITEMS:
                self._meta_policies.append(content[:MAX_TEXT])

    def _link(self, attributes: dict[str, str]) -> None:
        rels = set(attributes.get("rel", "").lower().split())
        href = attributes.get("href")
        if not href:
            return
        kind = attributes.get("as", "").strip().lower()
        active = (
            "stylesheet" in rels or "modulepreload" in rels or ("preload" in rels and kind in _ACTIVE_PRELOAD_KINDS)
        )
        if not (rels & _ACTIVE_LINK_RELS):
            return
        url = _clean_url(href)[:MAX_TEXT]
        if len(self._subresources) < MAX_ITEMS:
            self._subresources.append(Subresource("link", "href", url, active))
        if "stylesheet" in rels and len(self._stylesheets) < MAX_ITEMS:
            self._stylesheets.append(url)

    def _subresource(self, tag: str, attribute: str, value: str | None, *, active: bool) -> None:
        if not value:
            return
        if attribute == "srcset":
            urls = [candidate.split()[0] for candidate in value.split(",") if candidate.strip()]
        else:
            urls = [value]
        for raw in urls:
            url = _clean_url(raw)[:MAX_TEXT]
            if not url or len(self._subresources) >= MAX_ITEMS:
                continue
            self._subresources.append(Subresource(tag, attribute, url, active))
            if tag == "script" and attribute == "src" and len(self._scripts) < MAX_ITEMS:
                self._scripts.append(url)

    def document(self) -> HtmlDocument:
        return HtmlDocument(
            ok=True,
            title=self._title[0] if self._title else "",
            headings=tuple(self._headings),
            subresources=tuple(self._subresources),
            anchors=tuple(self._anchors),
            generator=self._generator,
            script_sources=tuple(self._scripts),
            stylesheets=tuple(self._stylesheets),
            meta_policies=tuple(self._meta_policies),
        )
