"""The HTML reader: what it extracts, what it bounds, and what it refuses to do.

The reader never executes anything, never resolves a URL, and bounds every list
it collects. It is given untrusted bytes from the network, so malformed input
must not raise.
"""

from __future__ import annotations

import pytest

from app.scanner.html import MAX_ITEMS, MAX_TEXT, parse_html


def _urls(body: str, *, active: bool) -> list[str]:
    document = parse_html(body.encode())
    return [item.url for item in document.subresources if item.active is active]


def test_active_subresources_are_recognised() -> None:
    body = (
        "<script src='/a.js'></script>"
        "<iframe src='/f'></iframe>"
        "<frame src='/fr'></frame>"
        "<embed src='/e'>"
        "<object data='/o'></object>"
        "<link rel='stylesheet' href='/s.css'>"
        "<link rel='modulepreload' href='/m.js'>"
        "<link rel='preload' as='font' href='/f.woff2'>"
    )
    assert _urls(body, active=True) == ["/a.js", "/f", "/fr", "/e", "/o", "/s.css", "/m.js", "/f.woff2"]


def test_passive_subresources_are_recognised() -> None:
    body = (
        "<img src='/i.png'>"
        "<img srcset='/a.png 1x, /b.png 2x'>"
        "<video src='/v.mp4' poster='/p.jpg'></video>"
        "<audio src='/a.mp3'></audio>"
        "<source src='/s.webm'>"
        "<link rel='preload' as='image' href='/hero.png'>"
    )
    assert _urls(body, active=False) == [
        "/i.png",
        "/a.png",
        "/b.png",
        "/v.mp4",
        "/p.jpg",
        "/a.mp3",
        "/s.webm",
        "/hero.png",
    ]


def test_links_that_do_not_load_a_subresource_are_ignored() -> None:
    body = "<link rel='icon' href='/favicon.ico'><link rel='canonical' href='/page'><a href='/other'>other</a>"
    document = parse_html(body.encode())

    assert document.subresources == ()
    assert document.anchors == ("/other",)


def test_an_attribute_without_a_value_is_skipped() -> None:
    assert parse_html(b"<img src><script src></script>").subresources == ()


def test_tag_and_attribute_names_are_read_in_any_case() -> None:
    body = "<SCRIPT SRC='http://cdn.example/a.js'></SCRIPT><IMG SRC='http://cdn.example/i.png'>"
    assert _urls(body, active=True) == ["http://cdn.example/a.js"]
    assert _urls(body, active=False) == ["http://cdn.example/i.png"]


def test_whitespace_and_control_characters_are_removed_from_urls() -> None:
    body = "<img src='  http://cdn.example/i.png\n\t'>"
    assert _urls(body, active=False) == ["http://cdn.example/i.png"]


def test_urls_are_never_resolved() -> None:
    document = parse_html(b"<img src='../up.png'><a href='//other.example/x'>x</a>")

    assert document.subresources[0].url == "../up.png"
    assert document.anchors == ("//other.example/x",)


def test_the_title_and_headings_are_captured_and_bounded() -> None:
    body = "<html><head><title>  Index   of\n /uploads </title></head><body><h1>" + "x" * 500 + "</h1></body></html>"
    document = parse_html(body.encode())

    assert document.title == "Index of /uploads"
    assert len(document.headings[0]) == MAX_TEXT


def test_the_first_generator_meta_tag_is_kept() -> None:
    body = "<meta name='generator' content='WordPress 6.4.1'><meta name='GENERATOR' content='Other'>"
    assert parse_html(body.encode()).generator == "WordPress 6.4.1"

    assert parse_html(b"<meta name='generator' content='  '>").generator is None
    assert parse_html(b"<meta name='author' content='someone'>").generator is None


def test_meta_policies_are_collected() -> None:
    body = (
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'self'\">"
        "<meta http-equiv='content-security-policy-report-only' content='default-src none'>"
        "<meta http-equiv='refresh' content='0;url=/x'>"
    )
    assert len(parse_html(body.encode()).meta_policies) == 2


def test_script_and_stylesheet_urls_are_kept_for_technology_hints() -> None:
    body = "<script src='/js/app.js'></script><link rel='stylesheet' href='/css/site.css'>"
    document = parse_html(body.encode())

    assert document.script_sources == ("/js/app.js",)
    assert document.stylesheets == ("/css/site.css",)


def test_character_references_are_decoded() -> None:
    assert parse_html(b"<title>Tom &amp; Jerry</title>").title == "Tom & Jerry"


def test_the_declared_charset_is_used() -> None:
    body = "<title>café</title>".encode("iso-8859-1")
    assert parse_html(body, "ISO-8859-1").title == "café"
    assert parse_html(body).title == "caf\ufffd"  # the default is UTF-8, with replacement


@pytest.mark.parametrize("charset", ["utf-7", "UTF-16", "utf-32", "not-a-charset", "", None])
def test_a_charset_that_could_change_how_markup_is_read_is_ignored(charset: str | None) -> None:
    body = "<title>café</title>".encode()
    assert parse_html(body, charset).title == "café"


def test_every_list_is_bounded() -> None:
    body = "".join(f"<img src='/i{index}.png'><a href='/a{index}'>x</a>" for index in range(MAX_ITEMS + 200))
    document = parse_html(body.encode())

    assert len(document.subresources) == MAX_ITEMS
    assert len(document.anchors) == MAX_ITEMS


def test_a_long_url_is_truncated() -> None:
    document = parse_html(f"<img src='/{'x' * 1000}'>".encode())
    assert len(document.subresources[0].url) == MAX_TEXT


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<",
        b"<html><body><p>unclosed",
        b"<<<>>>",
        b"<img src='x' \"broken>",
        b"\x00\xff\xfe binary",
        b"<script>if (a < b) { document.write('<p>') }</script>",
    ],
)
def test_malformed_input_never_raises(body: bytes) -> None:
    document = parse_html(body)

    assert isinstance(document.ok, bool)
    assert isinstance(document.subresources, tuple)
