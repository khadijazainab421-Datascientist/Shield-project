"""The cookie group: CKI-001, CKI-002, CKI-003.

Every rule is exercised once where it fires and once where it stays silent.
The group's promises are tested too: the cookie value is never stored, a
cookie's name never changes a severity, and a documented non-session cookie
produces an observation instead of a finding.
"""

from __future__ import annotations

import json
from collections.abc import Callable

from app.scanner.checks import cookies
from app.scanner.checks.base import GroupResult
from app.scanner.rules import get_rule
from app.scanner.rules.cookie_names import COOKIE_NAME_LIST_VERSION, OTHER, SESSION_LIKE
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


def _reply(*set_cookies: str) -> Reply:
    headers = (
        ("Content-Type", "text/html; charset=utf-8"),
        *tuple(secure_headers().items()),
        *(("Set-Cookie", value) for value in set_cookies),
    )
    return Reply(headers=headers, body=PAGE.encode())


def _run(start_server: StartServer, *set_cookies: str) -> GroupResult:
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = context_with_landing(HOST, server, resolver_for(HOST), _reply(*set_cookies))
    return cookies.run(ctx)


# ------------------------------------------------------------------- CKI-001


@covers("CKI-001", "fires")
def test_cki_001_fires_without_the_secure_attribute(start_server: StartServer) -> None:
    result = _run(start_server, "sid=secret-value; HttpOnly; SameSite=Lax")

    finding = assert_fires(result, "CKI-001")
    assert finding.discriminator == "sid"
    assert finding.evidence["cookie"] == "sid"
    assert finding.evidence["attributes_present"] == ["httponly", "samesite"]
    assert finding.evidence["attributes_absent"] == ["secure"]
    assert finding.evidence["classification"] == SESSION_LIKE
    assert finding.evidence["purpose_verified"] is False
    assert finding.evidence["list_version"] == COOKIE_NAME_LIST_VERSION
    assert finding.evidence["review_note"] == "a session-like name is a reason to review, not proof"
    assert_silent(result, "CKI-002")
    assert_silent(result, "CKI-003")


@covers("CKI-001", "silent")
def test_cki_001_is_silent_with_the_secure_attribute(start_server: StartServer) -> None:
    result = _run(start_server, "sid=secret-value; Secure; HttpOnly; SameSite=Lax")

    assert rule_ids(result) == set()


# ------------------------------------------------------------------- CKI-002


@covers("CKI-002", "fires")
def test_cki_002_fires_without_the_httponly_attribute(start_server: StartServer) -> None:
    result = _run(start_server, "sid=secret-value; Secure; SameSite=Strict")

    finding = assert_fires(result, "CKI-002")
    assert finding.evidence["attributes_present"] == ["samesite", "secure"]
    assert finding.evidence["attributes_absent"] == ["httponly"]
    assert_silent(result, "CKI-001")
    assert_silent(result, "CKI-003")


@covers("CKI-002", "silent")
def test_cki_002_is_silent_with_the_httponly_attribute(start_server: StartServer) -> None:
    assert_silent(_run(start_server, "sid=secret-value; Secure; HttpOnly; SameSite=Lax"), "CKI-002")


# ------------------------------------------------------------------- CKI-003


@covers("CKI-003", "fires")
def test_cki_003_fires_without_the_samesite_attribute(start_server: StartServer) -> None:
    result = _run(start_server, "sid=secret-value; Secure; HttpOnly")

    finding = assert_fires(result, "CKI-003")
    assert finding.evidence["attributes_present"] == ["httponly", "secure"]
    assert finding.evidence["attributes_absent"] == ["samesite"]
    assert finding.evidence["samesite"] is None
    assert_silent(result, "CKI-001")
    assert_silent(result, "CKI-002")


@covers("CKI-003", "fires")
def test_cki_003_fires_when_the_samesite_value_is_not_one_a_browser_acts_on(start_server: StartServer) -> None:
    for value in ("SameSite=whatever", "SameSite", "SameSite="):
        result = _run(start_server, f"sid=secret-value; Secure; HttpOnly; {value}")
        finding = assert_fires(result, "CKI-003")
        assert finding.evidence["samesite"] in {"whatever", None}


@covers("CKI-003", "silent")
def test_cki_003_is_silent_with_a_recognised_samesite_value(start_server: StartServer) -> None:
    for value in ("Strict", "Lax", "None", "lax"):
        result = _run(start_server, f"sid=secret-value; Secure; HttpOnly; SameSite={value}")
        assert rule_ids(result) == set(), value


# ------------------------------------------------------------------ promises


def test_all_three_rules_fire_for_a_bare_cookie(start_server: StartServer) -> None:
    result = _run(start_server, "sid=secret-value")

    assert rule_ids(result) == {"CKI-001", "CKI-002", "CKI-003"}
    assert all(finding.evidence["attributes_present"] == [] for finding in result.findings)


def test_attribute_names_are_read_in_any_case(start_server: StartServer) -> None:
    result = _run(start_server, "sid=secret-value; SECURE; HttpOnly; samesite=LAX; Path=/; Max-Age=600")

    assert rule_ids(result) == set()


def test_the_cookie_value_is_never_stored(start_server: StartServer) -> None:
    result = _run(start_server, "sid=secret-value-9f3a; Secure")

    assert_fires(result, "CKI-002")
    stored = json.dumps([finding.evidence for finding in result.findings]) + json.dumps(
        [observation.detail for observation in result.observations]
    )
    assert "secret-value-9f3a" not in stored


def test_a_documented_non_session_cookie_is_an_observation_not_a_finding(start_server: StartServer) -> None:
    result = _run(start_server, "_ga=GA1.2.123; Path=/", "_gid=GA1.2.456; Path=/")

    assert rule_ids(result) == set()
    kinds = [observation.kind for observation in result.observations]
    assert kinds == ["known_non_session_cookie", "known_non_session_cookie"]
    first = result.observations[0].detail
    assert first["cookie"] == "_ga"
    assert first["vendor"] == "Google"
    assert first["product"] == "Google Analytics"
    assert first["documented_by"]
    assert first["list_version"] == COOKIE_NAME_LIST_VERSION


def test_a_documented_prefix_pattern_matches(start_server: StartServer) -> None:
    result = _run(start_server, "_gcl_au=1", "_hjSession_123=1", "cookieyes-consent=1", "optanonconsent=1")

    assert rule_ids(result) == set()
    assert len(result.observations) == 4


def test_a_name_that_is_not_on_any_list_is_informational_without_the_review_note(start_server: StartServer) -> None:
    result = _run(start_server, "cart=1")

    assert rule_ids(result) == {"CKI-001", "CKI-002", "CKI-003"}
    for finding in result.findings:
        assert finding.evidence["classification"] == OTHER
        assert finding.evidence["matched"] is None
        assert "review_note" not in finding.evidence


def test_every_cookie_finding_is_informational_whatever_the_name(start_server: StartServer) -> None:
    result = _run(start_server, "sid=1", "cart=2", "PHPSESSID=3", "my_session_id=4")

    assert len(result.findings) == 12
    for finding in result.findings:
        assert get_rule(finding.rule_id).severity == "info"
    classifications = {finding.evidence["classification"] for finding in result.findings}
    assert classifications == {SESSION_LIKE, OTHER}


def test_each_cookie_is_reported_separately(start_server: StartServer) -> None:
    result = _run(start_server, "a=1; Secure", "b=2; HttpOnly")

    assert [(finding.rule_id, finding.discriminator) for finding in result.findings] == [
        ("CKI-002", "a"),
        ("CKI-003", "a"),
        ("CKI-001", "b"),
        ("CKI-003", "b"),
    ]


def test_a_set_cookie_header_that_is_not_a_pair_is_an_observation(start_server: StartServer) -> None:
    result = _run(start_server, "not-a-pair", "=novalue", "sid=1; Secure; HttpOnly; SameSite=Lax")

    assert rule_ids(result) == set()
    assert [observation.kind for observation in result.observations] == [
        "set_cookie_not_parsed",
        "set_cookie_not_parsed",
    ]
    assert result.observations[0].detail == {"length": len("not-a-pair")}


def test_only_the_first_fifty_cookies_are_read(start_server: StartServer) -> None:
    result = _run(start_server, *(f"c{index}=1" for index in range(60)))

    assert len(result.findings) == 150
    names = {finding.discriminator for finding in result.findings}
    assert len(names) == 50
    assert "c49" in names and "c50" not in names


def test_a_long_cookie_name_is_truncated_in_the_evidence(start_server: StartServer) -> None:
    name = "n" * 150
    result = _run(start_server, f"{name}=1")

    finding = assert_fires(result, "CKI-001")
    assert finding.evidence["cookie"] == "n" * 100 + "…[truncated]"


def test_a_landing_page_without_cookies_is_an_observation(start_server: StartServer) -> None:
    result = _run(start_server)

    assert rule_ids(result) == set()
    assert [observation.kind for observation in result.observations] == ["no_cookies_set"]


def test_the_group_is_not_assessed_without_a_usable_landing_page(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = make_context(HOST, server, resolver_for(HOST))
    ctx.https_available = True
    ctx.landing_reason = "https_fetch_failed:timeout"

    result = cookies.run(ctx)

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == dict.fromkeys(cookies.RULES, "https_fetch_failed:timeout")
    assert result.observations == []
