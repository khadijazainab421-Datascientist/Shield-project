"""The DNS group: DNS-001 to DNS-007.

Every rule is exercised once where it fires and once where it stays silent.
The group's boundaries are tested too: SPF and DMARC are read at the zone apex
only, the zone walk and the CAA walk are capped, no name outside the asset's
own zone is queried, and nothing is fetched over HTTP.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import cast

import pytest

from app.scanner.checks import dns
from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.egress.budget import BudgetedResolver
from app.scanner.models import Budgets, Scope, Target
from tests.support.scanner import FakeResolver, assert_fires, assert_silent, covers, not_assessed_rules, rule_ids

HOST = "example.com"
APEX_SOA = (HOST, "SOA")
SPF = (HOST, "TXT")
DMARC = (f"_dmarc.{HOST}", "TXT")
CAA = (HOST, "CAA")
DNSKEY = (HOST, "DNSKEY")

GOOD = {
    APEX_SOA: [HOST],
    SPF: ["v=spf1 -all"],
    DMARC: ["v=DMARC1; p=reject"],
    CAA: ['0 issue "letsencrypt.org"'],
    DNSKEY: ["flags=257 protocol=3 algorithm=13"],
}


def _run(
    host: str = HOST,
    records: dict[tuple[str, str], list[str]] | None = None,
    *,
    errors: dict[tuple[str, str], str] | None = None,
    budget: int | None = None,
) -> tuple[GroupResult, list[tuple[str, str]]]:
    """Run the group against a recorded resolver and return the result and the query log."""
    fake = FakeResolver(records=records or {}, errors=errors or {})
    resolver = BudgetedResolver(fake, budget) if budget is not None else fake
    ctx = CheckContext(
        target=Target(host),
        scope=Scope((host,)),
        client=cast(object, None),  # the group must never make an HTTP request
        resolver=resolver,
        tls=cast(object, None),  # and never a TLS handshake
        budgets=Budgets(),
        deadline=time.monotonic() + 60.0,
        now=datetime.now(UTC),
        cancelled=lambda: False,
    )
    return dns.run(ctx), list(fake.queries)


def _records(**overrides: list[str] | None) -> dict[tuple[str, str], list[str]]:
    values = dict(GOOD)
    for key, value in overrides.items():
        record = {"soa": APEX_SOA, "spf": SPF, "dmarc": DMARC, "caa": CAA, "dnskey": DNSKEY}[key]
        if value is None:
            values.pop(record, None)
        else:
            values[record] = value
    return values


# ------------------------------------------------------------------- DNS-001


@covers("DNS-001", "fires")
def test_dns_001_fires_without_an_spf_record() -> None:
    result, _ = _run(records=_records(spf=["google-site-verification=abc"]))

    finding = assert_fires(result, "DNS-001")
    assert finding.evidence == {"queried": HOST, "scope": "zone_apex", "txt_records_seen": 1}
    assert_silent(result, "DNS-002")
    assert_silent(result, "DNS-003")


@covers("DNS-001", "silent")
def test_dns_001_is_silent_with_an_spf_record() -> None:
    assert_silent(_run(records=_records())[0], "DNS-001")


# ------------------------------------------------------------------- DNS-002


@covers("DNS-002", "fires")
def test_dns_002_fires_when_the_policy_authorizes_everyone() -> None:
    for record, all_mechanism in (
        ("v=spf1 +all", "+all"),
        ("v=spf1 ?all", "?all"),
        ("v=spf1 all", "all"),
        ("v=spf1 ip4:203.0.113.0/24 all", "all"),
    ):
        result, _ = _run(records=_records(spf=[record]))
        finding = assert_fires(result, "DNS-002")
        assert finding.evidence["all"] == all_mechanism
        assert finding.evidence["record"] == record
        assert_silent(result, "DNS-003")


@covers("DNS-002", "fires")
def test_dns_002_fires_when_no_all_mechanism_ends_the_policy() -> None:
    result, _ = _run(records=_records(spf=["v=spf1 include:_spf.example.com ip4:203.0.113.0/24"]))

    finding = assert_fires(result, "DNS-002")
    assert finding.evidence["reason"] == "no_all_mechanism"
    assert_silent(result, "DNS-003")


@covers("DNS-002", "silent")
def test_dns_002_is_silent_for_a_hard_fail_policy() -> None:
    for record in ("v=spf1 -all", "v=spf1 include:_spf.example.com -all", "V=SPF1 -ALL"):
        result, _ = _run(records=_records(spf=[record]))
        assert_silent(result, "DNS-002")
        assert_silent(result, "DNS-003")


# ------------------------------------------------------------------- DNS-003


@covers("DNS-003", "fires")
def test_dns_003_fires_for_a_soft_fail_policy() -> None:
    result, _ = _run(records=_records(spf=["v=spf1 include:_spf.example.com ~all"]))

    finding = assert_fires(result, "DNS-003")
    assert finding.evidence["all"] == "~all"
    assert_silent(result, "DNS-002")


@covers("DNS-003", "silent")
def test_dns_003_is_silent_for_a_hard_fail_policy() -> None:
    assert_silent(_run(records=_records())[0], "DNS-003")


def test_an_spf_redirect_is_not_followed() -> None:
    result, queries = _run(records=_records(spf=["v=spf1 redirect=_spf.example.com"]))

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == {
        "DNS-002": "spf_redirect_not_followed",
        "DNS-003": "spf_redirect_not_followed",
    }
    assert ("_spf.example.com", "TXT") not in queries


def test_several_spf_records_are_not_judged() -> None:
    result, _ = _run(records=_records(spf=["v=spf1 -all", "v=spf1 +all"]))

    assert rule_ids(result) == set()
    assert result.observations[0].kind == "spf_multiple_records"
    assert result.observations[0].detail == {"queried": HOST, "count": 2}
    assert not_assessed_rules(result) == {
        "DNS-002": "spf_multiple_records",
        "DNS-003": "spf_multiple_records",
    }


# ------------------------------------------------------------------- DNS-004


@covers("DNS-004", "fires")
def test_dns_004_fires_without_a_dmarc_record() -> None:
    result, _ = _run(records=_records(dmarc=["not a dmarc record"]))

    finding = assert_fires(result, "DNS-004")
    assert finding.evidence == {"queried": f"_dmarc.{HOST}", "scope": "zone_apex", "txt_records_seen": 1}
    assert_silent(result, "DNS-005")


@covers("DNS-004", "silent")
def test_dns_004_is_silent_with_a_dmarc_record() -> None:
    assert_silent(_run(records=_records())[0], "DNS-004")


# ------------------------------------------------------------------- DNS-005


@covers("DNS-005", "fires")
def test_dns_005_fires_for_a_policy_of_none() -> None:
    result, _ = _run(records=_records(dmarc=["v=DMARC1; p=none; rua=mailto:dmarc@example.com"]))

    finding = assert_fires(result, "DNS-005")
    assert finding.evidence["policy"] == "none"
    assert finding.evidence["queried"] == f"_dmarc.{HOST}"


@covers("DNS-005", "silent")
def test_dns_005_is_silent_for_an_enforcing_policy() -> None:
    for policy in ("quarantine", "reject", "REJECT"):
        result, _ = _run(records=_records(dmarc=[f"v=DMARC1; p={policy}; sp=none"]))
        assert_silent(result, "DNS-005")
        assert_silent(result, "DNS-004")


def test_a_dmarc_record_without_a_usable_policy_is_not_judged() -> None:
    for record in ("v=DMARC1; rua=mailto:dmarc@example.com", "v=DMARC1; p=maybe", "v=DMARC1"):
        result, _ = _run(records=_records(dmarc=[record]))
        assert not_assessed_rules(result)["DNS-005"] == "dmarc_policy_missing_or_invalid", record


def test_several_dmarc_records_are_not_judged() -> None:
    result, _ = _run(records=_records(dmarc=["v=DMARC1; p=reject", "v=DMARC1; p=none"]))

    assert rule_ids(result) == set()
    assert result.observations[0].kind == "dmarc_multiple_records"
    assert not_assessed_rules(result)["DNS-005"] == "dmarc_multiple_records"


# ------------------------------------------------------------------- DNS-006


@covers("DNS-006", "fires")
def test_dns_006_fires_without_a_caa_record() -> None:
    result, queries = _run(records=_records(caa=None))

    finding = assert_fires(result, "DNS-006")
    assert finding.evidence == {"queried": [HOST], "records_seen": 0}
    assert queries.count((HOST, "CAA")) == 1


@covers("DNS-006", "silent")
def test_dns_006_is_silent_with_a_caa_record_at_the_apex() -> None:
    assert_silent(_run(records=_records())[0], "DNS-006")


@covers("DNS-006", "silent")
def test_dns_006_is_silent_with_a_caa_record_on_the_hostname() -> None:
    host = "www.example.com"
    result, queries = _run(host=host, records={**GOOD, (host, "CAA"): ['0 issue "letsencrypt.org"']})

    assert_silent(result, "DNS-006")
    assert queries.count((host, "CAA")) == 1
    assert (HOST, "CAA") not in queries  # the walk stops at the first record


# ------------------------------------------------------------------- DNS-007


@covers("DNS-007", "fires")
def test_dns_007_fires_without_dnssec() -> None:
    result, _ = _run(records=_records(dnskey=None))

    finding = assert_fires(result, "DNS-007")
    assert finding.evidence == {"queried": HOST, "records_seen": 0}


@covers("DNS-007", "silent")
def test_dns_007_is_silent_with_dnssec() -> None:
    assert_silent(_run(records=_records())[0], "DNS-007")


# ---------------------------------------------------------------- boundaries


def test_a_fully_configured_zone_raises_nothing() -> None:
    result, queries = _run(records=_records())

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == {}
    assert queries == [APEX_SOA, SPF, DMARC, CAA, DNSKEY]


def test_spf_and_dmarc_are_read_at_the_apex_only() -> None:
    host = "www.example.com"
    result, queries = _run(host=host, records=_records())

    assert rule_ids(result) == set()
    assert queries == [
        (host, "SOA"),
        (HOST, "SOA"),
        (HOST, "TXT"),
        (f"_dmarc.{HOST}", "TXT"),
        (host, "CAA"),
        (HOST, "CAA"),
        (HOST, "DNSKEY"),
    ]
    assert (host, "TXT") not in queries  # the hostname's own TXT records are never read


def test_no_name_outside_the_zone_is_queried() -> None:
    host = "a.b.c.d.example.com"
    _, queries = _run(host=host, records=_records())

    assert queries
    for name, _ in queries:
        assert name in (host, HOST) or name.endswith(f".{HOST}")


def test_the_zone_walk_is_capped_and_never_reaches_a_single_label_name() -> None:
    host = "a.b.c.d.e.f.g.example.com"
    result, queries = _run(host=host, records=_records())

    soa_queries = [name for name, rtype in queries if rtype == "SOA"]
    assert len(soa_queries) == dns.MAX_ZONE_WALK
    assert "example.com" not in soa_queries
    assert "com" not in soa_queries
    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == dict.fromkeys(dns.RULES, "zone_apex_not_found")

    short = "a.b.example.com"
    _, short_queries = _run(host=short, records={})
    assert [name for name, rtype in short_queries if rtype == "SOA"] == [short, "b.example.com", HOST]
    assert all(name != "com" for name, _ in short_queries)


def test_the_caa_walk_is_capped_and_ends_at_the_apex() -> None:
    host = "a.b.c.d.example.com"
    result, queries = _run(host=host, records=_records(caa=None))

    caa_queries = [name for name, rtype in queries if rtype == "CAA"]
    assert caa_queries == [host, "b.c.d.example.com", "c.d.example.com", HOST]
    assert len(caa_queries) == dns.MAX_CAA_QUERIES
    assert_fires(result, "DNS-006")


def test_a_zone_that_cannot_be_found_is_not_assessed() -> None:
    result, _ = _run(records={})

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == dict.fromkeys(dns.RULES, "zone_apex_not_found")


def test_an_soa_record_outside_the_hostname_is_not_a_zone() -> None:
    result, _ = _run(records={**GOOD, APEX_SOA: ["other.example"]})

    assert not_assessed_rules(result) == dict.fromkeys(dns.RULES, "zone_apex_not_found")


def test_a_failed_soa_lookup_is_not_assessed() -> None:
    result, _ = _run(records=_records(), errors={APEX_SOA: "timeout"})

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == dict.fromkeys(dns.RULES, "soa_lookup_timeout")


@pytest.mark.parametrize(
    ("record", "failed", "rules", "reason"),
    [
        (SPF, "timeout", ("DNS-001", "DNS-002", "DNS-003"), "spf_lookup_timeout"),
        (DMARC, "timeout", ("DNS-004", "DNS-005"), "dmarc_lookup_timeout"),
        (CAA, "resolver_error", ("DNS-006",), "caa_lookup_resolver_error"),
        (DNSKEY, "no_answer", ("DNS-007",), "dnskey_lookup_no_answer"),
    ],
)
def test_a_failed_lookup_leaves_its_rules_not_assessed(
    record: tuple[str, str], failed: str, rules: tuple[str, ...], reason: str
) -> None:
    result, _ = _run(records=_records(), errors={record: failed})

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == dict.fromkeys(rules, reason)


def test_the_dns_query_budget_stops_the_group_without_a_finding() -> None:
    result, queries = _run(records=_records(), budget=1)

    assert queries == [APEX_SOA]  # only the first lookup reached the resolver

    assert rule_ids(result) == set()
    reasons = not_assessed_rules(result)
    assert set(reasons) == set(dns.RULES)
    assert all(reason.endswith("budget_exhausted") for reason in reasons.values())
