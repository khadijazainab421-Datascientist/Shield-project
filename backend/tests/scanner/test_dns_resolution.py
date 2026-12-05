"""DNS resolution behind one interface: the system resolver, the cache, and the budget."""

from __future__ import annotations

from typing import ClassVar

import dns.exception
import dns.resolver
import dns.rrset
import pytest

from app.scanner.egress.budget import BudgetedResolver
from app.scanner.egress.resolver import CachedResolver, DnsResolver
from app.scanner.errors import ResolutionError
from tests.support.scanner import FakeResolver


class _Answer:
    """What `dns.resolver.Resolver.resolve` returns: an answer whose record set is real dnspython data."""

    def __init__(self, rrset: dns.rrset.RRset | None) -> None:
        self.rrset = rrset


class _FakeResolver:
    """Stands in for `dns.resolver.Resolver`; answers from `answers` (record texts) or raises `errors`."""

    answers: ClassVar[dict[tuple[str, str], list[str]]] = {}
    errors: ClassVar[dict[tuple[str, str], Exception]] = {}
    calls: ClassVar[list[tuple[str, str, float, bool]]] = []

    def __init__(self) -> None:
        self.timeout = 0.0
        self.lifetime = 0.0

    def resolve(self, name: str, rtype: str, *, lifetime: float, raise_on_no_answer: bool) -> _Answer:
        type(self).calls.append((name, rtype, lifetime, raise_on_no_answer))
        error = type(self).errors.get((name, rtype))
        if error is not None:
            raise error
        texts = type(self).answers.get((name, rtype))
        if not texts:
            return _Answer(None)
        owner = name if name.endswith(".") else f"{name}."
        return _Answer(dns.rrset.from_text(owner, 300, "IN", rtype, *texts))


@pytest.fixture()
def fake_resolver(monkeypatch: pytest.MonkeyPatch) -> type[_FakeResolver]:
    _FakeResolver.answers = {}
    _FakeResolver.errors = {}
    _FakeResolver.calls = []
    monkeypatch.setattr(dns.resolver, "Resolver", _FakeResolver)
    return _FakeResolver


# ------------------------------------------------------------------- DnsResolver


def test_every_a_and_aaaa_record_is_returned(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.answers = {
        ("example.com", "A"): ["93.184.216.34", "93.184.216.35"],
        ("example.com", "AAAA"): ["2606:4700::1111"],
    }

    assert DnsResolver().addresses("example.com", 5.0) == ["93.184.216.34", "93.184.216.35", "2606:4700::1111"]
    assert fake_resolver.calls == [("example.com", "A", 5.0, False), ("example.com", "AAAA", 5.0, False)]


def test_a_name_with_only_ipv4_addresses_is_complete(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.answers = {("example.com", "A"): ["93.184.216.34"]}
    assert DnsResolver().addresses("example.com", 2.0) == ["93.184.216.34"]


def test_a_partial_answer_is_never_returned(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.answers = {("example.com", "A"): ["93.184.216.34"]}
    fake_resolver.errors = {("example.com", "AAAA"): dns.exception.Timeout()}

    with pytest.raises(ResolutionError) as raised:
        DnsResolver().addresses("example.com", 5.0)
    assert raised.value.reason == "timeout"


def test_a_name_that_does_not_exist_is_nxdomain(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.errors = {("example.com", "A"): dns.resolver.NXDOMAIN()}

    with pytest.raises(ResolutionError) as raised:
        DnsResolver().addresses("example.com", 5.0)
    assert raised.value.reason == "nxdomain"


def test_a_name_without_addresses_is_no_answer(fake_resolver: type[_FakeResolver]) -> None:
    with pytest.raises(ResolutionError) as raised:
        DnsResolver().addresses("example.com", 5.0)
    assert raised.value.reason == "no_answer"


@pytest.mark.parametrize("error", [dns.resolver.NoNameservers(), dns.exception.SyntaxError("bad name")])
def test_a_resolver_failure_is_reported_as_such(fake_resolver: type[_FakeResolver], error: Exception) -> None:
    fake_resolver.errors = {("example.com", "A"): error}

    with pytest.raises(ResolutionError) as raised:
        DnsResolver().addresses("example.com", 5.0)
    assert raised.value.reason == "resolver_error"


def test_a_missing_resolver_configuration_is_a_resolver_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse() -> None:
        raise dns.resolver.NoResolverConfiguration()

    monkeypatch.setattr(dns.resolver, "Resolver", refuse)

    with pytest.raises(ResolutionError) as raised:
        DnsResolver().addresses("example.com", 5.0)
    assert raised.value.reason == "resolver_error"


def test_records_of_a_name_or_type_that_does_not_exist_are_an_empty_list(
    fake_resolver: type[_FakeResolver],
) -> None:
    fake_resolver.errors = {
        ("example.com", "TXT"): dns.resolver.NXDOMAIN(),
        ("other.example", "TXT"): dns.resolver.NoAnswer(),
    }

    resolver = DnsResolver()
    assert resolver.records("example.com", "TXT", 5.0) == []
    assert resolver.records("other.example", "TXT", 5.0) == []


def test_a_txt_value_split_across_strings_is_joined(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.answers = {
        ("example.com", "TXT"): ['"v=spf1 include:_spf.example." "com -all"', '"\\255\\254"'],
    }

    assert DnsResolver().records("example.com", "TXT", 5.0) == ["v=spf1 include:_spf.example.com -all", "\ufffd\ufffd"]


def test_caa_dnskey_and_soa_records_are_formatted(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.answers = {
        ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
        ("example.com", "DNSKEY"): ["257 3 13 YWJjZGVm"],
        ("example.com", "SOA"): ["ns1.example.com. hostmaster.example.com. 2026120301 7200 3600 1209600 3600"],
        ("WWW.Example.COM", "SOA"): ["ns1.example.com. hostmaster.example.com. 2026120301 7200 3600 1209600 3600"],
        ("example.com", "MX"): ["10 mail.example.com."],
    }
    resolver = DnsResolver()

    assert resolver.records("example.com", "CAA", 5.0) == ['0 issue "letsencrypt.org"']
    assert resolver.records("example.com", "DNSKEY", 5.0) == ["flags=257 protocol=3 algorithm=13"]
    # The owner name of the SOA record is the zone apex; the record data has no name of its own.
    assert resolver.records("example.com", "SOA", 5.0) == ["example.com"]
    assert resolver.records("WWW.Example.COM", "SOA", 5.0) == ["www.example.com"]
    assert resolver.records("example.com", "MX", 5.0) == ["10 mail.example.com."]


def test_a_record_lookup_timeout_is_reported(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.errors = {("example.com", "TXT"): dns.exception.Timeout()}

    with pytest.raises(ResolutionError) as raised:
        DnsResolver().records("example.com", "TXT", 1.5)
    assert raised.value.reason == "timeout"
    assert fake_resolver.calls == [("example.com", "TXT", 1.5, False)]


def test_every_lookup_is_counted(fake_resolver: type[_FakeResolver]) -> None:
    fake_resolver.answers = {("example.com", "A"): ["93.184.216.34"]}
    resolver = DnsResolver()
    resolver.addresses("example.com", 5.0)
    resolver.records("example.com", "TXT", 5.0)
    assert resolver.query_count == 3


# ----------------------------------------------------------------- CachedResolver


def test_addresses_are_resolved_once_per_hostname() -> None:
    inner = FakeResolver(addresses={"example.com": ["93.184.216.34"], "other.example": ["1.1.1.1"]})
    cached = CachedResolver(inner)

    assert cached.addresses("example.com", 5.0) == ["93.184.216.34"]
    assert cached.addresses("example.com", 5.0) == ["93.184.216.34"]
    assert cached.addresses("other.example", 5.0) == ["1.1.1.1"]
    assert inner.queries == [("example.com", "A/AAAA"), ("other.example", "A/AAAA")]
    assert cached.query_count == 2


def test_a_cached_answer_is_a_copy() -> None:
    inner = FakeResolver(addresses={"example.com": ["93.184.216.34"]})
    cached = CachedResolver(inner)

    first = cached.addresses("example.com", 5.0)
    first.append("127.0.0.1")

    assert cached.addresses("example.com", 5.0) == ["93.184.216.34"]


def test_record_lookups_are_not_cached() -> None:
    inner = FakeResolver(records={("example.com", "TXT"): ["v=spf1 -all"]})
    cached = CachedResolver(inner)

    assert cached.records("example.com", "TXT", 5.0) == ["v=spf1 -all"]
    assert cached.records("example.com", "TXT", 5.0) == ["v=spf1 -all"]
    assert inner.queries == [("example.com", "TXT"), ("example.com", "TXT")]


# ---------------------------------------------------------------- BudgetedResolver


def test_every_lookup_is_counted_against_the_budget() -> None:
    inner = FakeResolver(
        addresses={"example.com": ["93.184.216.34"]},
        records={("example.com", "TXT"): ["v=spf1 -all"]},
    )
    budgeted = BudgetedResolver(inner, 3)

    budgeted.addresses("example.com", 5.0)
    budgeted.records("example.com", "TXT", 5.0)
    assert budgeted.query_count == 2
    assert budgeted.remaining == 1


def test_the_budget_stops_further_lookups() -> None:
    inner = FakeResolver(records={("example.com", "TXT"): ["v=spf1 -all"]})
    budgeted = BudgetedResolver(inner, 2)

    budgeted.records("example.com", "TXT", 5.0)
    budgeted.records("example.com", "TXT", 5.0)
    with pytest.raises(ResolutionError) as raised:
        budgeted.records("example.com", "TXT", 5.0)
    assert raised.value.reason == "budget_exhausted"
    assert budgeted.query_count == 2
    assert inner.query_count == 2  # the refused lookup never reached the resolver
