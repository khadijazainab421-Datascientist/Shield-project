"""The assessment runner: scope validation, job order, budgets, cancellation, and deadlines.

Nothing here reaches the network: names are resolved by a recorded resolver and
every connection goes to a local fixture server through the injected connect
function. A test that expects a refusal passes a connect function that fails
the test if it is called at all.
"""

from __future__ import annotations

import itertools
import socket
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta

import pytest

from app.core.constants import MAX_ASSESSMENT_HOSTNAMES
from app.scanner.checks import CHECKS, GROUP_ORDER, CheckGroup
from app.scanner.checks import content as content_group
from app.scanner.checks import dns as dns_group
from app.scanner.errors import EgressDenied, ScanCancelled, ScannerError
from app.scanner.models import INFRASTRUCTURE_OBSERVATION, Budgets, Scope, Target
from app.scanner.rules import CATALOG_VERSION
from app.scanner.runner import RecordingProgress, run_assessment
from tests.support.certs import server_context, shared_ca, trusted_context
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import (
    FakeResolver,
    dual_connect,
    loopback_policy,
    not_assessed_rules,
    rule_ids,
    secure_headers,
)

StartServer = Callable[..., FixtureServer]
HOSTS = ("example.com", "www.example.com")
PAGE = "<html><head><title>Home</title></head><body><h1>Home</h1></body></html>"
STARTED = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)


class FakeClock:
    """A monotonic clock that returns `base + offset` for each given offset, repeating the last.

    The base is a fixed number, 2**31 s: about 68 years of uptime, so above any
    real monotonic reading, which keeps the guarded client's own timeouts (they
    read the real clock) consistent with the runner's deadline. A fixed base
    also makes the whole-second offsets used here exact: an offset of 3.0
    always measures 3000 ms, while a real-clock base can round `base + offset`
    down at a power of two and measure 2999 ms.
    """

    def __init__(self, *offsets: float) -> None:
        self._base = 2.0**31
        self._offsets = offsets
        self.calls = 0

    def __call__(self) -> float:
        offset = self._offsets[min(self.calls, len(self._offsets) - 1)]
        self.calls += 1
        return self._base + offset


class DeadlineClock:
    """A real-time clock that jumps forward once the HTTPS group of a hostname has reported."""

    def __init__(self, progress: RecordingProgress, offset: float) -> None:
        self._progress = progress
        self._offset = offset
        self._base = time.monotonic()

    def __call__(self) -> float:
        reported = any(job.check_group == "https" and job.status != "skipped" for job in self._progress.jobs)
        return self._base + (self._offset if reported else 0.0)


def _records(hosts: Sequence[str] = HOSTS) -> dict[tuple[str, str], list[str]]:
    records: dict[tuple[str, str], list[str]] = {}
    for host in hosts:
        records[(host, "SOA")] = [host]
        records[(host, "TXT")] = ["v=spf1 -all"]
        records[(f"_dmarc.{host}", "TXT")] = ["v=DMARC1; p=reject"]
        records[(host, "CAA")] = ['0 issue "letsencrypt.org"']
        records[(host, "DNSKEY")] = ["flags=257 protocol=3 algorithm=13"]
    return records


class Harness:
    """A fixture-backed assessment: two hostnames, HTTPS and port 80."""

    def __init__(self, start_server: StartServer) -> None:
        leaf = shared_ca().issue(
            *HOSTS,
            not_before=STARTED - timedelta(days=1),
            not_after=STARTED + timedelta(days=365),
        )
        self.tls = start_server(ssl_context=server_context([leaf]))
        self.plain = start_server()
        for host in HOSTS:
            self.tls.route("/", Reply.html(PAGE, **secure_headers()), host=host)
            self.tls.route("/robots.txt", Reply.text("User-agent: *\n"), host=host)
            self.tls.route("/.well-known/security.txt", Reply.text("Contact: mailto:security@example.com\n"), host=host)
            self.plain.route("/", Reply.redirect(f"https://{host}/"), host=host)
        self.connections: list[tuple[str, int]] = []

        def connect(address: str, port: int, timeout: float | None) -> socket.socket:
            self.connections.append((address, port))
            return dual_connect(self.tls, self.plain)(address, port, timeout)

        self.connect = connect
        self.resolver = FakeResolver(
            addresses={host: ["127.0.0.1"] for host in HOSTS},
            records=_records(),
        )

    def run(self, hosts: Sequence[str] = HOSTS, **kwargs: object) -> object:
        targets = [Target(host) for host in hosts]
        scope = Scope(tuple(hosts))
        options: dict[str, object] = {
            "scope": scope,
            "resolver": self.resolver,
            "policy": loopback_policy(),
            "connect": self.connect,
            "ssl_context": trusted_context(),
            "tls_ca_data": shared_ca().pem,
            "now": lambda: STARTED,
        }
        options.update(kwargs)
        return run_assessment(targets, **options)  # type: ignore[arg-type]


@pytest.fixture()
def harness(start_server: StartServer) -> Harness:
    return Harness(start_server)


def _never_called(address: str, port: int, timeout: float | None) -> socket.socket:
    raise AssertionError("a connection was made before the request was validated")


# --------------------------------------------------------------- a full run


def test_a_complete_assessment_of_two_hostnames(harness: Harness) -> None:
    result = harness.run()

    assert [host.hostname for host in result.hosts] == list(HOSTS)
    for host in result.hosts:
        assert host.https_available is True
        assert host.final_url == f"https://{host.hostname}/"
        assert host.assessed_url == f"https://{host.hostname}/"
        assert rule_ids(host) == set()
        assert not_assessed_rules(host) == {"TLS-012": "client_cannot_offer"}
        assert [(job.check_group, job.status) for job in host.jobs] == [(group, "completed") for group in GROUP_ORDER]
    assert result.rule_catalog_version == CATALOG_VERSION
    assert result.started_at == result.finished_at == STARTED
    assert result.truncated_by_deadline is False


def test_the_request_budget_is_four_chains_per_hostname(harness: Harness) -> None:
    result = harness.run(("example.com",))

    assert result.http_requests == 4
    targets = sorted(request.target for request in harness.tls.requests)
    assert targets == ["/", "/.well-known/security.txt", "/robots.txt"]
    assert [request.target for request in harness.plain.requests] == ["/"]


def test_every_connection_is_one_request_or_one_handshake(harness: Harness) -> None:
    result = harness.run(("example.com",))

    assert len(harness.connections) == result.http_requests + result.tls_handshakes
    assert {port for _, port in harness.connections} == {80, 443}
    assert {address for address, _ in harness.connections} == {"127.0.0.1"}


def test_a_smaller_request_budget_leaves_the_last_fetch_not_assessed(harness: Harness) -> None:
    result = harness.run(("example.com",), budgets=Budgets(max_requests_per_host=3))

    assert result.http_requests == 3
    assert not_assessed_rules(result)["CFG-001"] == "fetch_failed:request_budget_exhausted"


def test_the_progress_sink_receives_every_job_in_order(harness: Harness) -> None:
    progress = RecordingProgress()

    harness.run(progress=progress)

    assert [(job.host, job.check_group) for job in progress.jobs] == [
        (host, group) for host in HOSTS for group in GROUP_ORDER
    ]
    assert {job.status for job in progress.jobs} == {"completed"}
    assert all(job.duration_ms >= 0 for job in progress.jobs)


def test_the_progress_sink_is_told_when_each_group_starts(harness: Harness) -> None:
    progress = RecordingProgress()

    harness.run(progress=progress)

    # One start for every group that ran, in the same order as the results.
    assert progress.begun == [(job.host, job.check_group) for job in progress.jobs]


def test_a_group_that_does_not_run_is_never_reported_as_started(harness: Harness) -> None:
    progress = RecordingProgress()

    with pytest.raises(ScanCancelled):
        harness.run(("example.com",), progress=progress, cancel=lambda: True)

    assert progress.begun == []
    assert {job.status for job in progress.jobs} == {"skipped"}


def test_a_sink_without_a_started_method_still_receives_every_result(harness: Harness) -> None:
    class Minimal:
        def __init__(self) -> None:
            self.jobs: list[object] = []

        def update(self, job: object) -> None:
            self.jobs.append(job)

    progress = Minimal()

    harness.run(("example.com",), progress=progress)  # type: ignore[arg-type]

    assert len(progress.jobs) == len(GROUP_ORDER)


def test_the_scope_may_be_written_in_another_case(harness: Harness) -> None:
    result = run_assessment(
        [Target("example.com")],
        scope=Scope(("EXAMPLE.COM",)),
        resolver=harness.resolver,
        policy=loopback_policy(),
        connect=harness.connect,
        ssl_context=trusted_context(),
        tls_ca_data=shared_ca().pem,
    )

    assert result.hosts[0].hostname == "example.com"


# ----------------------------------------------------------- scope refusals


@pytest.mark.parametrize(
    ("targets", "scope", "reason"),
    [
        ([], Scope(()), "empty_scope"),
        ([Target("example.com", scheme="http")], Scope(("example.com",)), "unsupported_scheme"),
        ([Target("Example.com")], Scope(("example.com",)), "unnormalized_hostname"),
        ([Target("example.com.")], Scope(("example.com",)), "unnormalized_hostname"),
        ([Target("example.com"), Target("example.com")], Scope(("example.com",)), "duplicate_target"),
        ([Target("example.com")], Scope(("other.example",)), "target_out_of_scope"),
        ([Target("example.com")], Scope(("example.com", "www.example.com")), "scope_mismatch"),
        ([Target("example.com")], Scope(()), "target_out_of_scope"),
        ([Target("127.0.0.1")], Scope(("127.0.0.1",)), "ip_literal"),
        ([Target("localhost")], Scope(("localhost",)), "invalid_hostname"),
        (
            [Target(host) for host in ("a.example", "b.example", "c.example", "d.example", "e.example")],
            Scope(("a.example", "b.example", "c.example", "d.example", "e.example")),
            "scope_too_large",
        ),
    ],
)
def test_a_target_or_scope_that_is_not_exactly_the_approved_list_is_refused(
    targets: list[Target], scope: Scope, reason: str
) -> None:
    with pytest.raises(ScannerError) as raised:
        run_assessment(targets, scope=scope, resolver=FakeResolver(), connect=_never_called)
    assert raised.value.reason == reason


def test_the_hostname_limit_is_the_configured_constant() -> None:
    hosts = tuple(f"h{index}.example" for index in range(MAX_ASSESSMENT_HOSTNAMES + 1))
    with pytest.raises(ScannerError) as raised:
        run_assessment(
            [Target(host) for host in hosts],
            scope=Scope(hosts),
            resolver=FakeResolver(),
            connect=_never_called,
        )
    assert raised.value.reason == "scope_too_large"


# ------------------------------------------------------ no scope expansion


def test_a_redirect_to_an_unlisted_hostname_is_not_followed(harness: Harness) -> None:
    harness.tls.route("/", Reply.redirect("https://evil.example/"), host="example.com")

    result = harness.run(("example.com",))

    assert len(result.hosts) == 1
    assert result.hosts[0].https_available is True
    assert result.hosts[0].final_url == "https://example.com/"
    assert not_assessed_rules(result)["HTTP-003"] == "redirect_not_followed:cross_host_out_of_scope"
    assert ("evil.example", "A/AAAA") not in harness.resolver.queries
    assert {request.host for request in harness.tls.requests} == {"example.com"}


# ----------------------------------------------------------- DNS and egress


def test_a_hostname_that_does_not_resolve_is_not_assessed(harness: Harness) -> None:
    harness.resolver = FakeResolver(errors={("A", "example.com"): "nxdomain"})
    progress = RecordingProgress()

    result = harness.run(("example.com",), progress=progress)

    assert result.hosts[0].https_available is None
    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == {
        rule_id: "resolution_failed:nxdomain" for group in GROUP_ORDER for rule_id in CHECKS[group].rules
    }
    assert [(job.check_group, job.status, job.error) for job in progress.jobs] == [
        (group, "not_assessed", "resolution_failed:nxdomain") for group in GROUP_ORDER
    ]
    assert harness.connections == []
    assert result.http_requests == 0
    assert result.tls_handshakes == 0


def test_a_private_address_stops_the_assessment_before_any_connection(harness: Harness) -> None:
    harness.resolver = FakeResolver(addresses={"example.com": ["10.0.0.5"]}, records=_records())
    progress = RecordingProgress()

    with pytest.raises(EgressDenied) as raised:
        harness.run(("example.com",), progress=progress, policy=None)

    assert raised.value.reason == "denied_address_range"
    assert harness.connections == []
    assert [(job.check_group, job.status, job.error) for job in progress.jobs] == [
        (group, "skipped", "egress_denied") for group in GROUP_ORDER
    ]


def test_a_loopback_answer_is_refused_by_the_production_policy(harness: Harness) -> None:
    from app.scanner.egress.policy import EgressPolicy

    with pytest.raises(EgressDenied):
        harness.run(("example.com",), policy=EgressPolicy())


# ------------------------------------------------------------------ budgets


def test_the_tls_handshake_budget_fails_only_the_tls_group(harness: Harness) -> None:
    result = harness.run(("example.com",), budgets=Budgets(max_tls_handshakes_per_host=2))

    statuses = {job.check_group: job.status for job in result.hosts[0].jobs}
    assert statuses["tls"] == "failed"
    assert result.hosts[0].jobs[1].error == "budget_exhausted"
    assert {group: status for group, status in statuses.items() if group != "tls"} == dict.fromkeys(
        (group for group in GROUP_ORDER if group != "tls"), "completed"
    )
    assert result.tls_handshakes == 2


def test_the_dns_query_budget_leaves_the_dns_group_not_assessed(harness: Harness) -> None:
    result = harness.run(("example.com",), budgets=Budgets(max_dns_queries_per_host=1))

    statuses = {job.check_group: job.status for job in result.hosts[0].jobs}
    assert statuses["dns"] == "not_assessed"
    reasons = not_assessed_rules(result)
    assert {rule_id: reason for rule_id, reason in reasons.items() if rule_id in dns_group.RULES} == {
        rule_id: f"{name}_lookup_budget_exhausted"
        for rule_id, name in (
            ("DNS-001", "spf"),
            ("DNS-002", "spf"),
            ("DNS-003", "spf"),
            ("DNS-004", "dmarc"),
            ("DNS-005", "dmarc"),
            ("DNS-006", "caa"),
            ("DNS-007", "dnskey"),
        )
    }


def test_a_group_that_fails_does_not_stop_the_others(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(ctx: object) -> object:
        raise ScannerError("unexpected_failure", "the group could not run")

    monkeypatch.setitem(CHECKS, "content", CheckGroup("content", content_group.RULES, broken))

    result = harness.run(("example.com",))

    jobs = {job.check_group: job for job in result.hosts[0].jobs}
    assert (jobs["content"].status, jobs["content"].error) == ("failed", "unexpected_failure")
    assert jobs["metadata"].status == "completed"
    assert jobs["dns"].status == "completed"


# ------------------------------------------------------------- cancellation


def test_cancellation_before_the_start_skips_every_group(harness: Harness) -> None:
    progress = RecordingProgress()

    with pytest.raises(ScanCancelled):
        harness.run(("example.com",), progress=progress, cancel=lambda: True)

    assert harness.connections == []
    assert [(job.check_group, job.status, job.error) for job in progress.jobs] == [
        (group, "skipped", "cancelled") for group in GROUP_ORDER
    ]


def test_cancellation_between_groups_skips_the_rest(harness: Harness) -> None:
    calls = itertools.count()
    progress = RecordingProgress()

    with pytest.raises(ScanCancelled) as raised:
        harness.run(("example.com",), progress=progress, cancel=lambda: next(calls) >= 2)

    assert "example.com/tls" in str(raised.value)
    assert [(job.check_group, job.status) for job in progress.jobs] == [
        ("https", "completed"),
        *[(group, "skipped") for group in GROUP_ORDER[1:]],
    ]
    assert [job.error for job in progress.jobs[1:]] == ["cancelled"] * 6


def test_cancellation_before_the_second_hostname_leaves_the_first_result_unused(harness: Harness) -> None:
    calls = itertools.count()
    progress = RecordingProgress()

    with pytest.raises(ScanCancelled):
        harness.run(progress=progress, cancel=lambda: next(calls) >= 8)

    assert [(job.host, job.status) for job in progress.jobs] == [
        *[("example.com", "completed")] * 7,
        *[("www.example.com", "skipped")] * 7,
    ]


# ----------------------------------------------------------------- deadline


def test_an_expired_deadline_skips_every_group(harness: Harness) -> None:
    progress = RecordingProgress()

    result = harness.run(("example.com",), progress=progress, clock=FakeClock(0.0, 1000.0))

    assert result.truncated_by_deadline is True
    assert harness.connections == []
    assert [(job.check_group, job.status, job.error) for job in progress.jobs] == [
        (group, "skipped", "deadline_exceeded") for group in GROUP_ORDER
    ]


def test_a_deadline_that_passes_mid_host_truncates_the_assessment(harness: Harness) -> None:
    progress = RecordingProgress()

    result = harness.run(progress=progress, clock=DeadlineClock(progress, 1000.0))

    assert result.truncated_by_deadline is True
    first, second = result.hosts
    assert [(job.check_group, job.status) for job in first.jobs] == [("https", "completed")] + [
        (group, "skipped") for group in GROUP_ORDER[1:]
    ]
    assert [(job.host, job.status, job.error) for job in second.jobs] == [
        ("www.example.com", "skipped", "deadline_exceeded") for _ in GROUP_ORDER
    ]
    assert result.http_requests == 2  # the landing page and port 80 of the first hostname only


def test_the_deadline_is_the_budget_for_the_first_host_plus_the_extra_host_allowance(harness: Harness) -> None:
    # One hostname has 120 s; two have 120 s plus 60 s. A clock that jumps to
    # 121 s after the first group therefore truncates the first and not the second.
    one_progress = RecordingProgress()
    one = harness.run(("example.com",), progress=one_progress, clock=DeadlineClock(one_progress, 121.0))
    assert one.truncated_by_deadline is True
    assert [job.status for job in one.hosts[0].jobs] == ["completed"] + ["skipped"] * 6

    two_progress = RecordingProgress()
    two = harness.run(progress=two_progress, clock=DeadlineClock(two_progress, 121.0))
    assert two.truncated_by_deadline is False
    assert all(job.status == "completed" for host in two.hosts for job in host.jobs)


def test_the_result_records_when_the_assessment_ran(harness: Harness) -> None:
    # `now` is read when the assessment starts, once per hostname, and when it finishes.
    stamps = itertools.chain([STARTED, STARTED], itertools.repeat(STARTED + timedelta(seconds=3)))
    result = harness.run(("example.com",), now=lambda: next(stamps), clock=FakeClock(0.0, 3.0))

    assert result.started_at == STARTED
    assert result.finished_at == STARTED + timedelta(seconds=3)
    assert result.duration_ms == 3000


def test_the_record_of_the_server_needs_no_connection_of_its_own(harness: Harness) -> None:
    result = harness.run()
    for host in result.hosts:
        record = host.observations[0]
        assert (record.host, record.kind) == (host.hostname, INFRASTRUCTURE_OBSERVATION)
        assert record.detail["addresses"] == ["127.0.0.1"]
        assert {item["port"]: item["state"] for item in record.detail["ports"]} == {80: "open", 443: "open"}
        assert record.detail["certificate"]["fingerprint_sha256"]
        assert "TLSv1.3" in record.detail["tls_versions"]


def test_a_host_whose_checks_never_ran_has_no_record_of_its_server(harness: Harness) -> None:
    result = harness.run(clock=FakeClock(0.0, 0.0, 10_000.0))
    assert [item for host in result.hosts for item in host.observations] == []
