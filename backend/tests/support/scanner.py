"""Helpers that wire the scanner to a local fixture server.

Nothing here reaches the network: names are resolved by `FakeResolver`, and
connections go to a `FixtureServer` on 127.0.0.1 through the guarded client's
injected connect function. The egress policy is the production policy with
loopback permitted for tests.
"""

from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from app.scanner.checks.base import CheckContext
from app.scanner.egress.client import SafeHttpClient
from app.scanner.egress.policy import AddressPolicy, EgressPolicy
from app.scanner.errors import ResolutionError
from app.scanner.models import Budgets, Scope, Target
from app.scanner.tls_probe import TlsProbe
from tests.support.certs import default_leaf, server_context, shared_ca, trusted_context
from tests.support.fixture_server import FixtureServer, Reply

LOOPBACK = "127.0.0.1"
PUBLIC = ["93.184.216.34"]

AddressAnswer = Sequence[str] | Callable[[str], Sequence[str]]


class FakeResolver:
    """A `Resolver` with recorded answers and recorded queries.

    `addresses` maps a hostname to its addresses, or to a callable that
    returns them (a different answer on every call models DNS rebinding).
    `records` maps `(name, rtype)` to its records; `errors` maps `(name, rtype)`
    to the reason of a `ResolutionError` (`("A", hostname)` for addresses).
    """

    def __init__(
        self,
        *,
        addresses: Mapping[str, AddressAnswer] | None = None,
        records: Mapping[tuple[str, str], Sequence[str]] | None = None,
        errors: Mapping[tuple[str, str], str] | None = None,
        default_addresses: AddressAnswer | None = None,
    ) -> None:
        self._addresses = dict(addresses or {})
        self._records = dict(records or {})
        self._errors = dict(errors or {})
        self._default = default_addresses
        self.queries: list[tuple[str, str]] = []

    @property
    def query_count(self) -> int:
        return len(self.queries)

    def addresses(self, hostname: str, timeout: float) -> list[str]:
        self.queries.append((hostname, "A/AAAA"))
        reason = self._errors.get(("A", hostname))
        if reason:
            raise ResolutionError(reason, hostname)
        answer = self._addresses.get(hostname, self._default)
        if callable(answer):
            answer = answer(hostname)
        if not answer:
            raise ResolutionError("nxdomain", hostname)
        return list(answer)

    def records(self, name: str, rtype: str, timeout: float) -> list[str]:
        self.queries.append((name, rtype))
        reason = self._errors.get((name, rtype))
        if reason:
            raise ResolutionError(reason, f"{rtype} {name}")
        return list(self._records.get((name, rtype), []))


def loopback_policy() -> EgressPolicy:
    """The production policy with loopback permitted, for the local fixture server."""
    return EgressPolicy(addresses=AddressPolicy(allow_loopback=True))


def resolver_for(*hostnames: str, address: str = LOOPBACK, **kwargs: object) -> FakeResolver:
    """A resolver that maps every given hostname to one loopback address."""
    return FakeResolver(addresses={hostname: [address] for hostname in hostnames}, **kwargs)  # type: ignore[arg-type]


ConnectFn = Callable[[str, int, "float | None"], socket.socket]


def make_client(
    server: FixtureServer,
    resolver: FakeResolver,
    *,
    budgets: Budgets | None = None,
    policy: EgressPolicy | None = None,
    ssl_context: ssl.SSLContext | None = None,
    connect: ConnectFn | None = None,
) -> SafeHttpClient:
    context = ssl_context if ssl_context is not None else (trusted_context() if server.tls else None)
    return SafeHttpClient(
        resolver=resolver,
        policy=policy or loopback_policy(),
        budgets=budgets or Budgets(),
        connect=connect or server.connect,
        ssl_context=context,
    )


def dual_connect(tls_server: FixtureServer, plain_server: FixtureServer | None = None) -> ConnectFn:
    """Connect HTTPS to one fixture server and HTTP to another (or refuse port 80)."""

    def connect(address: str, port: int, timeout: float | None) -> socket.socket:
        if port == 443:
            return tls_server.connect(address, port, timeout)
        if plain_server is None:
            raise ConnectionRefusedError("nothing listens on port 80")
        return plain_server.connect(address, port, timeout)

    return connect


def refusing_connect(reason: str = "connection_refused") -> ConnectFn:
    """A connect function that always fails, for targets that must not be reached."""

    def connect(address: str, port: int, timeout: float | None) -> socket.socket:
        if reason == "connection_refused":
            raise ConnectionRefusedError("the connection was refused")
        if reason == "timeout":
            raise TimeoutError("the connection timed out")
        raise OSError("the network is unreachable")

    return connect


def make_probe(
    hostname: str,
    server: FixtureServer,
    resolver: FakeResolver,
    *,
    budgets: Budgets | None = None,
    deadline: float | None = None,
    policy: EgressPolicy | None = None,
    ca_data: str | None = None,
    connect: ConnectFn | None = None,
) -> TlsProbe:
    """A TLS probe pinned to the address the policy validates for `hostname`."""
    addresses = resolver.addresses(hostname, 1.0)
    address = (policy or loopback_policy()).addresses.check(hostname, addresses)
    return TlsProbe(
        hostname=hostname,
        address=address,
        port=443,
        budgets=budgets or Budgets(),
        deadline=deadline,
        connect=connect or server.connect,
        ca_data=shared_ca().pem if ca_data is None else ca_data,
    )


def make_context(
    hostname: str,
    server: FixtureServer,
    resolver: FakeResolver,
    *,
    scope: Scope | None = None,
    budgets: Budgets | None = None,
    deadline: float | None = None,
    now: datetime | None = None,
    cancel: Callable[[], bool] | None = None,
    policy: EgressPolicy | None = None,
    ssl_context: ssl.SSLContext | None = None,
    ca_data: str | None = None,
    connect: ConnectFn | None = None,
) -> CheckContext:
    """A check context for one hostname, backed by the fixture server."""
    budgets = budgets or Budgets()
    return CheckContext(
        target=Target(hostname),
        scope=scope or Scope((hostname,)),
        client=make_client(server, resolver, budgets=budgets, policy=policy, ssl_context=ssl_context, connect=connect),
        resolver=resolver,
        tls=make_probe(
            hostname,
            server,
            resolver,
            budgets=budgets,
            deadline=deadline,
            policy=policy,
            ca_data=ca_data,
            connect=connect,
        ),
        budgets=budgets,
        deadline=deadline if deadline is not None else time.monotonic() + 60.0,
        now=now or datetime.now(UTC),
        cancelled=cancel or (lambda: False),
    )


def context_with_landing(
    hostname: str,
    server: FixtureServer,
    resolver: FakeResolver,
    reply: Reply,
    **kwargs: object,
) -> CheckContext:
    """A context whose landing page was fetched through the guarded client."""
    server.route("/", reply, host=hostname)
    ctx = make_context(hostname, server, resolver, **kwargs)  # type: ignore[arg-type]
    ctx.https_available = True
    ctx.landing = ctx.client.fetch(ctx.target.landing_url, scope=ctx.scope, deadline=ctx.deadline)
    ctx.landing_usable = True
    return ctx


def default_tls_context() -> ssl.SSLContext:
    """A server context that presents the valid certificate for example.com and www.example.com."""
    return server_context([default_leaf()])


def secure_headers() -> dict[str, str]:
    """Response headers that satisfy every header rule."""
    return {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Server": "fixture",
    }


def rule_ids(result: object) -> set[str]:
    """The rule ids of a `GroupResult`, a `HostResult`, or a `ScanResult`."""
    from app.scanner.checks.base import GroupResult
    from app.scanner.models import HostResult, ScanResult

    if isinstance(result, GroupResult):
        return {finding.rule_id for finding in result.findings}
    if isinstance(result, HostResult):
        return {finding.rule_id for finding in result.findings}
    if isinstance(result, ScanResult):
        return {finding.rule_id for host in result.hosts for finding in host.findings}
    raise TypeError(f"unsupported result: {type(result)!r}")


def not_assessed_rules(result: object, host: str | None = None) -> dict[str, str]:
    """A map of rule id to reason for everything a result recorded as not assessed."""
    from app.scanner.checks.base import GroupResult
    from app.scanner.models import HostResult, ScanResult

    if isinstance(result, (GroupResult, HostResult)):
        entries = result.not_assessed
    elif isinstance(result, ScanResult):
        entries = [entry for item in result.hosts for entry in item.not_assessed]
    else:
        raise TypeError(f"unsupported result: {type(result)!r}")
    reasons: dict[str, str] = {}
    for entry in entries:
        if host is not None and entry.host != host:
            continue
        for rule_id in entry.rules:
            reasons[rule_id] = entry.reason
    return reasons


# ------------------------------------------------------- rule coverage ledger

# Which rule ids a test declares it exercises with the rule firing, and with
# the rule staying silent. `test_rules_catalog.py` checks the ledger against the
# catalog, so that no rule can lose its positive or its negative case.
DECLARED: dict[str, dict[str, set[str]]] = {}


def covers(rule_id: str, outcome: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Declare that a test exercises `rule_id` with the rule firing or staying silent."""
    if outcome not in {"fires", "silent"}:
        raise ValueError(f"unknown outcome: {outcome}")

    def decorator(function: Callable[..., Any]) -> Callable[..., Any]:
        DECLARED.setdefault(rule_id, {"fires": set(), "silent": set()})[outcome].add(function.__name__)
        return function

    return decorator


def findings_for(result: object, rule_id: str) -> list[Any]:
    """Every finding of one rule in a `GroupResult`, `HostResult`, or `ScanResult`."""
    from app.scanner.checks.base import GroupResult
    from app.scanner.models import HostResult, ScanResult

    if isinstance(result, GroupResult):
        return [finding for finding in result.findings if finding.rule_id == rule_id]
    if isinstance(result, HostResult):
        return [finding for finding in result.findings if finding.rule_id == rule_id]
    if isinstance(result, ScanResult):
        return [finding for host in result.hosts for finding in host.findings if finding.rule_id == rule_id]
    raise TypeError(f"unsupported result: {type(result)!r}")


def assert_fires(result: object, rule_id: str) -> Any:
    """Assert that the rule produced at least one finding, and return the first."""
    found = findings_for(result, rule_id)
    assert found, f"{rule_id} did not fire; findings: {sorted(rule_ids(result))}"
    return found[0]


def assert_silent(result: object, rule_id: str) -> None:
    """Assert that the rule produced no finding."""
    found = findings_for(result, rule_id)
    assert not found, f"{rule_id} fired unexpectedly: {found}"
