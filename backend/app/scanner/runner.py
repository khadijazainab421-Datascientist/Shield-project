"""The assessment runner.

One approved scope, one fixed probe set per hostname, hard budgets, and no
network access of its own: every outbound connection goes through the guarded
client or the TLS probe, both pinned to an address the egress policy validated.

The runner never widens the scope. A target that is not in the approved scope,
or a scope that names a hostname without a target, is refused before any
connection is made. A redirect to a hostname outside the scope is not followed
by the guarded client, and the scanner has no way to add one.
"""

from __future__ import annotations

import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.core.constants import MAX_ASSESSMENT_HOSTNAMES
from app.scanner.checks import CHECKS, GROUP_ORDER
from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.checks.tls import certificate_evidence
from app.scanner.egress.budget import BudgetedResolver
from app.scanner.egress.client import ConnectFn, SafeHttpClient, default_connect
from app.scanner.egress.policy import EgressPolicy, normalize_hostname
from app.scanner.egress.resolver import CachedResolver, Resolver
from app.scanner.errors import EgressDenied, ResolutionError, ScanCancelled, ScannerError
from app.scanner.models import (
    INFRASTRUCTURE_OBSERVATION,
    Budgets,
    HostResult,
    JobResult,
    NotAssessed,
    Observation,
    ProgressSink,
    ScanResult,
    Scope,
    Target,
)
from app.scanner.redact import bound_evidence
from app.scanner.rules import CATALOG_VERSION
from app.scanner.tls_probe import PROTOCOL_VERSIONS, Handshake, TlsProbe

# Groups that read the HTTPS landing page of the hostname.
LANDING_GROUPS = ("headers", "cookies", "content", "metadata")
MAX_RECORDED_ADDRESSES = 20


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class _Run:
    scope: Scope
    budgets: Budgets
    policy: EgressPolicy
    client: SafeHttpClient
    resolver: CachedResolver
    connect: ConnectFn
    tls_ca_data: str | None
    deadline: float
    clock: Callable[[], float]
    now: Callable[[], datetime]
    cancel: Callable[[], bool] | None
    progress: ProgressSink | None
    tls_handshakes: int = 0
    truncated: bool = False

    def cancelled(self) -> bool:
        return self.cancel is not None and self.cancel()

    def started(self, host: str, group: str) -> None:
        """Tell the progress sink that a check group has begun.

        `ProgressSink` only requires `update`; a sink that does not implement
        `started` simply never learns when a group begins, and the scan still
        reports its result for every group.
        """
        if self.progress is None:
            return
        begin = getattr(self.progress, "started", None)
        if callable(begin):
            begin(host, group)

    def report(self, job: JobResult) -> None:
        if self.progress is not None:
            self.progress.update(job)


def run_assessment(
    targets: Sequence[Target],
    *,
    scope: Scope,
    resolver: Resolver,
    budgets: Budgets | None = None,
    policy: EgressPolicy | None = None,
    connect: ConnectFn = default_connect,
    ssl_context: ssl.SSLContext | None = None,
    tls_ca_data: str | None = None,
    progress: ProgressSink | None = None,
    cancel: Callable[[], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], datetime] = _utc_now,
) -> ScanResult:
    """Assess every target in the approved scope and return the structured result.

    Raises `ScanCancelled` when `cancel()` becomes true between check groups,
    and `EgressDenied` when a target resolves to an address the policy refuses;
    in both cases the progress sink has received a job update for every group
    that was not run.
    """
    ordered = _validate(targets, scope)
    budgets = budgets or Budgets()
    policy = policy or EgressPolicy()
    cached = CachedResolver(resolver)
    client = SafeHttpClient(
        resolver=cached,
        policy=policy,
        budgets=budgets,
        connect=connect,
        ssl_context=ssl_context,
    )
    started = clock()
    started_at = now()
    run = _Run(
        scope=scope,
        budgets=budgets,
        policy=policy,
        client=client,
        resolver=cached,
        connect=connect,
        tls_ca_data=tls_ca_data,
        deadline=started + budgets.total_seconds + (len(ordered) - 1) * budgets.extra_host_seconds,
        clock=clock,
        now=now,
        cancel=cancel,
        progress=progress,
    )
    hosts: list[HostResult] = []
    for index, target in enumerate(ordered):
        result = _run_host(run, target)
        hosts.append(result)
        if run.truncated:
            for remaining in ordered[index + 1 :]:
                hosts.append(_skipped_host(run, remaining, "deadline_exceeded"))
            break
    finished = clock()
    return ScanResult(
        hosts=hosts,
        rule_catalog_version=CATALOG_VERSION,
        started_at=started_at,
        finished_at=now(),
        duration_ms=int((finished - started) * 1000),
        http_requests=client.request_count,
        tls_handshakes=run.tls_handshakes,
        dns_queries=cached.query_count,
        truncated_by_deadline=run.truncated,
    )


def _validate(targets: Sequence[Target], scope: Scope) -> tuple[Target, ...]:
    if not targets:
        raise ScannerError("empty_scope", "an assessment needs at least one target")
    if len(targets) > MAX_ASSESSMENT_HOSTNAMES:
        raise ScannerError("scope_too_large", f"at most {MAX_ASSESSMENT_HOSTNAMES} hostnames may be assessed")
    seen: set[str] = set()
    for target in targets:
        if target.scheme != "https":
            raise ScannerError("unsupported_scheme", f"{target.scheme} is not an assessment scheme")
        host = normalize_hostname(target.hostname)
        if host != target.hostname:
            raise ScannerError("unnormalized_hostname", f"{target.hostname!r} must be {host!r}")
        if host in seen:
            raise ScannerError("duplicate_target", host)
        if not scope.allows(host):
            raise ScannerError("target_out_of_scope", host)
        seen.add(host)
    if {name.lower() for name in scope.hostnames} != seen:
        raise ScannerError("scope_mismatch", "the approved scope and the targets differ")
    return tuple(targets)


def _run_host(run: _Run, target: Target) -> HostResult:
    host = target.hostname
    result = HostResult(hostname=host, assessed_url=target.landing_url)
    if run.cancelled():
        _skipped_jobs(run, host, GROUP_ORDER, "cancelled")
        raise ScanCancelled(f"cancelled before {host}")
    if run.clock() >= run.deadline:
        run.truncated = True
        result.jobs.extend(_skipped_jobs(run, host, GROUP_ORDER, "deadline_exceeded"))
        return result
    try:
        addresses = run.resolver.addresses(host, run.budgets.dns_timeout)
        address = run.policy.addresses.check(host, addresses)
    except ResolutionError as exc:
        reason = f"resolution_failed:{exc.reason}"
        for group in GROUP_ORDER:
            outcome = GroupResult(not_assessed=[NotAssessed(host, group, reason, CHECKS[group].rules)])
            job = JobResult(host=host, check_group=group, status="not_assessed", error=reason)
            result.jobs.append(job)
            run.report(job)
            _merge(result, outcome)
        return result
    except EgressDenied:
        _skipped_jobs(run, host, GROUP_ORDER, "egress_denied")
        raise
    probe = TlsProbe(
        hostname=host,
        address=address,
        port=target.port,
        budgets=run.budgets,
        deadline=run.deadline,
        connect=run.connect,
        ca_data=run.tls_ca_data,
        clock=run.clock,
    )
    ctx = CheckContext(
        target=target,
        scope=run.scope,
        client=run.client,
        resolver=BudgetedResolver(run.resolver, run.budgets.max_dns_queries_per_host),
        tls=probe,
        budgets=run.budgets,
        deadline=run.deadline,
        now=run.now(),
        cancelled=run.cancelled,
    )
    for position, group in enumerate(GROUP_ORDER):
        if run.cancelled():
            _skipped_jobs(run, host, GROUP_ORDER[position:], "cancelled")
            raise ScanCancelled(f"cancelled before {host}/{group}")
        if run.clock() >= run.deadline:
            run.truncated = True
            result.jobs.extend(_skipped_jobs(run, host, GROUP_ORDER[position:], "deadline_exceeded"))
            break
        run.started(ctx.host, group)
        outcome, job = _run_group(run, ctx, group)
        result.jobs.append(job)
        run.report(job)
        _merge(result, outcome)
    if ctx.inspection is not None:
        result.observations.insert(0, _infrastructure(ctx, ctx.inspection, addresses))
    run.tls_handshakes += probe.handshake_count
    result.https_available = ctx.https_available
    result.final_url = ctx.landing.final_url if ctx.landing is not None else None
    return result


def _infrastructure(ctx: CheckContext, inspection: Handshake, addresses: Sequence[str]) -> Observation:
    """What the checks saw of the server. It needs no request of its own.

    First in the list of the hostname, so that the bound on stored observations
    never drops it.
    """
    if inspection.ok or inspection.error == "handshake_failed":  # something answered on the port
        port_443 = "open"
    else:
        port_443 = "closed" if inspection.error == "connection_refused" else "unknown"
    versions = {version: ctx.tls_versions.get(version) for version in PROTOCOL_VERSIONS}
    if inspection.ok and inspection.version in versions:
        versions[inspection.version] = True
    certificate = inspection.certificate
    detail = {
        "addresses": sorted(addresses)[:MAX_RECORDED_ADDRESSES],
        "ports": [{"port": 80, "state": ctx.port_80}, {"port": 443, "state": port_443}],
        "certificate": certificate and certificate_evidence(certificate),
        "tls_versions": [version for version, accepted in versions.items() if accepted],
        "tls_versions_unknown": [version for version, accepted in versions.items() if accepted is None],
    }
    return Observation(host=ctx.host, kind=INFRASTRUCTURE_OBSERVATION, detail=bound_evidence(detail))


def _run_group(run: _Run, ctx: CheckContext, group: str) -> tuple[GroupResult, JobResult]:
    host = ctx.host
    started = run.clock()
    try:
        outcome = _dispatch(ctx, group)
    except (EgressDenied, ScanCancelled):
        raise
    except ScannerError as exc:
        return GroupResult(), JobResult(
            host=host,
            check_group=group,
            status="failed",
            duration_ms=int((run.clock() - started) * 1000),
            error=exc.reason,
        )
    status = "completed"
    if outcome.not_assessed and not (outcome.findings or outcome.components or outcome.observations):
        # The group ran but produced nothing: it is "not assessed" only when
        # every rule it owns is recorded as not assessed. A group that assessed
        # most of its rules and could not judge one is "completed".
        rules = set(CHECKS[group].rules)
        covered = {rule_id for entry in outcome.not_assessed for rule_id in entry.rules}
        if not rules or rules <= covered:
            status = "not_assessed"
    job = JobResult(
        host=host,
        check_group=group,
        status=status,
        duration_ms=int((run.clock() - started) * 1000),
    )
    return outcome, job


def _dispatch(ctx: CheckContext, group: str) -> GroupResult:
    if group == "https":
        return CHECKS[group].run(ctx)
    if group == "dns":
        return CHECKS[group].run(ctx)
    if not ctx.https_available:
        return _not_assessed(ctx, group, "https_unavailable")
    if group == "tls":
        return CHECKS[group].run(ctx)
    if not ctx.landing_usable:
        return _not_assessed(ctx, group, ctx.landing_reason or "landing_unavailable")
    return CHECKS[group].run(ctx)


def _not_assessed(ctx: CheckContext, group: str, reason: str) -> GroupResult:
    return GroupResult(not_assessed=[NotAssessed(ctx.host, group, reason, CHECKS[group].rules)])


def _merge(result: HostResult, outcome: GroupResult) -> None:
    result.findings.extend(outcome.findings)
    result.components.extend(outcome.components)
    result.not_assessed.extend(outcome.not_assessed)
    result.observations.extend(outcome.observations)


def _skipped_jobs(run: _Run, host: str, groups: Sequence[str], error: str) -> list[JobResult]:
    """Report every group that will not run, so that progress never has a silent gap."""
    jobs = [JobResult(host=host, check_group=group, status="skipped", error=error) for group in groups]
    for job in jobs:
        run.report(job)
    return jobs


def _skipped_host(run: _Run, target: Target, error: str) -> HostResult:
    result = HostResult(hostname=target.hostname, assessed_url=target.landing_url)
    result.jobs.extend(_skipped_jobs(run, target.hostname, GROUP_ORDER, error))
    return result


@dataclass
class RecordingProgress:
    """A progress sink that keeps every job update, for tests and for the CLI."""

    jobs: list[JobResult] = field(default_factory=list)
    begun: list[tuple[str, str]] = field(default_factory=list)

    def started(self, host: str, group: str) -> None:
        self.begun.append((host, group))

    def update(self, job: JobResult) -> None:
        self.jobs.append(job)
