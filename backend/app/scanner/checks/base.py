"""Shared types for the check groups.

A check group receives one `CheckContext` (the target, the approved scope, the
guarded client, the DNS resolver, the TLS probe, the budgets, and the
assessment deadline) and returns a `GroupResult`. A group never writes finding
text: it emits a rule id and evidence, and the texts come from the catalog.

A check that cannot obtain its evidence adds a `NotAssessed` entry and produces
no finding. It never assumes that something is absent.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.scanner.egress.client import SafeHttpClient
from app.scanner.egress.resolver import Resolver
from app.scanner.models import (
    Budgets,
    ComponentCandidate,
    FindingCandidate,
    HttpResponse,
    NotAssessed,
    Observation,
    Scope,
    Target,
)
from app.scanner.redact import bound_evidence
from app.scanner.rules import get_rule
from app.scanner.tls_probe import Handshake, TlsProbe


@dataclass
class GroupResult:
    findings: list[FindingCandidate] = field(default_factory=list)
    components: list[ComponentCandidate] = field(default_factory=list)
    not_assessed: list[NotAssessed] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)

    def add_finding(
        self,
        rule_id: str,
        host: str,
        discriminator: str,
        evidence: dict[str, Any],
        url: str | None = None,
    ) -> None:
        get_rule(rule_id)  # a check must never emit a rule that is not in the catalog
        self.findings.append(
            FindingCandidate(
                rule_id=rule_id,
                host=host,
                discriminator=discriminator,
                evidence=bound_evidence(evidence),
                url=url,
            )
        )

    def add_not_assessed(self, host: str, group: str, reason: str, rules: Sequence[str]) -> None:
        self.not_assessed.append(NotAssessed(host=host, check_group=group, reason=reason, rules=tuple(rules)))

    def add_observation(self, host: str, kind: str, detail: dict[str, Any]) -> None:
        self.observations.append(Observation(host=host, kind=kind, detail=bound_evidence(detail)))

    def add_component(
        self,
        host: str,
        category: str,
        name: str,
        version: str | None,
        detection_source: str,
        evidence: dict[str, Any],
    ) -> None:
        self.components.append(
            ComponentCandidate(
                host=host,
                category=category,
                name=name,
                version=version,
                detection_source=detection_source,
                evidence=bound_evidence(evidence),
            )
        )


@dataclass
class CheckContext:
    """Everything one hostname's checks may use."""

    target: Target
    scope: Scope
    client: SafeHttpClient
    resolver: Resolver
    tls: TlsProbe
    budgets: Budgets
    deadline: float
    now: datetime
    cancelled: Callable[[], bool]
    # Set by the HTTPS group; the later groups read them.
    https_available: bool = False
    landing: HttpResponse | None = None
    landing_usable: bool = False
    landing_reason: str | None = None
    # What the groups learned about the server, recorded by the runner.
    inspection: Handshake | None = None
    port_80: str = "unknown"
    # Whether the server accepted each TLS version; None when that is not known.
    tls_versions: dict[str, bool | None] = field(default_factory=dict)

    @property
    def host(self) -> str:
        return self.target.hostname


def not_assessed_group(ctx: CheckContext, group: str, rules: Sequence[str]) -> GroupResult:
    """The whole group could not run because the landing page is unavailable."""
    result = GroupResult()
    result.add_not_assessed(ctx.host, group, ctx.landing_reason or "landing_unavailable", rules)
    return result
