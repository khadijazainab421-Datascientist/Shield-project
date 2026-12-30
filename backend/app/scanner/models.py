"""Structured inputs and outputs of the scanner.

The scanner is a pure package: it takes validated targets, an approved scope,
and budgets, and returns structured results (plan D1). It has no database or
web-framework imports, so it can move into isolated workers in Phase 2 without
a rewrite.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


@dataclass(frozen=True)
class Target:
    """One hostname in the approved scope."""

    hostname: str
    scheme: str = "https"

    @property
    def port(self) -> int:
        return 443 if self.scheme == "https" else 80

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.hostname}"

    @property
    def landing_url(self) -> str:
        return f"{self.origin}/"


@dataclass(frozen=True)
class Scope:
    """The assessment's approved scope: the scanner's only allow-list."""

    hostnames: tuple[str, ...]

    def allows(self, hostname: str) -> bool:
        return hostname.lower() in {name.lower() for name in self.hostnames}


@dataclass(frozen=True)
class Budgets:
    """Hard limits for one assessment (plan Section 5.3, Assessment request budget).

    `max_requests_per_host` counts fetch chains per hostname (the landing page
    over HTTPS, the landing page over HTTP on port 80, `/robots.txt`, and
    `/.well-known/security.txt`); each chain may follow at most `max_redirects`
    validated hops. `total_seconds` is the limit for a single-host assessment;
    every additional hostname in the approved scope adds `extra_host_seconds`.
    """

    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    fetch_deadline: float = 20.0
    tls_timeout: float = 8.0
    dns_timeout: float = 5.0
    max_body_bytes: int = 256 * 1024
    max_decompressed_bytes: int = 256 * 1024
    max_redirects: int = 5
    max_requests_per_host: int = 4
    max_tls_handshakes_per_host: int = 12
    max_dns_queries_per_host: int = 24
    max_response_header_bytes: int = 64 * 1024
    total_seconds: float = 120.0
    extra_host_seconds: float = 60.0


@dataclass(frozen=True)
class RedirectHop:
    index: int
    from_url: str
    status_code: int
    location: str
    resolved_url: str | None
    followed: bool
    reason: str


@dataclass
class HttpResponse:
    """A response the scanner received, already capped and decoded."""

    url: str
    final_url: str
    status_code: int
    reason_phrase: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    body_truncated: bool
    hops: tuple[RedirectHop, ...] = ()
    peer_ip: str = ""
    elapsed_ms: int = 0
    body_decoded: bool = True

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None

    def header_values(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]

    def header_names(self) -> list[str]:
        seen: list[str] = []
        for key, _ in self.headers:
            lowered = key.lower()
            if lowered not in seen:
                seen.append(lowered)
        return seen

    @property
    def content_type(self) -> str:
        raw = self.header("content-type") or ""
        return raw.split(";", 1)[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return self.content_type in {"text/html", "application/xhtml+xml"}

    @property
    def blocked_redirect(self) -> RedirectHop | None:
        if self.hops and not self.hops[-1].followed:
            return self.hops[-1]
        return None

    @property
    def final_host(self) -> str:
        from urllib.parse import urlsplit

        return (urlsplit(self.final_url).hostname or "").lower()


@dataclass(frozen=True)
class FindingCandidate:
    """A rule that fired. Texts come from the rule catalog, not from the check."""

    rule_id: str
    host: str
    discriminator: str
    evidence: dict[str, Any]
    url: str | None = None


@dataclass(frozen=True)
class ComponentCandidate:
    """Informational technology metadata; never a vulnerability claim."""

    host: str
    category: str
    name: str
    version: str | None
    detection_source: str
    evidence: dict[str, Any]


@dataclass(frozen=True)
class NotAssessed:
    host: str
    check_group: str
    reason: str
    rules: tuple[str, ...] = ()


# The kind of the observation that records what was seen of the server of a hostname.
INFRASTRUCTURE_OBSERVATION = "infrastructure"


@dataclass(frozen=True)
class Observation:
    """Something the assessment saw that is not a finding."""

    host: str
    kind: str
    detail: dict[str, Any]


@dataclass(frozen=True)
class JobResult:
    host: str
    check_group: str
    status: str
    duration_ms: int = 0
    error: str | None = None


@dataclass
class HostResult:
    hostname: str
    assessed_url: str
    final_url: str | None = None
    https_available: bool | None = None
    findings: list[FindingCandidate] = field(default_factory=list)
    components: list[ComponentCandidate] = field(default_factory=list)
    not_assessed: list[NotAssessed] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    jobs: list[JobResult] = field(default_factory=list)


@dataclass
class ScanResult:
    hosts: list[HostResult]
    rule_catalog_version: str
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    http_requests: int
    tls_handshakes: int
    dns_queries: int
    truncated_by_deadline: bool = False


class ProgressSink(Protocol):
    """Receives job transitions so that the worker can persist progress."""

    def update(self, job: JobResult) -> None: ...
