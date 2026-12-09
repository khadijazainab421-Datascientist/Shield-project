"""Shared helpers for the findings API tests (WP6).

The findings are arranged directly in the database with the factories: the
assessment worker is not what these tests are about. A caller signs in through
the API (`sign_in`), which makes them the owner of a new organization.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.main import create_app
from app.modules.assets.models import Asset
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan
from app.scanner.checks import GROUP_ORDER
from app.scanner.models import FindingCandidate, HostResult, JobResult, ScanResult
from app.scanner.rules import CATALOG_VERSION
from tests.support.factories import add_scope, create_asset, create_finding, create_scan, now
from tests.support.http import csrf, sign_in

FINDINGS_URL = "/api/v1/findings"
SUMMARY_URL = f"{FINDINGS_URL}/summary"

# The keyword arguments `create_finding` itself accepts.
_FACTORY_FIELDS = frozenset({"rule_id", "severity", "evidence_status", "fingerprint", "first_scan", "evidence"})


def finding_url(finding_id: object) -> str:
    return f"{FINDINGS_URL}/{finding_id}"


def events_url(finding_id: object) -> str:
    return f"{FINDINGS_URL}/{finding_id}/events"


def scan_findings_url(scan_id: object) -> str:
    return f"/api/v1/scans/{scan_id}/findings"


def components_url(asset_id: object) -> str:
    return f"/api/v1/assets/{asset_id}/components"


@contextmanager
def client_with_settings(source: TestClient, settings: Settings, **overrides: Any) -> Iterator[TestClient]:
    """A client of an application built with changed settings, carrying the session of `source`."""
    with TestClient(create_app(settings.model_copy(update=overrides))) as client:
        client.cookies.update(source.cookies)
        yield client


def triage(client: TestClient, finding_id: object, status: str, note: str | None = None) -> Any:
    """Triage one finding with the CSRF header the client holds."""
    return client.patch(
        finding_url(finding_id),
        json={"triage_status": status, "triage_note": note},
        headers=csrf(client),
    )


@dataclass(frozen=True)
class Arranged:
    """A signed-in owner and the organization row the factories write to."""

    organization: Organization
    user_id: uuid.UUID
    body: dict[str, Any]


def arrange_organization(
    client: TestClient,
    admin_session: Session,
    *,
    organization_name: str = "Findings Org",
) -> Arranged:
    body = sign_in(client, organization_name=organization_name)
    organization = admin_session.get(Organization, uuid.UUID(body["organization"]["id"]))
    assert organization is not None
    return Arranged(organization=organization, user_id=uuid.UUID(body["user"]["id"]), body=body)


def add_asset(admin_session: Session, organization: Organization, *, hostname: str = "example.com") -> Asset:
    asset = create_asset(admin_session, organization, hostname=hostname)
    admin_session.commit()
    return asset


def add_scan(admin_session: Session, organization: Organization, asset: Asset) -> Scan:
    """A finished scan of the asset, with the scope row the API always writes."""
    scan = create_scan(admin_session, organization, asset)
    add_scope(admin_session, scan, asset)
    admin_session.commit()
    return scan


def add_finding(
    admin_session: Session,
    organization: Organization,
    *,
    asset: Asset | None = None,
    scan: Scan | None = None,
    hostname: str = "example.com",
    **values: Any,
) -> Finding:
    """Create one finding with column overrides (`last_seen_at`, `triage_status`, …) and commit."""
    if asset is None:
        asset = create_asset(admin_session, organization, hostname=hostname)
    if scan is None:
        scan = create_scan(admin_session, organization, asset)
    factory = {name: values.pop(name) for name in list(values) if name in _FACTORY_FIELDS}
    finding = create_finding(admin_session, organization, asset, scan, **factory)
    for name, value in values.items():
        setattr(finding, name, value)
    admin_session.commit()
    return finding


def assessment_result(
    *findings: tuple[str, dict[str, Any]],
    hostname: str = "example.com",
) -> ScanResult:
    """The result of one assessment of `hostname`: every check group completed, with these findings.

    Each finding is `(rule id, evidence)`. This is what the worker hands to
    `app.modules.scans.persistence.persist_result`.
    """
    host = HostResult(
        hostname=hostname,
        assessed_url=f"https://{hostname}/",
        final_url=f"https://{hostname}/",
        https_available=True,
    )
    host.findings.extend(
        FindingCandidate(rule_id=rule_id, host=hostname, discriminator="", evidence=evidence)
        for rule_id, evidence in findings
    )
    host.jobs.extend(JobResult(hostname, group, "completed", 12) for group in GROUP_ORDER)
    started = now()
    return ScanResult(
        hosts=[host],
        rule_catalog_version=CATALOG_VERSION,
        started_at=started,
        finished_at=started,
        duration_ms=12,
        http_requests=3,
        tls_handshakes=2,
        dns_queries=5,
        truncated_by_deadline=False,
    )
