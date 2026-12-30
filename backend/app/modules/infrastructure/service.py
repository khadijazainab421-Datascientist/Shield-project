"""The servers behind the assets, as the latest assessments saw them.

Nothing is stored for this view and no target is contacted: an assessment
records what it saw of the server of each hostname among its observations
(`app.scanner.runner`), and the technologies are those of the asset.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.pagination import PageParams
from app.modules.assets.models import Asset, AssetComponent
from app.modules.infrastructure.schemas import (
    CertificateOut,
    InfrastructureChangeOut,
    InfrastructureHostOut,
    SnapshotOut,
    TechnologyOut,
)
from app.modules.scans.models import Scan, ScanScope
from app.scanner.models import INFRASTRUCTURE_OBSERVATION


@dataclass(frozen=True)
class _Assessed:
    scan_id: uuid.UUID
    finished_at: datetime | None
    snapshot: SnapshotOut | None


def read_snapshot(observations: Any, hostname: str) -> SnapshotOut | None:
    """The record of `hostname`, or None when the assessment holds none (or an unreadable one)."""
    for entry in observations if isinstance(observations, list) else []:
        detail = entry.get("detail") if isinstance(entry, dict) else None
        if not isinstance(detail, dict) or detail.get("kind") != INFRASTRUCTURE_OBSERVATION:
            continue
        if entry.get("host") == hostname:
            try:
                return SnapshotOut.model_validate(detail)
            except ValidationError:
                return None
    return None


def _change(kind: Any, before: Iterable[str], after: Iterable[str]) -> list[InfrastructureChangeOut]:
    old, new = set(before), set(after)
    if old == new:
        return []
    return [InfrastructureChangeOut(kind=kind, removed=sorted(old - new), added=sorted(new - old))]


def _certificate_label(certificate: CertificateOut) -> str:
    return f"{certificate.issuer}, valid until {certificate.not_after:%Y-%m-%d}, {certificate.fingerprint_sha256[:12]}"


def compare(before: SnapshotOut, after: SnapshotOut) -> list[InfrastructureChangeOut]:
    """What differs. Something that either assessment could not determine is not a difference."""
    changes = _change("addresses", before.addresses, after.addresses)

    old_ports = {item.port: item.state for item in before.ports}
    new_ports = {item.port: item.state for item in after.ports}
    known = {
        port for port in old_ports.keys() & new_ports.keys() if "unknown" not in (old_ports[port], new_ports[port])
    }
    changes += _change(
        "ports",
        (f"{port} {old_ports[port]}" for port in known),
        (f"{port} {new_ports[port]}" for port in known),
    )

    if before.certificate and after.certificate:
        changes += _change(
            "certificate", [_certificate_label(before.certificate)], [_certificate_label(after.certificate)]
        )
    if before.tls_versions and after.tls_versions:
        unknown = {*before.tls_versions_unknown, *after.tls_versions_unknown}
        changes += _change("tls_versions", set(before.tls_versions) - unknown, set(after.tls_versions) - unknown)
    return changes


def _latest_assessments(
    session: Session, organization_id: uuid.UUID, asset_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[_Assessed]]:
    """The two latest completed assessments whose scope held each asset, newest first."""
    rank = func.row_number().over(partition_by=ScanScope.asset_id, order_by=(Scan.finished_at.desc(), Scan.id))
    ranked = (
        select(ScanScope.asset_id, ScanScope.hostname, Scan.id.label("scan_id"), rank.label("rank"))
        .join(Scan, Scan.id == ScanScope.scan_id)
        .where(
            ScanScope.organization_id == organization_id,
            ScanScope.asset_id.in_(asset_ids),
            Scan.status == "completed",
        )
        .subquery()
    )
    statement = (
        select(ranked.c.asset_id, ranked.c.hostname, Scan.id, Scan.finished_at, Scan.observations)
        .join(Scan, Scan.id == ranked.c.scan_id)
        .where(ranked.c.rank <= 2)
        .order_by(ranked.c.rank)
    )
    found: dict[uuid.UUID, list[_Assessed]] = defaultdict(list)
    for asset_id, hostname, scan_id, finished_at, observations in session.execute(statement):
        found[asset_id].append(_Assessed(scan_id, finished_at, read_snapshot(observations, hostname)))
    return found


def _technologies(
    session: Session, organization_id: uuid.UUID, asset_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[TechnologyOut]]:
    statement = (
        select(AssetComponent)
        .where(
            AssetComponent.organization_id == organization_id,
            AssetComponent.asset_id.in_(asset_ids),
            AssetComponent.current.is_(True),
        )
        .order_by(AssetComponent.category.collate("C"), AssetComponent.name.collate("C"), AssetComponent.id)
    )
    found: dict[uuid.UUID, list[TechnologyOut]] = defaultdict(list)
    for item in session.scalars(statement):
        found[item.asset_id].append(TechnologyOut(category=item.category, name=item.name, version=item.version))
    return found


def _host_out(asset: Asset, assessed: Sequence[_Assessed], technologies: list[TechnologyOut]) -> InfrastructureHostOut:
    latest = assessed[0] if assessed else None
    previous = assessed[1] if len(assessed) > 1 else None
    changes: list[InfrastructureChangeOut] = []
    compared_with = None
    if latest and previous and latest.snapshot and previous.snapshot:
        changes = compare(previous.snapshot, latest.snapshot)
        compared_with = previous.finished_at
    return InfrastructureHostOut(
        asset_id=asset.id,
        asset_name=asset.name,
        hostname=asset.hostname,
        scan_id=latest.scan_id if latest else None,
        assessed_at=latest.finished_at if latest else None,
        snapshot=latest.snapshot if latest else None,
        compared_with=compared_with,
        changes=changes,
        technologies=technologies,
    )


def list_hosts(
    session: Session, *, organization_id: uuid.UUID, params: PageParams
) -> tuple[list[InfrastructureHostOut], int]:
    """One page of the organization's assets with what is known of their servers, by hostname."""
    filters = (Asset.organization_id == organization_id, Asset.deleted_at.is_(None))
    total = int(session.scalar(select(func.count()).select_from(Asset).where(*filters)) or 0)
    assets = session.scalars(
        select(Asset).where(*filters).order_by(Asset.hostname, Asset.id).limit(params.limit).offset(params.offset)
    ).all()
    ids = [asset.id for asset in assets]
    if not ids:
        return [], total
    assessed = _latest_assessments(session, organization_id, ids)
    technologies = _technologies(session, organization_id, ids)
    return [_host_out(asset, assessed.get(asset.id, []), technologies.get(asset.id, [])) for asset in assets], total
