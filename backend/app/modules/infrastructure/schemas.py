"""Response models of the infrastructure API, which also read the record a stored assessment holds."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

PortState = Literal["open", "closed", "unknown"]


class PortOut(BaseModel):
    port: int
    state: PortState


class CertificateOut(BaseModel):
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    fingerprint_sha256: str


class SnapshotOut(BaseModel):
    """What one assessment saw of the server of one hostname."""

    addresses: list[str]
    ports: list[PortOut] = Field(description="Ports 80 and 443. No other port is ever contacted.")
    certificate: CertificateOut | None
    tls_versions: list[str] = Field(description="The versions the server accepted.")
    tls_versions_unknown: list[str] = Field(description="The versions that were not offered or gave no clear answer.")


class TechnologyOut(BaseModel):
    category: str
    name: str
    version: str | None


class InfrastructureChangeOut(BaseModel):
    kind: Literal["addresses", "ports", "certificate", "tls_versions"]
    removed: list[str]
    added: list[str]


class InfrastructureHostOut(BaseModel):
    asset_id: uuid.UUID
    asset_name: str
    hostname: str
    scan_id: uuid.UUID | None = Field(description="The latest completed assessment whose scope held the hostname.")
    assessed_at: datetime | None
    snapshot: SnapshotOut | None = Field(description="Null when that assessment recorded nothing about the server.")
    compared_with: datetime | None = Field(description="When the assessment before it finished, if it can be compared.")
    changes: list[InfrastructureChangeOut]
    technologies: list[TechnologyOut]
