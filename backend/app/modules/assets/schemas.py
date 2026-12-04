"""Request and response models for the assets API (plan Section 5.5).

The hostname type is the single place where an asset target is normalized and
validated: trimmed, lower-cased, without the root dot, and converted to its
punycode form, so `Example.COM.` and `example.com` are the same origin and the
DNS and HTTP probes query the same name the database stores.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal, Self

import idna
from pydantic import AfterValidator, BaseModel, BeforeValidator, Field, StrictBool, model_validator

from app.core.schemas import DisplayName, StrictModel

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Characters that mean the caller sent more than a hostname.
_NOT_A_HOSTNAME = frozenset(" \t\r\n/:@?#[]\\")

AssetType = Literal["website", "web_application"]
Scheme = Literal["http", "https"]
VerificationMethod = Literal["dns_txt", "http_file"]
VerificationStatus = Literal["pending_verification", "verified", "revoked"]
ChallengeStatus = Literal["pending", "verified", "failed", "expired", "superseded", "cancelled"]

_HOSTNAME_TOO_LONG = "The hostname is too long (at most 253 characters)."
_NOT_A_HOSTNAME_MESSAGE = "Enter a hostname only, without a scheme, port, path, or user information."
_INVALID_HOSTNAME = "Enter a valid hostname, for example example.com."
_NOT_QUALIFIED = "Enter a fully qualified hostname, for example example.com."


def normalize_hostname(value: object) -> object:
    """Trim, lower-case, drop the root dot, and convert an internationalized name to punycode."""
    if not isinstance(value, str):
        return value
    candidate = value.strip().lower().rstrip(".")
    if not candidate:
        return candidate
    try:
        return idna.encode(candidate, uts46=True).decode("ascii")
    except idna.IDNAError:
        return candidate  # reported by `validate_hostname`


def validate_hostname(value: str) -> str:
    if not value:
        raise ValueError(_INVALID_HOSTNAME)
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a hostname, not an IP address.")
    if "*" in value:
        raise ValueError("Wildcard hostnames are not supported. Enter one hostname.")
    if _NOT_A_HOSTNAME.intersection(value):
        raise ValueError(_NOT_A_HOSTNAME_MESSAGE)
    if len(value) > 253:
        raise ValueError(_HOSTNAME_TOO_LONG)
    labels = value.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError(_INVALID_HOSTNAME)
    if len(labels) < 2:
        raise ValueError(_NOT_QUALIFIED)
    return value


Hostname = Annotated[str, BeforeValidator(normalize_hostname), AfterValidator(validate_hostname)]


class CreateAssetRequest(StrictModel):
    """One origin: a hostname with scheme `http` (port 80) or `https` (port 443)."""

    type: AssetType
    hostname: Hostname
    scheme: Scheme = "https"
    name: DisplayName | None = None
    notes: str | None = Field(default=None, max_length=2000)
    # Only the JSON literal `true` is accepted: a truthy string or a number is
    # not a confirmation.
    authorization_attestation: StrictBool

    @model_validator(mode="after")
    def _attested(self) -> Self:
        if self.authorization_attestation is not True:
            raise ValueError("Confirm that you are authorized to assess this target.")
        return self


class UpdateAssetRequest(StrictModel):
    name: DisplayName | None = None
    type: AssetType | None = None
    notes: str | None = Field(default=None, max_length=2000)
    hostname: Hostname | None = None
    scheme: Scheme | None = None

    @model_validator(mode="after")
    def _check_fields(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("Provide at least one field to update.")
        for field in ("name", "type", "hostname", "scheme"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null.")
        return self


class AssetOut(BaseModel):
    id: uuid.UUID
    type: AssetType
    name: str
    hostname: str
    scheme: Scheme
    notes: str | None
    verification_status: VerificationStatus
    verification_method: VerificationMethod | None
    verified_at: datetime | None
    verification_id: uuid.UUID | None
    # True only for a verified asset that is not deleted: the only state in
    # which an assessment may be created for it.
    scannable: bool
    attested_by_user_id: uuid.UUID | None
    attested_at: datetime | None
    attestation_version: str | None
    created_at: datetime
    updated_at: datetime


class IssueChallengeRequest(StrictModel):
    method: VerificationMethod


class VerifyAssetRequest(StrictModel):
    verification_id: uuid.UUID


class ChallengeOut(BaseModel):
    """The response to issuing a challenge: the only place the value is ever returned."""

    id: uuid.UUID
    asset_id: uuid.UUID
    method: VerificationMethod
    status: ChallengeStatus
    record_name: str | None
    file_url: str | None
    value: str
    issued_at: datetime
    expires_at: datetime
    instructions: str


class VerificationOut(BaseModel):
    """A challenge in the history. The value and its hash are never included."""

    id: uuid.UUID
    asset_id: uuid.UUID
    method: VerificationMethod
    status: ChallengeStatus
    record_name: str | None
    file_url: str | None
    issued_at: datetime
    expires_at: datetime
    verified_at: datetime | None
    attempt_count: int
    attempts_remaining: int
    failure_reason: str | None
    evidence: dict[str, Any] | None


class VerificationAttemptOut(BaseModel):
    outcome: Literal["verified"]
    asset: AssetOut
    verification: VerificationOut


__all__ = [
    "AssetOut",
    "AssetType",
    "ChallengeOut",
    "ChallengeStatus",
    "CreateAssetRequest",
    "Hostname",
    "IssueChallengeRequest",
    "Scheme",
    "UpdateAssetRequest",
    "VerificationAttemptOut",
    "VerificationMethod",
    "VerificationOut",
    "VerificationStatus",
    "VerifyAssetRequest",
    "normalize_hostname",
    "validate_hostname",
]
