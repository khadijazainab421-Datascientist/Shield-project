"""Ownership verification: the challenge lifecycle (plan Section 5.3).

An asset is verified by proving control of its hostname, either with a DNS TXT
record at `_cybershield-challenge.<hostname>` or with a file served at
`https://<hostname>/.well-known/cybershield-verify.txt`.

- A challenge is a 256-bit random token. Only its SHA-256 is stored; the token
  itself is returned once, by `issue_challenge`, and never again.
- A challenge belongs to one organization and one asset, expires after
  `VERIFICATION_CHALLENGE_TTL_HOURS`, allows `VERIFICATION_MAX_ATTEMPTS`
  failed attempts, and is replaced by any newer challenge for the same asset.
- A failed attempt does not consume the challenge; a successful one does, in a
  single conditional UPDATE, so two concurrent attempts with the right value
  cannot both succeed.
- The evidence kept on a challenge is redacted by construction: the record name
  or file URL, the resolver, how many records were seen or the response status,
  and whether a match was found. The token, its hash, and the other values in
  the record are never stored.

Every attempt is audited (`asset.verification_attempted` with its outcome), and
a successful verification also writes `asset.verified` and a notification.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import VERIFICATION_TOKEN_BYTES, VERIFICATION_VALUE_PREFIX
from app.core.errors import AppError, ConflictError, NotFoundError
from app.core.pagination import PageParams
from app.core.security import constant_time_equals, sha256_hex
from app.db.helpers import rowcount, violates_constraint
from app.modules.assets.models import Asset, AssetVerification
from app.modules.assets.probes import (
    RESOLVER_NAME,
    FileFetcher,
    TxtResolver,
    challenge_value,
    file_url,
    record_name,
)
from app.modules.assets.service import get_asset
from app.modules.audit.service import record
from app.modules.auth.service import PrincipalLike, RequestContext, utcnow
from app.modules.notifications.models import Notification

# Why an attempt did not prove ownership. These are shown to the caller.
FAILURE_MESSAGES: dict[str, str] = {
    "record_not_found": "No TXT record was found at that name. Publish it and try again; DNS can take a few minutes.",
    "value_mismatch": "The record was found, but its value does not match this challenge.",
    "dns_lookup_failed": "The DNS lookup failed. Try again in a few minutes.",
    "file_not_found": "The verification file was not found at that URL.",
    "unexpected_redirect": "The verification URL answered with a redirect, which is not accepted.",
    "unexpected_status": "The verification URL answered with an unexpected status.",
    "response_too_large": "The verification file is larger than 4 KB.",
    "connection_refused": "The connection to the verification URL was refused.",
    "connection_timeout": "The connection to the verification URL timed out.",
    "connection_failed": "The connection to the verification URL failed.",
    "destination_denied": "The hostname resolves to an address that is not allowed.",
}

# Why a challenge can no longer be used.
STATE_MESSAGES: dict[str, str] = {
    "expired": "This challenge has expired. Issue a new one.",
    "superseded": "This challenge was replaced by a newer one.",
    "already_used": "This challenge has already been used.",
    "too_many_attempts": "This challenge has had too many failed attempts. Issue a new one.",
    "cancelled": "This challenge was cancelled because the asset changed.",
}

_STATE_REASONS: dict[str, str] = {
    "verified": "already_used",
    "superseded": "superseded",
    "failed": "too_many_attempts",
    "expired": "expired",
    "cancelled": "cancelled",
}

INSTRUCTIONS: dict[str, str] = {
    "dns_txt": (
        "Create a TXT record with the name below and the value shown, then start the verification. "
        "A TTL of 300 seconds is enough. The record can be removed once the asset is verified."
    ),
    "http_file": (
        "Serve the value shown as the body of the URL below over HTTPS on port 443, with status 200 "
        "and no redirect, then start the verification. The file can be removed once the asset is verified."
    ),
}


class VerificationFailed(AppError):
    """The record or file did not prove ownership. The challenge stays usable."""

    status_code = 400
    code = "verification_failed"


class VerificationUnavailable(AppError):
    """The challenge can no longer be used (expired, superseded, used, or failed)."""

    status_code = 409
    code = "verification_unavailable"


@dataclass(frozen=True)
class IssuedChallenge:
    asset: Asset
    verification: AssetVerification
    token: str  # the raw value; only its SHA-256 is stored


@dataclass(frozen=True)
class AttemptResult:
    outcome: Literal["verified", "failed", "refused"]
    reason: str | None
    asset: Asset
    verification: AssetVerification
    attempts_remaining: int


def attempts_remaining(verification: AssetVerification, settings: Settings) -> int:
    return max(0, settings.VERIFICATION_MAX_ATTEMPTS - verification.attempt_count)


def effective_status(verification: AssetVerification, now: datetime) -> str:
    """The status as the caller sees it: a pending challenge past its expiry reads as expired."""
    if verification.status == "pending" and verification.expires_at <= now:
        return "expired"
    return verification.status


def issue_challenge(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    asset_id: uuid.UUID,
    method: str,
    context: RequestContext,
) -> IssuedChallenge:
    """Issue a challenge for one asset and replace any challenge still pending for it."""
    asset = get_asset(session, organization_id=principal.organization.id, asset_id=asset_id)
    now = utcnow()
    session.execute(
        update(AssetVerification)
        .where(
            AssetVerification.asset_id == asset.id,
            AssetVerification.status == "pending",
            AssetVerification.expires_at <= now,
        )
        .values(status="expired")
        .execution_options(synchronize_session=False)
    )
    session.execute(
        update(AssetVerification)
        .where(AssetVerification.asset_id == asset.id, AssetVerification.status == "pending")
        .values(status="superseded")
        .execution_options(synchronize_session=False)
    )
    token = secrets.token_urlsafe(VERIFICATION_TOKEN_BYTES)
    verification = AssetVerification(
        id=uuid.uuid4(),
        organization_id=asset.organization_id,
        asset_id=asset.id,
        method=method,
        status="pending",
        token_hash=sha256_hex(token),
        issued_by_user_id=principal.user.id,
        issued_at=now,
        expires_at=now + timedelta(hours=settings.VERIFICATION_CHALLENGE_TTL_HOURS),
    )
    try:
        with session.begin_nested():
            session.add(verification)
            session.flush()
    except IntegrityError as exc:
        if not violates_constraint(exc, "uq_asset_verifications_pending"):
            raise
        raise ConflictError("Another challenge is being issued for this asset. Try again.") from exc

    record(
        session,
        action="asset.verification_challenge_issued",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="asset_verification",
        resource_id=verification.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={
            "asset_id": str(asset.id),
            "hostname": asset.hostname,
            "method": method,
            "expires_at": verification.expires_at.isoformat(),
        },
    )
    session.commit()
    return IssuedChallenge(asset=asset, verification=verification, token=token)


def attempt_verification(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    asset_id: uuid.UUID,
    verification_id: uuid.UUID,
    resolver: TxtResolver,
    fetcher: FileFetcher,
    context: RequestContext,
) -> AttemptResult:
    """Run one verification attempt and commit its audit row.

    Raises `NotFoundError` when the challenge does not belong to the caller's
    organization and asset. Otherwise returns the outcome; the caller turns a
    failure into `VerificationFailed` and a refusal into `VerificationUnavailable`.
    """
    organization = principal.organization
    asset = get_asset(session, organization_id=organization.id, asset_id=asset_id)
    verification = session.scalar(
        select(AssetVerification).where(
            AssetVerification.id == verification_id,
            AssetVerification.organization_id == organization.id,
            AssetVerification.asset_id == asset.id,
        )
    )
    if verification is None:
        _audit_attempt(
            session,
            principal=principal,
            context=context,
            asset=asset,
            verification_id=verification_id,
            method=None,
            outcome="unknown_challenge",
            reason=None,
            attempts=None,
        )
        session.commit()
        raise NotFoundError("Verification challenge not found.")

    now = utcnow()
    if verification.status == "pending" and verification.expires_at <= now:
        verification.status = "expired"
    if verification.status != "pending":
        return _refuse(session, settings, principal=principal, context=context, asset=asset, verification=verification)

    matched, reason, evidence = _probe(verification, asset, resolver, fetcher)
    if not matched:
        # A failed attempt does not consume the challenge: a typo or slow DNS
        # propagation can be corrected and tried again.
        verification.attempt_count += 1
        verification.failure_reason = reason
        verification.evidence = evidence
        if verification.attempt_count >= settings.VERIFICATION_MAX_ATTEMPTS:
            verification.status = "failed"
        _audit_attempt(
            session,
            principal=principal,
            context=context,
            asset=asset,
            verification_id=verification.id,
            method=verification.method,
            outcome="failed",
            reason=reason,
            attempts=verification.attempt_count,
        )
        session.commit()
        return AttemptResult(
            outcome="failed",
            reason=reason,
            asset=asset,
            verification=verification,
            attempts_remaining=attempts_remaining(verification, settings),
        )

    # Single use: the UPDATE changes one row only for the attempt that wins.
    # A concurrent attempt with the same value waits for this one to commit and
    # then matches nothing.
    updated = rowcount(
        session.execute(
            update(AssetVerification)
            .where(
                AssetVerification.id == verification.id,
                AssetVerification.organization_id == organization.id,
                AssetVerification.asset_id == asset.id,
                AssetVerification.status == "pending",
                AssetVerification.expires_at > now,
            )
            .values(
                status="verified",
                verified_at=now,
                attempt_count=AssetVerification.attempt_count + 1,
                evidence=evidence,
                failure_reason=None,
            )
            .execution_options(synchronize_session=False)
        )
    )
    session.refresh(verification)
    if updated != 1:
        return _refuse(session, settings, principal=principal, context=context, asset=asset, verification=verification)

    asset.verification_status = "verified"
    asset.verification_method = verification.method
    asset.verified_at = now
    asset.verification_id = verification.id
    record(
        session,
        action="asset.verified",
        organization=organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="asset",
        resource_id=asset.id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={"hostname": asset.hostname, "method": verification.method, "verification_id": str(verification.id)},
    )
    session.add(
        Notification(
            organization_id=organization.id,
            user_id=principal.user.id,
            type="asset_verified",
            title="Asset verified",
            body=f"{asset.hostname} is verified and can be assessed.",
            payload={"asset_id": str(asset.id)},
        )
    )
    _audit_attempt(
        session,
        principal=principal,
        context=context,
        asset=asset,
        verification_id=verification.id,
        method=verification.method,
        outcome="verified",
        reason=None,
        attempts=verification.attempt_count,
    )
    session.commit()
    return AttemptResult(
        outcome="verified",
        reason=None,
        asset=asset,
        verification=verification,
        attempts_remaining=attempts_remaining(verification, settings),
    )


def list_verifications(
    session: Session, *, organization_id: uuid.UUID, asset_id: uuid.UUID, params: PageParams
) -> tuple[list[AssetVerification], int]:
    """One page of the asset's challenges, newest first, and the total number."""
    total = int(
        session.scalar(
            select(func.count())
            .select_from(AssetVerification)
            .where(AssetVerification.organization_id == organization_id, AssetVerification.asset_id == asset_id)
        )
        or 0
    )
    statement = (
        select(AssetVerification)
        .where(AssetVerification.organization_id == organization_id, AssetVerification.asset_id == asset_id)
        .order_by(AssetVerification.issued_at.desc(), AssetVerification.id.desc())
        .limit(params.limit)
        .offset(params.offset)
    )
    return list(session.scalars(statement)), total


# --- Internals -------------------------------------------------------------------------


def _refuse(
    session: Session,
    settings: Settings,
    *,
    principal: PrincipalLike,
    context: RequestContext,
    asset: Asset,
    verification: AssetVerification,
) -> AttemptResult:
    reason = _STATE_REASONS.get(verification.status, "expired")
    _audit_attempt(
        session,
        principal=principal,
        context=context,
        asset=asset,
        verification_id=verification.id,
        method=verification.method,
        outcome="refused",
        reason=reason,
        attempts=verification.attempt_count,
    )
    session.commit()
    return AttemptResult(
        outcome="refused",
        reason=reason,
        asset=asset,
        verification=verification,
        attempts_remaining=attempts_remaining(verification, settings),
    )


def _probe(
    verification: AssetVerification, asset: Asset, resolver: TxtResolver, fetcher: FileFetcher
) -> tuple[bool, str | None, dict[str, Any]]:
    """Read the record or the file and compare it with the stored hash.

    Returns (matched, failure reason, redacted evidence).
    """
    if verification.method == "dns_txt":
        name = record_name(asset.hostname)
        lookup = resolver.resolve_txt(name)
        if lookup.error is not None and lookup.error != "not_found":
            return False, "dns_lookup_failed", {"record_name": name, "resolver": RESOLVER_NAME}
        if not lookup.records:
            # The name does not exist, or it exists without a TXT record.
            return False, "record_not_found", {"record_name": name, "resolver": RESOLVER_NAME, "records_seen": 0}
        matched = any(_value_matches(record, verification.token_hash) for record in lookup.records)
        evidence = {
            "record_name": name,
            "resolver": RESOLVER_NAME,
            "records_seen": len(lookup.records),
            "matched": matched,
        }
        return matched, None if matched else "value_mismatch", evidence

    url = file_url(asset.hostname)
    fetch = fetcher.fetch(url)
    if fetch.error is not None:
        return False, fetch.error, {"file_url": url, "resolver": RESOLVER_NAME}
    status = fetch.status_code
    if status is None:  # pragma: no cover - a fetch returns either a status or an error
        return False, "connection_failed", {"file_url": url, "resolver": RESOLVER_NAME}
    if 300 <= status < 400:
        return False, "unexpected_redirect", {"file_url": url, "resolver": RESOLVER_NAME, "status_code": status}
    if status == 404:
        return False, "file_not_found", {"file_url": url, "resolver": RESOLVER_NAME, "status_code": status}
    if status != 200:
        return False, "unexpected_status", {"file_url": url, "resolver": RESOLVER_NAME, "status_code": status}
    matched = fetch.body is not None and _value_matches(fetch.body, verification.token_hash)
    evidence = {"file_url": url, "resolver": RESOLVER_NAME, "status_code": status, "matched": matched}
    return matched, None if matched else "value_mismatch", evidence


def _value_matches(published: str, token_hash: str) -> bool:
    """True when the published value is exactly `cybershield-verification=<token>` for this challenge."""
    value = published.strip()
    if not value.startswith(VERIFICATION_VALUE_PREFIX):
        return False
    candidate = value[len(VERIFICATION_VALUE_PREFIX) :]
    if not candidate:
        return False
    return constant_time_equals(sha256_hex(candidate), token_hash)


def _audit_attempt(
    session: Session,
    *,
    principal: PrincipalLike,
    context: RequestContext,
    asset: Asset,
    verification_id: uuid.UUID,
    method: str | None,
    outcome: str,
    reason: str | None,
    attempts: int | None,
) -> None:
    record(
        session,
        action="asset.verification_attempted",
        organization=principal.organization,
        actor_user_id=principal.user.id,
        actor_role=principal.role.value,
        resource_type="asset_verification",
        resource_id=verification_id,
        ip_address=context.ip_address,
        user_agent=context.user_agent,
        meta={
            "asset_id": str(asset.id),
            "method": method,
            "outcome": outcome,
            "reason": reason,
            "attempts": attempts,
        },
    )


__all__ = [
    "FAILURE_MESSAGES",
    "INSTRUCTIONS",
    "STATE_MESSAGES",
    "AttemptResult",
    "IssuedChallenge",
    "VerificationFailed",
    "VerificationUnavailable",
    "attempt_verification",
    "attempts_remaining",
    "challenge_value",
    "effective_status",
    "issue_challenge",
    "list_verifications",
]
