"""Ownership verification: the challenge lifecycle (plan Section 5.3; acceptance gate).

The probes are in-memory fakes (`tests/support/probes.py`), so these tests never
touch the network: they publish values in the fake resolver or fetcher and
assert what was queried and what was stored.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import ConflictError
from app.core.security import sha256_hex
from app.db.session import session_scope
from app.modules.assets import verification
from app.modules.assets.models import Asset, AssetVerification
from app.modules.assets.probes import FileFetch, TxtLookup
from app.modules.assets.verification import AttemptResult
from app.modules.audit.models import AuditLog
from app.modules.auth.dependencies import Principal
from app.modules.auth.models import User, UserSession
from app.modules.auth.service import RequestContext, utcnow
from app.modules.notifications.models import Notification
from app.modules.organizations.models import Organization, OrganizationMember
from tests.support.assets import (
    ASSETS_URL,
    asset_url,
    attempt,
    challenge_url,
    create_asset,
    csrf,
    issue_challenge,
    token_of,
    verifications_url,
    verify_url,
)
from tests.support.http import sign_in
from tests.support.probes import FakeFileFetcher, FakeTxtResolver

PREFIX = "cybershield-verification="
RECORD_NAME = "_cybershield-challenge.example.com"
FILE_URL = "https://example.com/.well-known/cybershield-verify.txt"


def _rows(admin_session: Session, organization_id: str, action: str) -> list[AuditLog]:
    admin_session.expire_all()
    return list(
        admin_session.scalars(
            select(AuditLog)
            .where(AuditLog.organization_id == organization_id, AuditLog.action == action)
            .order_by(AuditLog.created_at, AuditLog.id)
        )
    )


def _challenge(admin_session: Session, challenge_id: str) -> AssetVerification:
    admin_session.expire_all()
    row = admin_session.get(AssetVerification, challenge_id)
    assert row is not None
    return row


def _asset(admin_session: Session, asset_id: str) -> Asset:
    admin_session.expire_all()
    row = admin_session.get(Asset, asset_id)
    assert row is not None
    return row


class _Constraint:
    """The part of a database error the application reads: the constraint that was violated."""

    def __init__(self, name: str) -> None:
        self.diag = SimpleNamespace(constraint_name=name)


def _principal(session: Session, body: dict[str, Any]) -> Principal:
    """The signed-in owner, as the API dependency builds it."""
    user = session.get(User, body["user"]["id"])
    organization = session.get(Organization, body["organization"]["id"])
    user_session = session.scalar(select(UserSession).where(UserSession.user_id == body["user"]["id"]))
    member = session.scalar(select(OrganizationMember).where(OrganizationMember.user_id == body["user"]["id"]))
    assert user and organization and user_session and member
    return Principal(user=user, session=user_session, organization=organization, membership=member)


def _expire(admin_session: Session, challenge_id: str) -> None:
    admin_session.execute(
        update(AssetVerification)
        .where(AssetVerification.id == challenge_id)
        .values(expires_at=utcnow() - timedelta(minutes=1))
    )
    admin_session.commit()


def _database_text(admin_session: Session) -> str:
    """Everything the application stored about assets, challenges, audit rows, and notifications."""
    admin_session.expire_all()
    parts: list[str] = []
    for model in (Asset, AssetVerification, AuditLog, Notification):
        parts.extend(str(row) for row in admin_session.scalars(select(model)))
    return "\n".join(parts)


def _assert_failure(response: Any, reason: str, *, attempts: int, remaining: int) -> None:
    assert response.status_code == 400, response.text
    error = response.json()["error"]
    assert error["code"] == "verification_failed"
    assert error["details"] == {"reason": reason, "attempts": attempts, "attempts_remaining": remaining}
    assert error["message"] == verification.FAILURE_MESSAGES[reason]


def _assert_refused(response: Any, reason: str) -> None:
    assert response.status_code == 409, response.text
    error = response.json()["error"]
    assert error["code"] == "verification_unavailable"
    assert error["details"]["reason"] == reason
    assert error["message"] == verification.STATE_MESSAGES[reason]


# --- Issuing ------------------------------------------------------------------------------


def test_issue_returns_the_exact_record_name_and_value(
    api: TestClient, admin_session: Session, settings: Settings
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api, hostname="example.com")

    challenge = issue_challenge(api, asset["id"], "dns_txt")

    assert set(challenge) == {
        "id",
        "asset_id",
        "method",
        "status",
        "record_name",
        "file_url",
        "value",
        "issued_at",
        "expires_at",
        "instructions",
    }
    assert challenge["asset_id"] == asset["id"]
    assert challenge["method"] == "dns_txt"
    assert challenge["status"] == "pending"
    assert challenge["record_name"] == RECORD_NAME
    assert challenge["file_url"] is None
    token = token_of(challenge)
    assert len(token) == 43  # 256 bits, base64url
    assert challenge["value"] == f"{PREFIX}{token}"
    assert "TXT record" in challenge["instructions"]
    assert 23.9 < (_seconds(challenge["expires_at"]) - _seconds(challenge["issued_at"])) / 3600 <= 24

    row = _challenge(admin_session, challenge["id"])
    assert row.organization_id is not None and str(row.organization_id) == body["organization"]["id"]
    assert row.asset_id == uuid.UUID(asset["id"])
    assert row.method == "dns_txt"
    assert row.status == "pending"
    assert row.token_hash == sha256_hex(token)  # only the hash is stored
    assert row.issued_by_user_id is not None and str(row.issued_by_user_id) == body["user"]["id"]
    assert row.attempt_count == 0
    assert row.verified_at is None
    assert row.evidence is None
    assert row.failure_reason is None

    issued = _rows(admin_session, body["organization"]["id"], "asset.verification_challenge_issued")
    assert len(issued) == 1
    assert issued[0].resource_type == "asset_verification"
    assert str(issued[0].resource_id) == challenge["id"]
    assert issued[0].actor_role == "owner"
    assert issued[0].meta == {
        "asset_id": asset["id"],
        "hostname": "example.com",
        "method": "dns_txt",
        "expires_at": challenge["expires_at"].replace("Z", "+00:00"),
    }


def test_issue_returns_the_exact_file_url_and_value(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api, hostname="www.example.com", scheme="http")

    challenge = issue_challenge(api, asset["id"], "http_file")

    # The file is always fetched over HTTPS on port 443, whatever the asset's scheme.
    assert challenge["file_url"] == "https://www.example.com/.well-known/cybershield-verify.txt"
    assert challenge["record_name"] is None
    assert challenge["value"].startswith(PREFIX)
    assert "HTTPS" in challenge["instructions"]


def test_issue_uses_the_normalized_hostname(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api, hostname="München.de")
    challenge = issue_challenge(api, asset["id"])
    assert challenge["record_name"] == "_cybershield-challenge.xn--mnchen-3ya.de"


@pytest.mark.parametrize("payload", [{"method": "email"}, {}, {"method": "dns_txt", "token": "x"}, {"method": None}])
def test_issue_refuses_an_invalid_method(api: TestClient, admin_session: Session, payload: dict[str, object]) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    response = api.post(challenge_url(asset["id"]), json=payload, headers=csrf(api))
    assert response.status_code == 422
    assert admin_session.scalar(select(func.count()).select_from(AssetVerification)) == 0


def test_only_the_hash_is_stored_and_the_value_is_never_returned_again(
    api: TestClient, admin_session: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    token = token_of(challenge)

    assert token not in _database_text(admin_session)
    assert token not in caplog.text
    for response in (
        api.get(asset_url(asset["id"])),
        api.get(verifications_url(asset["id"])),
        api.get(ASSETS_URL),
        api.get("/api/v1/auth/me"),
        api.get("/api/v1/organizations/current"),
    ):
        assert token not in response.text
        assert PREFIX not in response.text

    # A second issue returns a different value; the first one is gone for good.
    second = issue_challenge(api, asset["id"], "http_file")
    assert token_of(second) != token
    assert token not in _database_text(admin_session)


def test_a_new_challenge_supersedes_the_pending_one(api: TestClient, admin_session: Session) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    first = issue_challenge(api, asset["id"], "dns_txt")
    second = issue_challenge(api, asset["id"], "http_file")

    assert _challenge(admin_session, first["id"]).status == "superseded"
    assert _challenge(admin_session, second["id"]).status == "pending"
    _assert_refused(attempt(api, asset["id"], first["id"]), "superseded")

    history = api.get(verifications_url(asset["id"])).json()
    assert history["total"] == 2
    assert [(item["id"], item["status"]) for item in history["items"]] == [
        (second["id"], "pending"),
        (first["id"], "superseded"),
    ]


def test_issue_requires_the_csrf_header_and_a_session(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    response = api.post(challenge_url(asset["id"]), json={"method": "dns_txt"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_failed"

    anonymous = TestClient(api.app)
    assert anonymous.post(challenge_url(asset["id"]), json={"method": "dns_txt"}).status_code == 401
    assert anonymous.post(verify_url(asset["id"]), json={"verification_id": str(uuid.uuid4())}).status_code == 401
    assert anonymous.get(verifications_url(asset["id"])).status_code == 401


def test_issuing_for_an_unknown_or_deleted_asset_is_not_found(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    assert api.post(challenge_url(uuid.uuid4()), json={"method": "dns_txt"}, headers=csrf(api)).status_code == 404
    assert api.delete(asset_url(asset["id"]), headers=csrf(api)).status_code == 200
    assert api.post(challenge_url(asset["id"]), json={"method": "dns_txt"}, headers=csrf(api)).status_code == 404


# --- DNS TXT ------------------------------------------------------------------------------


def test_dns_verification_succeeds_with_the_exact_value(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver, settings: Settings
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api, hostname="example.com")
    challenge = issue_challenge(api, asset["id"], "dns_txt")
    resolver.records = (challenge["value"],)

    response = attempt(api, asset["id"], challenge["id"])

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["outcome"] == "verified"
    assert result["asset"]["verification_status"] == "verified"
    assert result["asset"]["verification_method"] == "dns_txt"
    assert result["asset"]["verification_id"] == challenge["id"]
    assert result["asset"]["verified_at"] is not None
    assert result["asset"]["scannable"] is True
    assert result["verification"] == {
        "id": challenge["id"],
        "asset_id": asset["id"],
        "method": "dns_txt",
        "status": "verified",
        "record_name": RECORD_NAME,
        "file_url": None,
        "issued_at": challenge["issued_at"],
        "expires_at": challenge["expires_at"],
        "verified_at": result["verification"]["verified_at"],
        "attempt_count": 1,
        "attempts_remaining": settings.VERIFICATION_MAX_ATTEMPTS - 1,
        "failure_reason": None,
        "evidence": {"record_name": RECORD_NAME, "resolver": "system", "records_seen": 1, "matched": True},
    }
    assert resolver.calls == [RECORD_NAME]  # only the challenge name is queried

    row = _challenge(admin_session, challenge["id"])
    assert row.status == "verified"
    assert row.verified_at is not None
    assert row.attempt_count == 1
    assert row.token_hash == sha256_hex(token_of(challenge))
    stored = _asset(admin_session, asset["id"])
    assert stored.verification_status == "verified"
    assert stored.verification_method == "dns_txt"
    assert stored.verification_id == row.id

    verified = _rows(admin_session, body["organization"]["id"], "asset.verified")
    assert len(verified) == 1
    assert verified[0].resource_type == "asset"
    assert str(verified[0].resource_id) == asset["id"]
    assert verified[0].meta == {
        "hostname": "example.com",
        "method": "dns_txt",
        "verification_id": challenge["id"],
    }
    attempted = _rows(admin_session, body["organization"]["id"], "asset.verification_attempted")
    assert len(attempted) == 1
    assert attempted[0].meta == {
        "asset_id": asset["id"],
        "method": "dns_txt",
        "outcome": "verified",
        "reason": None,
        "attempts": 1,
    }
    assert token_of(challenge) not in _database_text(admin_session)

    notification = admin_session.scalar(select(Notification))
    assert notification is not None
    assert notification.type == "asset_verified"
    assert notification.user_id is not None and str(notification.user_id) == body["user"]["id"]
    assert notification.payload == {"asset_id": asset["id"]}
    assert notification.read_at is None


def test_dns_verification_ignores_surrounding_whitespace(api: TestClient, resolver: FakeTxtResolver) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = (f"  {challenge['value']}\n",)
    assert attempt(api, asset["id"], challenge["id"]).status_code == 200


def test_dns_verification_finds_the_value_among_other_records(api: TestClient, resolver: FakeTxtResolver) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = ("v=spf1 -all", challenge["value"], "another=value")
    response = attempt(api, asset["id"], challenge["id"])
    assert response.status_code == 200
    # The other values are counted, never stored.
    assert response.json()["verification"]["evidence"] == {
        "record_name": RECORD_NAME,
        "resolver": "system",
        "records_seen": 3,
        "matched": True,
    }


@pytest.mark.parametrize("error", [None, "not_found"])
def test_dns_verification_fails_when_the_record_is_missing(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver, error: str | None
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.error = error

    response = attempt(api, asset["id"], challenge["id"])

    _assert_failure(response, "record_not_found", attempts=1, remaining=4)
    assert _challenge(admin_session, challenge["id"]).status == "pending"  # not consumed
    assert _asset(admin_session, asset["id"]).verification_status == "pending_verification"
    assert _challenge(admin_session, challenge["id"]).evidence == {
        "record_name": RECORD_NAME,
        "resolver": "system",
        "records_seen": 0,
    }


@pytest.mark.parametrize(
    "published",
    [
        "cybershield-verification=wrong-token",
        "cybershield-verification=",
        "cybershield-verification",
        "cybershield-verify=token",
        "token-only",
        "cybershield-verification=one two",
        "cybershield-verification=abc\ncybershield-verification=def",
    ],
)
def test_dns_verification_fails_on_a_value_that_does_not_match(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver, published: str
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = (published,)

    response = attempt(api, asset["id"], challenge["id"])

    _assert_failure(response, "value_mismatch", attempts=1, remaining=4)
    row = _challenge(admin_session, challenge["id"])
    assert row.status == "pending"
    assert row.failure_reason == "value_mismatch"
    assert row.evidence == {"record_name": RECORD_NAME, "resolver": "system", "records_seen": 1, "matched": False}
    assert published not in str(row.evidence)


def test_dns_verification_fails_when_the_lookup_fails(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.error = "lookup_failed"

    _assert_failure(attempt(api, asset["id"], challenge["id"]), "dns_lookup_failed", attempts=1, remaining=4)
    assert _challenge(admin_session, challenge["id"]).status == "pending"


# --- HTTP file ----------------------------------------------------------------------------


def test_http_verification_succeeds_with_the_exact_body(
    api: TestClient, admin_session: Session, fetcher: FakeFileFetcher
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api, hostname="example.com")
    challenge = issue_challenge(api, asset["id"], "http_file")
    fetcher.serve(f"{challenge['value']}\n")

    response = attempt(api, asset["id"], challenge["id"])

    assert response.status_code == 200, response.text
    assert fetcher.calls == [FILE_URL]  # only the exact URL is fetched
    result = response.json()
    assert result["asset"]["verification_status"] == "verified"
    assert result["asset"]["verification_method"] == "http_file"
    assert result["asset"]["scannable"] is True
    assert result["verification"]["record_name"] is None
    assert result["verification"]["file_url"] == FILE_URL
    assert result["verification"]["evidence"] == {
        "file_url": FILE_URL,
        "resolver": "system",
        "status_code": 200,
        "matched": True,
    }
    assert _asset(admin_session, asset["id"]).verification_method == "http_file"
    assert _rows(admin_session, body["organization"]["id"], "asset.verified")[0].meta["method"] == "http_file"


@pytest.mark.parametrize(
    ("fetch", "reason"),
    [
        (FileFetch(status_code=404), "file_not_found"),
        (FileFetch(status_code=403), "unexpected_status"),
        (FileFetch(status_code=500), "unexpected_status"),
        (FileFetch(status_code=301), "unexpected_redirect"),
        (FileFetch(status_code=302), "unexpected_redirect"),
        (FileFetch(status_code=307), "unexpected_redirect"),
        (FileFetch(status_code=200, body="cybershield-verification=wrong"), "value_mismatch"),
        (FileFetch(status_code=200, body=""), "value_mismatch"),
        (FileFetch(status_code=200, body="<html>not the file</html>"), "value_mismatch"),
        (FileFetch(status_code=200, error="response_too_large"), "response_too_large"),
        (FileFetch(error="connection_refused"), "connection_refused"),
        (FileFetch(error="connection_timeout"), "connection_timeout"),
        (FileFetch(error="connection_failed"), "connection_failed"),
        (FileFetch(error="destination_denied"), "destination_denied"),
    ],
)
def test_http_verification_fails_for_a_specific_reason(
    api: TestClient, admin_session: Session, fetcher: FakeFileFetcher, fetch: FileFetch, reason: str
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"], "http_file")
    fetcher.response = fetch

    response = attempt(api, asset["id"], challenge["id"])

    _assert_failure(response, reason, attempts=1, remaining=4)
    row = _challenge(admin_session, challenge["id"])
    assert row.status == "pending"
    assert row.failure_reason == reason
    assert row.evidence is not None and row.evidence["file_url"] == FILE_URL
    if reason == "value_mismatch":
        assert row.evidence["status_code"] == 200 and row.evidence["matched"] is False
    else:
        assert "matched" not in row.evidence
    assert _asset(admin_session, asset["id"]).verification_status == "pending_verification"


# --- Attempts, expiry, replay ---------------------------------------------------------------


def test_a_failed_attempt_does_not_consume_the_challenge(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = ("cybershield-verification=typo",)
    _assert_failure(attempt(api, asset["id"], challenge["id"]), "value_mismatch", attempts=1, remaining=4)

    resolver.records = (challenge["value"],)
    assert attempt(api, asset["id"], challenge["id"]).status_code == 200

    row = _challenge(admin_session, challenge["id"])
    assert row.status == "verified"
    assert row.attempt_count == 2
    assert row.failure_reason is None
    attempted = _rows(admin_session, body["organization"]["id"], "asset.verification_attempted")
    assert [row.meta["outcome"] for row in attempted] == ["failed", "verified"]


def test_the_attempt_cap_fails_the_challenge(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver, settings: Settings
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = ("cybershield-verification=wrong",)
    limit = settings.VERIFICATION_MAX_ATTEMPTS

    for number in range(1, limit + 1):
        _assert_failure(
            attempt(api, asset["id"], challenge["id"]),
            "value_mismatch",
            attempts=number,
            remaining=limit - number,
        )
    assert _challenge(admin_session, challenge["id"]).status == "failed"

    # Even the right value is refused once the challenge has failed.
    resolver.records = (challenge["value"],)
    _assert_refused(attempt(api, asset["id"], challenge["id"]), "too_many_attempts")
    assert resolver.calls == [RECORD_NAME] * limit  # the refused attempt made no lookup
    assert _asset(admin_session, asset["id"]).verification_status == "pending_verification"
    attempted = _rows(admin_session, body["organization"]["id"], "asset.verification_attempted")
    assert [row.meta["outcome"] for row in attempted] == ["failed"] * limit + ["refused"]
    assert attempted[-1].meta["reason"] == "too_many_attempts"


def test_an_expired_challenge_is_refused(api: TestClient, admin_session: Session, resolver: FakeTxtResolver) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = (challenge["value"],)
    _expire(admin_session, challenge["id"])

    _assert_refused(attempt(api, asset["id"], challenge["id"]), "expired")

    assert resolver.calls == []  # an expired challenge is never checked against the record
    assert _challenge(admin_session, challenge["id"]).status == "expired"
    assert _asset(admin_session, asset["id"]).verification_status == "pending_verification"
    attempted = _rows(admin_session, body["organization"]["id"], "asset.verification_attempted")
    assert attempted[-1].meta["outcome"] == "refused"
    assert attempted[-1].meta["reason"] == "expired"


def test_an_expired_challenge_reads_as_expired_in_the_history(api: TestClient, admin_session: Session) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    _expire(admin_session, challenge["id"])

    history = api.get(verifications_url(asset["id"])).json()
    assert [(item["id"], item["status"]) for item in history["items"]] == [(challenge["id"], "expired")]
    assert _challenge(admin_session, challenge["id"]).status == "pending"  # the retention command persists it


def test_a_used_challenge_is_never_accepted_again(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = (challenge["value"],)
    assert attempt(api, asset["id"], challenge["id"]).status_code == 200

    replay = attempt(api, asset["id"], challenge["id"])

    _assert_refused(replay, "already_used")
    assert resolver.calls == [RECORD_NAME]  # the replay made no lookup
    row = _challenge(admin_session, challenge["id"])
    assert row.status == "verified"
    assert row.attempt_count == 1  # a refused replay is not an attempt against the cap
    assert _asset(admin_session, asset["id"]).verification_status == "verified"
    attempted = _rows(admin_session, body["organization"]["id"], "asset.verification_attempted")
    assert [row.meta["outcome"] for row in attempted] == ["verified", "refused"]
    assert len(_rows(admin_session, body["organization"]["id"], "asset.verified")) == 1


def test_a_verified_value_cannot_verify_a_later_challenge(api: TestClient, resolver: FakeTxtResolver) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    first = issue_challenge(api, asset["id"])
    resolver.records = (first["value"],)
    assert attempt(api, asset["id"], first["id"]).status_code == 200

    second = issue_challenge(api, asset["id"])
    resolver.records = (first["value"],)  # the owner left the old record in place
    _assert_failure(attempt(api, asset["id"], second["id"]), "value_mismatch", attempts=1, remaining=4)

    # The asset stays verified by the first challenge.
    current = api.get(asset_url(asset["id"])).json()
    assert current["verification_status"] == "verified"
    assert current["verification_id"] == first["id"]


def test_two_concurrent_attempts_with_the_correct_value_succeed_once(
    api: TestClient, admin_session: Session, settings: Settings
) -> None:
    body = sign_in(api, organization_name="Concurrent Org")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    barrier = threading.Barrier(2, timeout=20)

    class BlockingResolver:
        def resolve_txt(self, name: str) -> TxtLookup:
            barrier.wait()  # both attempts have read the pending challenge before either writes
            return TxtLookup((challenge["value"],))

    results: list[object] = []

    def worker() -> None:
        try:
            with session_scope(body["organization"]["id"]) as session:
                principal = _principal(session, body)
                results.append(
                    verification.attempt_verification(
                        session,
                        settings,
                        principal=principal,
                        asset_id=uuid.UUID(asset["id"]),
                        verification_id=uuid.UUID(challenge["id"]),
                        resolver=BlockingResolver(),
                        fetcher=FakeFileFetcher(),
                        context=RequestContext(ip_address="127.0.0.1", user_agent="test"),
                    )
                )
        except Exception as exc:  # reported by the assertions below
            results.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=40)

    assert len(results) == 2, results
    assert all(isinstance(result, AttemptResult) for result in results), results
    outcomes = sorted(result.outcome for result in results)  # type: ignore[union-attr]
    assert outcomes == ["refused", "verified"]
    refused = next(result for result in results if result.outcome == "refused")  # type: ignore[union-attr]
    assert refused.reason == "already_used"  # type: ignore[union-attr]

    row = _challenge(admin_session, challenge["id"])
    assert row.status == "verified"
    assert row.attempt_count == 1
    assert _asset(admin_session, asset["id"]).verification_status == "verified"
    assert len(_rows(admin_session, body["organization"]["id"], "asset.verified")) == 1
    assert len(_rows(admin_session, body["organization"]["id"], "asset.verification_attempted")) == 2


def test_two_challenges_issued_at_once_leave_one_pending(
    api: TestClient, admin_session: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The supersede step cannot see another transaction's uncommitted row; the unique index is the backstop."""
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    for constraint, expected in (
        ("uq_asset_verifications_pending", ConflictError),
        ("ck_asset_verifications_method", IntegrityError),
    ):
        with session_scope(body["organization"]["id"]) as session:
            principal = _principal(session, body)

            def flush(constraint: str = constraint) -> None:
                raise IntegrityError("INSERT INTO asset_verifications", {}, _Constraint(constraint))

            monkeypatch.setattr(session, "flush", flush)
            with pytest.raises(expected) as info:
                verification.issue_challenge(
                    session,
                    settings,
                    principal=principal,
                    asset_id=uuid.UUID(asset["id"]),
                    method="dns_txt",
                    context=RequestContext(ip_address="127.0.0.1", user_agent="test"),
                )
        if expected is ConflictError:
            assert info.value.status_code == 409
            assert info.value.code == "conflict"
    assert admin_session.scalar(select(func.count()).select_from(AssetVerification)) == 0


# --- Binding -------------------------------------------------------------------------------


def test_a_challenge_is_bound_to_its_asset(api: TestClient, admin_session: Session, resolver: FakeTxtResolver) -> None:
    sign_in(api, organization_name="Analytical Engines")
    first_asset = create_asset(api, hostname="first.example.com")
    second_asset = create_asset(api, hostname="second.example.com")
    challenge = issue_challenge(api, first_asset["id"])
    resolver.records = (challenge["value"],)

    # The challenge of one asset is not found on another asset of the same organization.
    response = attempt(api, second_asset["id"], challenge["id"])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert resolver.calls == []

    # And its value does not verify the other asset's own challenge.
    own = issue_challenge(api, second_asset["id"])
    _assert_failure(attempt(api, second_asset["id"], own["id"]), "value_mismatch", attempts=1, remaining=4)
    assert _asset(admin_session, second_asset["id"]).verification_status == "pending_verification"
    assert _asset(admin_session, first_asset["id"]).verification_status == "pending_verification"


def test_a_challenge_is_bound_to_its_organization(
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    resolver: FakeTxtResolver,
) -> None:
    body_a = sign_in(api, organization_name="Organization A")
    asset_a = create_asset(api, hostname="a.example.com")
    challenge_a = issue_challenge(api, asset_a["id"])
    resolver.records = (challenge_a["value"],)
    assert attempt(api, asset_a["id"], challenge_a["id"]).status_code == 200

    client_b = make_client()
    body_b = sign_in(client_b, organization_name="Organization B")
    asset_b = create_asset(client_b, hostname="b.example.com")
    own_b = issue_challenge(client_b, asset_b["id"])
    resolver.records = (challenge_a["value"],)  # organization A's value is published at B's name

    # B cannot use A's challenge id, and A's value does not verify B's asset.
    assert attempt(client_b, asset_b["id"], challenge_a["id"]).status_code == 404
    _assert_failure(attempt(client_b, asset_b["id"], own_b["id"]), "value_mismatch", attempts=1, remaining=4)

    admin_session.expire_all()
    assert _asset(admin_session, asset_b["id"]).organization_id is not None
    assert str(_asset(admin_session, asset_b["id"]).organization_id) == body_b["organization"]["id"]
    assert str(_challenge(admin_session, challenge_a["id"]).organization_id) == body_a["organization"]["id"]
    assert _asset(admin_session, asset_b["id"]).verification_status == "pending_verification"


def test_an_unknown_challenge_is_not_found_and_nothing_is_probed(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver, fetcher: FakeFileFetcher
) -> None:
    body = sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    issue_challenge(api, asset["id"])
    unknown = uuid.uuid4()

    response = attempt(api, asset["id"], unknown)

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert resolver.calls == []
    assert fetcher.calls == []
    attempted = _rows(admin_session, body["organization"]["id"], "asset.verification_attempted")
    assert len(attempted) == 1
    assert attempted[0].resource_id == unknown
    assert attempted[0].meta == {
        "asset_id": asset["id"],
        "method": None,
        "outcome": "unknown_challenge",
        "reason": None,
        "attempts": None,
    }


# --- Cancellation ---------------------------------------------------------------------------


def test_changing_the_target_cancels_the_challenge(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api, hostname="example.com")
    challenge = issue_challenge(api, asset["id"])
    resolver.records = (challenge["value"],)

    assert api.patch(asset_url(asset["id"]), json={"hostname": "www.example.com"}, headers=csrf(api)).status_code == 200
    _assert_refused(attempt(api, asset["id"], challenge["id"]), "cancelled")

    assert resolver.calls == []
    assert _challenge(admin_session, challenge["id"]).status == "cancelled"


def test_deleting_the_asset_cancels_the_challenge_and_hides_everything(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    challenge = issue_challenge(api, asset["id"])
    resolver.records = (challenge["value"],)

    assert api.delete(asset_url(asset["id"]), headers=csrf(api)).status_code == 200

    assert attempt(api, asset["id"], challenge["id"]).status_code == 404
    assert api.post(challenge_url(asset["id"]), json={"method": "dns_txt"}, headers=csrf(api)).status_code == 404
    assert api.get(verifications_url(asset["id"])).status_code == 404
    assert resolver.calls == []
    assert _challenge(admin_session, challenge["id"]).status == "cancelled"


# --- History, rate limit, and the scanning rule -----------------------------------------------


def test_the_history_is_paginated_and_never_shows_a_value(api: TestClient) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    issued = [issue_challenge(api, asset["id"], method) for method in ("dns_txt", "http_file", "dns_txt")]

    page = api.get(verifications_url(asset["id"])).json()
    assert page["total"] == 3
    assert [item["id"] for item in page["items"]] == [issued[2]["id"], issued[1]["id"], issued[0]["id"]]
    fields = {
        "id",
        "asset_id",
        "method",
        "status",
        "record_name",
        "file_url",
        "issued_at",
        "expires_at",
        "verified_at",
        "attempt_count",
        "attempts_remaining",
        "failure_reason",
        "evidence",
    }
    for item in page["items"]:
        assert set(item) == fields
        assert item["attempt_count"] == 0
        assert item["attempts_remaining"] == 5
    for challenge in issued:
        assert challenge["value"] not in api.get(verifications_url(asset["id"])).text

    first = api.get(verifications_url(asset["id"]), params={"limit": 2}).json()
    assert [item["id"] for item in first["items"]] == [issued[2]["id"], issued[1]["id"]]
    assert first["total"] == 3
    assert api.get(verifications_url(asset["id"]), params={"limit": 0}).status_code == 422
    assert api.get(verifications_url(uuid.uuid4())).status_code == 404


def test_issuing_and_verifying_share_one_rate_limit(limited_api: TestClient, settings: Settings) -> None:
    sign_in(limited_api, organization_name="Analytical Engines")
    asset = create_asset(limited_api)
    limit = settings.VERIFICATION_RATE_LIMIT_PER_HOUR
    first = issue_challenge(limited_api, asset["id"])
    unknown = uuid.uuid4()

    # The hourly allowance is ten calls to the two verification endpoints together,
    # whatever their outcome.
    for _ in range(limit - 1):
        assert attempt(limited_api, asset["id"], unknown).status_code == 404
    refused = limited_api.post(challenge_url(asset["id"]), json={"method": "dns_txt"}, headers=csrf(limited_api))
    assert refused.status_code == 429
    error = refused.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["details"] == {"bucket": "verification", "limit": limit, "window_seconds": 3600}
    assert int(refused.headers["retry-after"]) >= 1
    assert attempt(limited_api, asset["id"], first["id"]).status_code == 429

    # The limit is per organization: another organization's allowance is untouched.
    other = TestClient(limited_api.app)
    sign_in(other, organization_name="Other Engines")
    other_asset = create_asset(other)
    assert issue_challenge(other, other_asset["id"])["status"] == "pending"

    # Reading is not limited.
    assert limited_api.get(verifications_url(asset["id"])).status_code == 200


def test_only_a_verified_asset_that_is_not_deleted_is_scannable(
    api: TestClient, admin_session: Session, resolver: FakeTxtResolver
) -> None:
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api, hostname="example.com")
    assert asset["scannable"] is False
    assert _asset(admin_session, asset["id"]).is_scannable is False

    challenge = issue_challenge(api, asset["id"])
    resolver.records = (challenge["value"],)
    assert attempt(api, asset["id"], challenge["id"]).json()["asset"]["scannable"] is True
    assert _asset(admin_session, asset["id"]).is_scannable is True

    # A change of target takes the permission away at once.
    assert api.patch(asset_url(asset["id"]), json={"scheme": "http"}, headers=csrf(api)).json()["scannable"] is False
    assert _asset(admin_session, asset["id"]).is_scannable is False

    # So does deletion.
    assert api.patch(asset_url(asset["id"]), json={"scheme": "https"}, headers=csrf(api)).json()["scannable"] is False
    admin_session.execute(update(Asset).where(Asset.id == asset["id"]).values(verification_status="verified"))
    admin_session.commit()
    assert api.get(asset_url(asset["id"])).json()["scannable"] is True
    assert api.delete(asset_url(asset["id"]), headers=csrf(api)).status_code == 200
    assert _asset(admin_session, asset["id"]).is_scannable is False


def test_no_route_starts_an_assessment(api: TestClient) -> None:
    """Assessments arrive with the scan work package; this package exposes no way to start one."""
    sign_in(api, organization_name="Analytical Engines")
    asset = create_asset(api)
    for path in ("/api/v1/scans", f"{ASSETS_URL}/{asset['id']}/scans", f"{ASSETS_URL}/{asset['id']}/assess"):
        response = api.post(path, json={"asset_id": asset["id"]}, headers=csrf(api))
        assert response.status_code in (404, 405), (path, response.status_code)


def _seconds(value: str) -> float:
    return datetime.fromisoformat(value).timestamp()
