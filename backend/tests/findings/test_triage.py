"""Triage: `PATCH /findings/{id}` (WP6, decision D4).

A valid change writes the finding update, exactly one `finding_events` row,
and exactly one `audit_logs` row in one transaction. A request that changes
nothing writes nothing and answers `200`. A change that fails is rolled back
completely.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import MAX_TEXT_LENGTH, TRIAGE_STATUSES
from app.core.errors import ValidationError
from app.core.permissions import Role
from app.db.session import session_scope
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.auth.service import RequestContext
from app.modules.findings import service
from app.modules.findings.models import Finding, FindingEvent
from app.modules.findings.schemas import sanitize_note
from tests.findings.conftest import (
    FINDINGS_URL,
    add_finding,
    arrange_organization,
    client_with_settings,
    events_url,
    finding_url,
    triage,
)
from tests.support.http import csrf, login
from tests.support.worker import wait_for_blocked_lock

pytestmark = pytest.mark.integration

NOTE = "The owner accepted the risk until the next release."


def _row(admin_session: Session, finding_id: object) -> Finding:
    admin_session.expire_all()
    row = admin_session.get(Finding, finding_id)
    assert row is not None
    return row


def _events(admin_session: Session, finding_id: object) -> list[FindingEvent]:
    admin_session.expire_all()
    return list(
        admin_session.scalars(
            select(FindingEvent)
            .where(FindingEvent.finding_id == finding_id)
            .order_by(FindingEvent.created_at, FindingEvent.id)
        )
    )


def _audit(admin_session: Session, finding_id: object) -> list[AuditLog]:
    admin_session.expire_all()
    return list(
        admin_session.scalars(
            select(AuditLog).where(AuditLog.resource_id == finding_id).order_by(AuditLog.created_at, AuditLog.id)
        )
    )


def _triage_audit_count(admin_session: Session) -> int:
    """Audit rows written by triage; registration has written others."""
    admin_session.expire_all()
    return int(
        admin_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == "finding.triaged"))
        or 0
    )


def _assert_nothing_was_written(admin_session: Session, finding_id: object) -> None:
    row = _row(admin_session, finding_id)
    assert row.triage_status == "open"
    assert row.triage_note is None
    assert row.triaged_at is None
    assert row.triaged_by_user_id is None
    assert _events(admin_session, finding_id) == []
    assert _audit(admin_session, finding_id) == []


class _Principal:
    """The caller as the service needs it, for a direct call."""

    def __init__(self, user_id: uuid.UUID, organization: Any) -> None:
        self.user = type("Actor", (), {"id": user_id})()
        self.organization = organization

    @property
    def role(self) -> Role:
        return Role.OWNER


@pytest.mark.parametrize(
    ("status", "note"),
    [
        ("open", None),
        ("in_progress", "Working on it."),
        ("accepted", "The owner accepted the risk."),
        ("false_positive", "The header is present on the API host."),
        ("resolved", "Fixed and verified."),
    ],
)
def test_every_status_can_be_set(api: TestClient, admin_session: Session, status: str, note: str | None) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization, triage_status="in_progress")

    response = triage(api, finding.id, status, note)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["triage_status"] == status
    assert body["triage_note"] == note
    assert body["triaged_by_user_id"] == str(arranged.user_id)
    assert body["triaged_at"] is not None

    row = _row(admin_session, finding.id)
    assert row.triage_status == status
    assert row.triage_note == note
    assert row.triaged_by_user_id == arranged.user_id
    assert row.triaged_at is not None
    events = _events(admin_session, finding.id)
    assert len(events) == 1
    assert events[0].event_type == "triage_changed"
    assert events[0].previous_status == "in_progress"
    assert events[0].new_status == status
    assert events[0].note == note
    assert events[0].actor_user_id == arranged.user_id
    assert len(_audit(admin_session, finding.id)) == 1


@pytest.mark.parametrize("status", ["false_positive", "accepted"])
@pytest.mark.parametrize("note", [None, "", "   ", "\t\n", "\x00\x01\x7f"])
def test_a_note_is_required_for_a_false_positive_and_for_an_accepted_finding(
    api: TestClient, admin_session: Session, status: str, note: str | None
) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    response = triage(api, finding.id, status, note)

    assert response.status_code == 422, response.text
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    detail = error["details"]["errors"][0]
    assert detail["location"] == ["body"]
    assert "A note is required" in detail["message"]
    _assert_nothing_was_written(admin_session, finding.id)


def test_a_note_is_optional_for_the_other_statuses(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization, triage_status="accepted", triage_note="Earlier.")

    response = triage(api, finding.id, "in_progress", None)

    assert response.status_code == 200
    assert response.json()["triage_note"] is None
    row = _row(admin_session, finding.id)
    assert row.triage_status == "in_progress"
    assert row.triage_note is None  # a null note clears the note


def test_the_note_is_sanitized_and_bounded(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    # Control characters and line breaks are removed, a tab becomes a space, and the ends are trimmed.
    response = triage(api, finding.id, "in_progress", "  first\x00 line\tsecond\x7f\n")
    assert response.status_code == 200
    assert response.json()["triage_note"] == "first line second"
    assert _row(admin_session, finding.id).triage_note == "first line second"

    # The longest note that is accepted is stored as it is.
    longest = "x" * MAX_TEXT_LENGTH
    assert triage(api, finding.id, "resolved", longest).status_code == 200
    assert _row(admin_session, finding.id).triage_note == longest
    assert len(_row(admin_session, finding.id).triage_note or "") == MAX_TEXT_LENGTH

    # One character more is refused, not cut: nothing is written.
    before = _row(admin_session, finding.id)
    events_before = len(_events(admin_session, finding.id))
    audit_before = len(_audit(admin_session, finding.id))
    refused = triage(api, finding.id, "in_progress", "x" * (MAX_TEXT_LENGTH + 1))
    assert refused.status_code == 422
    assert refused.json()["error"]["code"] == "validation_error"
    after = _row(admin_session, finding.id)
    assert (after.triage_status, after.triage_note, after.triaged_at) == (
        before.triage_status,
        before.triage_note,
        before.triaged_at,
    )
    assert len(_events(admin_session, finding.id)) == events_before
    assert len(_audit(admin_session, finding.id)) == audit_before


def test_the_note_cannot_carry_invisible_or_reordering_characters(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    # Bidi overrides, zero-width and other format characters, the C1 controls and the Unicode line
    # and paragraph separators are removed; every other Unicode space becomes one ordinary space.
    note = (
        "safe\u202eevil"  # right-to-left override
        "\u2028line\u2029para"  # line and paragraph separators
        "\u200bzero\u200djoin\ufeffbom\u00adsoft"  # zero-width space and joiner, byte-order mark, soft hyphen
        "\x85nel\x85"  # C1 control (NEL)
        "no\u00a0break\u2003em"  # no-break space and em space
    )

    response = triage(api, finding.id, "in_progress", note)

    assert response.status_code == 200, response.text
    stored = "safeevillineparazerojoinbomsoftnelno break em"
    assert response.json()["triage_note"] == stored
    assert _row(admin_session, finding.id).triage_note == stored
    # Nothing of the kind is left anywhere in the response.
    for character in ("\u202e", "\u2028", "\u2029", "\u200b", "\u200d", "\ufeff", "\u00ad", "\x85", "\u00a0", "\u2003"):
        assert character not in response.text
    # The sanitizer of the service removes a lone surrogate as well.
    assert sanitize_note("a\ud800b") == "ab"

    # A lone surrogate is not a string the request model accepts: the request is refused and
    # nothing is written. The body is sent as escaped JSON, because the client cannot encode it.
    raw = json.dumps({"triage_status": "in_progress", "triage_note": "\ud800"}).encode("ascii")
    refused = api.patch(finding_url(finding.id), content=raw, headers={**csrf(api), "Content-Type": "application/json"})
    assert refused.status_code == 422
    assert refused.json()["error"]["code"] == "validation_error"
    assert len(_events(admin_session, finding.id)) == 1


def test_an_unchanged_request_writes_nothing_and_returns_the_finding(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    first = triage(api, finding.id, "in_progress", "Working on it.")
    assert first.status_code == 200
    before = _row(admin_session, finding.id)

    again = triage(api, finding.id, "in_progress", "Working on it.")
    # A note that normalizes to the stored text is the same request.
    same = triage(api, finding.id, "in_progress", "  Working on it.\x00 ")

    for response in (again, same):
        assert response.status_code == 200
        assert response.json() == first.json()
    after = _row(admin_session, finding.id)
    assert (after.triage_status, after.triage_note, after.triaged_at, after.updated_at) == (
        before.triage_status,
        before.triage_note,
        before.triaged_at,
        before.updated_at,
    )
    assert len(_events(admin_session, finding.id)) == 1
    assert len(_audit(admin_session, finding.id)) == 1

    # Changing only the note, or only the status, is a change.
    assert triage(api, finding.id, "in_progress", "Still working on it.").status_code == 200
    assert triage(api, finding.id, "resolved", "Still working on it.").status_code == 200
    # A null note with an unchanged status clears the note; that is a change as well.
    cleared = triage(api, finding.id, "resolved", None)
    assert cleared.status_code == 200
    assert cleared.json()["triage_note"] is None
    assert len(_events(admin_session, finding.id)) == 4
    assert len(_audit(admin_session, finding.id)) == 4


def test_a_change_writes_the_finding_one_event_and_one_audit_row(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    response = triage(api, finding.id, "accepted", NOTE)

    assert response.status_code == 200
    row = _row(admin_session, finding.id)
    events = _events(admin_session, finding.id)
    audit = _audit(admin_session, finding.id)
    assert len(events) == 1
    assert len(audit) == 1

    event = events[0]
    assert event.organization_id == arranged.organization.id
    assert event.finding_id == finding.id
    assert event.actor_user_id == arranged.user_id
    assert event.event_type == "triage_changed"
    assert (event.previous_status, event.new_status, event.note) == ("open", "accepted", NOTE)
    assert event.created_at == row.triaged_at  # one moment, one transaction

    entry = audit[0]
    assert entry.action == "finding.triaged"
    assert entry.resource_type == "finding"
    assert entry.resource_id == finding.id
    assert entry.organization_id == arranged.organization.id
    assert entry.organization_slug == arranged.organization.slug
    assert entry.actor_user_id == arranged.user_id
    assert entry.actor_role == "owner"
    assert entry.ip_address == "testclient"
    assert entry.user_agent == "testclient"
    assert entry.source == "api"
    assert entry.meta == {"previous_status": "open", "new_status": "accepted"}
    # The note is on the finding and in the history, never in the audit row.
    assert NOTE not in str(entry.meta)
    assert NOTE not in (entry.user_agent or "")
    assert row.triage_note == NOTE

    # The history endpoint shows the same single event.
    history = api.get(events_url(finding.id))
    assert history.status_code == 200
    assert history.json()["total"] == 1
    assert history.json()["items"][0]["id"] == str(event.id)
    assert history.json()["items"][0]["note"] == NOTE
    assert history.json()["items"][0]["actor_user_id"] == str(arranged.user_id)


def test_every_change_of_a_sequence_is_recorded_once(api: TestClient, admin_session: Session) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    for status, note in (
        ("in_progress", None),
        ("accepted", NOTE),
        ("resolved", None),
        ("open", None),
    ):
        assert triage(api, finding.id, status, note).status_code == 200

    events = _events(admin_session, finding.id)
    assert [(event.previous_status, event.new_status, event.note) for event in events] == [
        ("open", "in_progress", None),
        ("in_progress", "accepted", NOTE),
        ("accepted", "resolved", None),
        ("resolved", "open", None),
    ]
    audit = _audit(admin_session, finding.id)
    assert [entry.meta for entry in audit] == [
        {"previous_status": previous, "new_status": new}
        for previous, new in (
            ("open", "in_progress"),
            ("in_progress", "accepted"),
            ("accepted", "resolved"),
            ("resolved", "open"),
        )
    ]
    assert _row(admin_session, finding.id).triage_status == "open"
    assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 4
    assert _triage_audit_count(admin_session) == 4


@pytest.mark.parametrize("failing", ["record", "FindingEvent"])
def test_a_change_that_fails_is_rolled_back_completely(
    api: TestClient, admin_session: Session, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the database is unavailable")

    def refuse_after_the_change_is_sent(session: Session, **kwargs: Any) -> Any:
        # The finding update and the event are in the transaction when the audit insert fails.
        session.flush()
        raise RuntimeError("the audit table is unavailable")

    monkeypatch.setattr(
        f"app.modules.findings.service.{failing}", refuse_after_the_change_is_sent if failing == "record" else refuse
    )
    strict = TestClient(api.app, raise_server_exceptions=False)
    strict.cookies.update(api.cookies)

    response = strict.patch(
        finding_url(finding.id),
        json={"triage_status": "accepted", "triage_note": NOTE},
        headers=csrf(strict),
    )

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert NOTE not in response.text
    _assert_nothing_was_written(admin_session, finding.id)


def test_two_simultaneous_requests_are_applied_one_after_the_other(
    api: TestClient, make_client: Callable[[], TestClient], admin_session: Session
) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    other = make_client()
    other.cookies.update(api.cookies)

    results: list[Any] = []
    barrier = threading.Barrier(2, timeout=30)

    def request(client: TestClient, status: str) -> None:
        barrier.wait()
        results.append(triage(client, finding.id, status, f"Set to {status}."))

    threads = [
        threading.Thread(target=request, args=(api, "in_progress")),
        threading.Thread(target=request, args=(other, "accepted")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)

    assert sorted(response.status_code for response in results) == [200, 200]
    events = _events(admin_session, finding.id)
    assert len(events) == 2
    # The history is a chain: neither request overwrote the other unseen.
    assert events[0].previous_status == "open"
    assert events[1].previous_status == events[0].new_status
    assert {event.new_status for event in events} == {"in_progress", "accepted"}
    row = _row(admin_session, finding.id)
    assert row.triage_status == events[-1].new_status
    assert row.triage_note == events[-1].note
    assert len(_audit(admin_session, finding.id)) == 2


def test_triage_waits_for_the_lock_on_the_finding_row(
    api: TestClient, admin_session: Session, admin_engine: Engine
) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    # Another transaction holds the finding row.
    admin_session.execute(select(Finding).where(Finding.id == finding.id).with_for_update()).scalar_one()

    results: list[Any] = []
    worker = threading.Thread(target=lambda: results.append(triage(api, finding.id, "accepted", NOTE)))
    worker.start()
    try:
        assert wait_for_blocked_lock(admin_engine), "the triage never waited for the finding row"
    finally:
        admin_session.rollback()
    worker.join(60)

    assert [response.status_code for response in results] == [200]
    assert _row(admin_session, finding.id).triage_status == "accepted"
    assert len(_events(admin_session, finding.id)) == 1
    assert len(_audit(admin_session, finding.id)) == 1


def test_triage_needs_a_session_the_csrf_header_and_the_analyst_role(
    api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    body = {"triage_status": "accepted", "triage_note": NOTE}

    anonymous = make_client()
    assert anonymous.patch(finding_url(finding.id), json=body).status_code == 401

    missing_header = api.patch(finding_url(finding.id), json=body)
    assert missing_header.status_code == 403
    assert missing_header.json()["error"]["code"] == "csrf_failed"
    wrong_header = api.patch(finding_url(finding.id), json=body, headers={"X-CSRF-Token": "not-the-token"})
    assert wrong_header.status_code == 403
    assert wrong_header.json()["error"]["code"] == "csrf_failed"

    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    refused = viewer_client.patch(finding_url(finding.id), json=body, headers=csrf(viewer_client))
    assert refused.status_code == 403
    assert refused.json()["error"]["details"] == {"action": "finding.triage", "required_role": "analyst"}

    _assert_nothing_was_written(admin_session, finding.id)


def test_an_unknown_or_malformed_identifier_is_refused(api: TestClient, admin_session: Session) -> None:
    arrange_organization(api, admin_session)
    body = {"triage_status": "in_progress", "triage_note": None}

    unknown = api.patch(finding_url(uuid.uuid4()), json=body, headers=csrf(api))
    assert unknown.status_code == 404
    assert unknown.json()["error"]["message"] == "Finding not found."

    malformed = api.patch(finding_url("not-a-uuid"), json=body, headers=csrf(api))
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "validation_error"

    assert admin_session.scalar(select(func.count()).select_from(FindingEvent)) == 0
    assert _triage_audit_count(admin_session) == 0


@pytest.mark.parametrize(
    "body",
    [
        {"triage_status": "closed", "triage_note": None},
        {"triage_status": "open"},  # both fields are always sent
        {"triage_status": "open", "triage_note": None, "severity": "low"},  # no other field
        {"triage_status": "open", "triage_note": 5},
        {"triage_status": "open", "triage_note": ["a"]},
        {"triage_note": None},
        {"triage_status": None, "triage_note": None},
        {"triage_status": "open", "triage_note": "x" * (MAX_TEXT_LENGTH + 1)},
        {},
    ],
)
def test_an_invalid_body_is_refused(api: TestClient, admin_session: Session, body: dict[str, Any]) -> None:
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    response = api.patch(finding_url(finding.id), json=body, headers=csrf(api))

    assert response.status_code == 422, (body, response.text)
    assert response.json()["error"]["code"] == "validation_error"
    _assert_nothing_was_written(admin_session, finding.id)

    # A request without a body is refused as well.
    empty = api.patch(finding_url(finding.id), headers=csrf(api))
    assert empty.status_code == 422
    _assert_nothing_was_written(admin_session, finding.id)


def test_the_service_applies_the_note_rule_itself(api: TestClient, admin_session: Session) -> None:
    """The request model applies the rule; a caller of the service cannot get around it."""
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    principal = _Principal(arranged.user_id, arranged.organization)
    context = RequestContext(ip_address="127.0.0.1", user_agent="pytest")

    for status in TRIAGE_STATUSES:
        with session_scope(arranged.organization.id) as session:  # the application role
            if status in {"false_positive", "accepted"}:
                with pytest.raises(ValidationError) as info:
                    service.triage_finding(
                        session,
                        principal=principal,
                        finding_id=finding.id,
                        triage_status=status,
                        triage_note="   ",
                        context=context,
                    )
                assert info.value.details == {"field": "triage_note"}
            else:
                row = service.triage_finding(
                    session,
                    principal=principal,
                    finding_id=finding.id,
                    triage_status=status,
                    triage_note="  note\x00  ",
                    context=context,
                )
                assert row.finding.triage_status == status
                assert row.finding.triage_note == "note"

    events = _events(admin_session, finding.id)
    assert [event.new_status for event in events] == ["open", "in_progress", "resolved"]
    assert all(event.note == "note" for event in events)
    assert _row(admin_session, finding.id).triage_status == "resolved"
    assert len(_audit(admin_session, finding.id)) == 3


def test_the_service_bounds_a_note_that_is_longer_than_the_cap(api: TestClient, admin_session: Session) -> None:
    """The request model refuses a long note; a caller of the service gets it cut to the cap, without a marker."""
    arranged = arrange_organization(api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    principal = _Principal(arranged.user_id, arranged.organization)
    context = RequestContext(ip_address="127.0.0.1", user_agent="pytest")

    with session_scope(arranged.organization.id) as session:  # the application role
        row = service.triage_finding(
            session,
            principal=principal,
            finding_id=finding.id,
            triage_status="in_progress",
            triage_note="z" * (MAX_TEXT_LENGTH + 500),
            context=context,
        )
        assert row.finding.triage_note == "z" * MAX_TEXT_LENGTH

    assert _row(admin_session, finding.id).triage_note == "z" * MAX_TEXT_LENGTH
    assert len(_events(admin_session, finding.id)) == 1
    assert len(_audit(admin_session, finding.id)) == 1


def test_triage_is_limited_per_member_by_the_setting(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    limit = settings.FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR
    assert limit == 120
    assert settings.FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR == 1200

    # Two statuses in turn, so that every request is a real change.
    for index in range(limit):
        status = "in_progress" if index % 2 == 0 else "open"
        assert triage(limited_api, finding.id, status, None).status_code == 200

    refused = triage(limited_api, finding.id, "in_progress", None)
    assert refused.status_code == 429
    error = refused.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["details"] == {"bucket": "findings.triage.member", "limit": limit, "window_seconds": 3600}
    assert int(refused.headers["retry-after"]) >= 1
    assert len(_events(admin_session, finding.id)) == limit
    assert _triage_audit_count(admin_session) == limit
    assert _row(admin_session, finding.id).triage_status == "open"  # the refused request changed nothing

    # Reads have their own allowance.
    assert limited_api.get(FINDINGS_URL).status_code == 200
    assert limited_api.get(events_url(finding.id)).json()["total"] == limit

    # Another organization's allowance is untouched.
    other = TestClient(limited_api.app)
    other_arranged = arrange_organization(other, admin_session, organization_name="Other Org")
    other_finding = add_finding(admin_session, other_arranged.organization)
    assert triage(other, other_finding.id, "in_progress", None).status_code == 200


def test_one_analyst_cannot_use_up_another_analysts_allowance(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    analyst = add_member(arranged.organization.id, "analyst")
    analyst_client = make_client()
    assert login(analyst_client, analyst.email).status_code == 200
    overrides = {"FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR": 1, "FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR": 10}

    with (
        client_with_settings(limited_api, settings, **overrides) as owner,
        client_with_settings(analyst_client, settings, **overrides) as member,
    ):
        assert triage(owner, finding.id, "in_progress", None).status_code == 200
        refused = triage(owner, finding.id, "open", None)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {
            "bucket": "findings.triage.member",
            "limit": 1,
            "window_seconds": 3600,
        }
        assert int(refused.headers["retry-after"]) >= 1

        # The other analyst's allowance is untouched.
        assert triage(member, finding.id, "resolved", None).status_code == 200
        assert triage(member, finding.id, "open", None).status_code == 429

    assert [event.new_status for event in _events(admin_session, finding.id)] == ["in_progress", "resolved"]
    assert _triage_audit_count(admin_session) == 2


def test_the_organization_ceiling_is_shared_by_every_analyst(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    analyst = add_member(arranged.organization.id, "analyst")
    analyst_client = make_client()
    assert login(analyst_client, analyst.email).status_code == 200
    overrides = {"FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR": 5, "FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR": 2}

    with (
        client_with_settings(limited_api, settings, **overrides) as owner,
        client_with_settings(analyst_client, settings, **overrides) as member,
    ):
        assert triage(owner, finding.id, "in_progress", None).status_code == 200  # organization: 1
        assert triage(member, finding.id, "resolved", None).status_code == 200  # organization: 2
        refused = triage(member, finding.id, "open", None)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {"bucket": "findings.triage", "limit": 2, "window_seconds": 3600}
        assert int(refused.headers["retry-after"]) >= 1
        # The ceiling is for the whole organization, so the owner is refused as well.
        assert triage(owner, finding.id, "open", None).status_code == 429

    assert _triage_audit_count(admin_session) == 2


def test_the_triage_limit_is_read_from_the_settings(
    limited_api: TestClient, admin_session: Session, settings: Settings
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    finding = add_finding(admin_session, arranged.organization)

    with client_with_settings(
        limited_api,
        settings,
        FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR=2,
        FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR=10,
    ) as client:
        assert triage(client, finding.id, "in_progress", None).status_code == 200
        assert triage(client, finding.id, "open", None).status_code == 200
        refused = triage(client, finding.id, "in_progress", None)
        assert refused.status_code == 429
        assert refused.json()["error"]["details"] == {
            "bucket": "findings.triage.member",
            "limit": 2,
            "window_seconds": 3600,
        }
        assert int(refused.headers["retry-after"]) >= 1
        # The allowance for reads is a different setting.
        assert client.get(FINDINGS_URL).status_code == 200


def test_only_an_authorized_triage_request_counts(
    limited_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    add_member: Callable[..., User],
    settings: Settings,
) -> None:
    arranged = arrange_organization(limited_api, admin_session)
    finding = add_finding(admin_session, arranged.organization)
    viewer = add_member(arranged.organization.id, "viewer")
    viewer_client = make_client()
    assert login(viewer_client, viewer.email).status_code == 200
    anonymous = make_client()
    body = {"triage_status": "in_progress", "triage_note": None}

    with client_with_settings(
        limited_api,
        settings,
        FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR=1,
        FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR=10,
    ) as client:
        # Refused before the limiter, so nothing is counted: no session, the wrong role, no CSRF header.
        assert anonymous.patch(finding_url(finding.id), json=body).status_code == 401
        assert viewer_client.patch(finding_url(finding.id), json=body, headers=csrf(viewer_client)).status_code == 403
        missing_header = client.patch(finding_url(finding.id), json=body)
        assert missing_header.status_code == 403
        assert missing_header.json()["error"]["code"] == "csrf_failed"
        # An authorized triage request counts once, whatever its body and whatever it finds.
        invalid = client.patch(
            finding_url(finding.id), json={"triage_status": "closed", "triage_note": None}, headers=csrf(client)
        )
        assert invalid.status_code == 422
        assert client.patch(finding_url(uuid.uuid4()), json=body, headers=csrf(client)).status_code == 429
        assert triage(client, finding.id, "in_progress", None).status_code == 429

    # Every request was refused or over the limit: nothing was written.
    assert _events(admin_session, finding.id) == []
    assert _triage_audit_count(admin_session) == 0
    assert _row(admin_session, finding.id).triage_status == "open"

    # With the default allowance the same request is accepted.
    assert triage(limited_api, finding.id, "in_progress", None).status_code == 200
    assert len(_events(admin_session, finding.id)) == 1
    assert _triage_audit_count(admin_session) == 1
