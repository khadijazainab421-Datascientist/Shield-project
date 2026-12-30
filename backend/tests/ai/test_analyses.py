"""The analyst's API and its task, on the real schema and the real worker role."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Sequence
from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import get_app_settings
from app.core.permissions import Action, Role, allows
from app.modules.ai.models import AiAnalysis
from app.modules.ai.provider import Advice, AnalysisFailed, Answer, FindingAdvice, FindingInput
from app.modules.ai.router import get_analysis_dispatcher
from app.modules.assets.models import Asset
from app.modules.audit.models import AuditLog
from app.modules.auth.models import User
from app.modules.findings.models import Finding
from app.modules.notifications.models import Notification
from app.modules.organizations.models import Organization
from app.modules.scans.models import Scan
from tests.support.factories import create_asset, create_finding, create_scan, now
from tests.support.http import csrf, login, sign_in

pytestmark = pytest.mark.integration

ANALYSES = "/api/v1/ai/analyses"


class Dispatcher:
    def __init__(self) -> None:
        self.calls: list[tuple[uuid.UUID, uuid.UUID]] = []
        self.fail = False

    def __call__(self, analysis_id: uuid.UUID, organization_id: uuid.UUID) -> object:
        if self.fail:
            raise RuntimeError("the broker is unreachable")
        self.calls.append((analysis_id, organization_id))
        return "task"


@pytest.fixture()
def dispatcher() -> Dispatcher:
    return Dispatcher()


def _configure(app: Any, settings: Settings, dispatcher: Dispatcher, **overrides: Any) -> None:
    changed = settings.model_copy(update={"AI_MODEL": "test-model", **overrides})
    app.dependency_overrides[get_app_settings] = lambda: changed
    app.dependency_overrides[get_analysis_dispatcher] = lambda: dispatcher


@pytest.fixture()
def ai_api(api: TestClient, settings: Settings, dispatcher: Dispatcher) -> TestClient:
    _configure(api.app, settings, dispatcher)
    return api


@pytest.fixture()
def ai_tasks() -> Any:
    """Imported late, like the other worker modules (tests/conftest.py)."""
    from app.worker import ai_tasks

    return ai_tasks


def arrange(
    client: TestClient, session: Session, name: str = "Analyst Org"
) -> tuple[Organization, Scan, list[Finding]]:
    """A signed-in owner with one completed assessment and two open findings."""
    body = sign_in(client, organization_name=name)
    organization = session.get_one(Organization, uuid.UUID(body["organization"]["id"]))
    asset = create_asset(session, organization, hostname="private-host.example.com")
    scan = create_scan(session, organization, asset, status="completed")
    scan.finished_at = now()
    scan.requested_by_user_id = uuid.UUID(body["user"]["id"])
    findings = [
        create_finding(session, organization, asset, scan, rule_id="HTTP-001", severity="high"),
        create_finding(
            session,
            organization,
            asset,
            scan,
            rule_id="HTTP-003",
            severity="low",
            evidence={"observed": "traced"},
        ),
    ]
    session.commit()
    return organization, scan, findings


def request_analysis(client: TestClient, scan_id: object):  # type: ignore[no-untyped-def]
    return client.post(ANALYSES, json={"scan_id": str(scan_id)}, headers=csrf(client))


def reversed_answer(findings: Sequence[FindingInput], _settings: Settings) -> Answer:
    items = [
        FindingAdvice(ref=finding.ref, explanation="What it is.", impact="Why.", steps=["Do it."])
        for finding in reversed(findings)
    ]
    return Answer(Advice(summary="Two things.", findings=items), "answering-model", 120, 80)


def test_an_analysis_is_requested_answered_and_read(
    ai_api: TestClient, admin_session: Session, dispatcher: Dispatcher, ai_tasks: Any
) -> None:
    organization, scan, findings = arrange(ai_api, admin_session)
    assert ai_api.get("/api/v1/ai/status").json() == {"available": True}

    created = request_analysis(ai_api, scan.id)
    assert created.status_code == 202, created.text
    body = created.json()
    assert (body["status"], body["hostname"], body["result"]) == ("queued", "private-host.example.com", None)
    assert dispatcher.calls == [(uuid.UUID(body["id"]), organization.id)]
    again = request_analysis(ai_api, scan.id)
    assert (again.status_code, again.json()["error"]["code"]) == (409, "analysis_in_progress")

    sent: list[FindingInput] = []

    def answer(inputs: Sequence[FindingInput], settings: Settings) -> Answer:
        sent.extend(inputs)
        return reversed_answer(inputs, settings)

    assert ai_tasks.execute_analysis(*dispatcher.calls[0], ask=answer) == "ready"
    # A redelivered message asks nothing.
    assert ai_tasks.execute_analysis(*dispatcher.calls[0], ask=answer) == "skipped"
    assert [item.rule_id for item in sent] == ["HTTP-001", "HTTP-003"]
    # Neither the hostname nor the evidence leaves the platform.
    text = json.dumps([vars(item) for item in sent])
    assert "private-host" not in text and "traced" not in text

    read = ai_api.get(f"{ANALYSES}/{body['id']}").json()
    assert (read["status"], read["model"], read["result"]["findings_total"]) == ("ready", "answering-model", 2)
    assert [(item["finding_id"], item["severity"], item["hostname"]) for item in read["result"]["findings"]] == [
        (str(findings[1].id), "low", "private-host.example.com"),
        (str(findings[0].id), "high", "private-host.example.com"),
    ]
    listed = ai_api.get(ANALYSES).json()
    assert [item["id"] for item in listed["items"]] == [body["id"]]
    assert "result" not in listed["items"][0]

    admin_session.expire_all()
    notification = admin_session.scalars(select(Notification)).one()
    assert (notification.type, notification.payload["analysis_id"]) == ("ai_analysis_ready", body["id"])
    actions = admin_session.scalars(
        select(AuditLog.action).where(AuditLog.action.like("ai.%")).order_by(AuditLog.created_at)
    )
    assert list(actions) == ["ai.analysis_requested", "ai.analysis_completed"]


def test_only_open_findings_of_the_latest_completed_assessment(
    ai_api: TestClient, admin_session: Session, dispatcher: Dispatcher
) -> None:
    organization, scan, _findings = arrange(ai_api, admin_session)

    def code(scan_id: object) -> tuple[int, str]:
        response = request_analysis(ai_api, scan_id)
        return response.status_code, response.json()["error"]["code"]

    admin_session.execute(update(Finding).values(triage_status="accepted"))
    admin_session.commit()
    assert code(scan.id) == (409, "no_open_findings")

    newer = create_scan(admin_session, organization, admin_session.get_one(Asset, scan.asset_id), status="running")
    admin_session.commit()
    assert code(newer.id) == (409, "scan_not_completed")
    newer.status = "completed"
    newer.finished_at = now() + timedelta(minutes=1)
    admin_session.commit()
    assert code(scan.id) == (409, "scan_not_latest")
    assert code(uuid.uuid4()) == (404, "not_found")
    assert dispatcher.calls == []


def test_a_failure_is_stored_and_the_request_can_be_repeated(
    ai_api: TestClient, admin_session: Session, dispatcher: Dispatcher, ai_tasks: Any
) -> None:
    _organization, scan, _findings = arrange(ai_api, admin_session)
    first = request_analysis(ai_api, scan.id).json()["id"]

    def refuse(_inputs: Sequence[FindingInput], _settings: Settings) -> Answer:
        raise AnalysisFailed("refused")

    assert ai_tasks.execute_analysis(*dispatcher.calls[0], ask=refuse) == "failed"
    read = ai_api.get(f"{ANALYSES}/{first}").json()
    assert (read["status"], read["error"], read["result"]) == ("failed", "refused", None)
    admin_session.expire_all()
    assert admin_session.scalars(select(Notification.type)).all() == ["ai_analysis_failed"]

    # The next one loses its worker; after the threshold a new request replaces it.
    second = request_analysis(ai_api, scan.id).json()["id"]
    admin_session.execute(
        update(AiAnalysis).where(AiAnalysis.id == uuid.UUID(second)).values(updated_at=now() - timedelta(minutes=8))
    )
    admin_session.commit()
    dispatcher.fail = True
    assert request_analysis(ai_api, scan.id).status_code == 503
    states = {item["id"]: item["error"] for item in ai_api.get(ANALYSES).json()["items"]}
    assert states.pop(first) == "refused"
    assert states.pop(second) == "worker_lost"
    assert list(states.values()) == ["enqueue_failed"]


def test_an_unexpected_error_ends_the_analysis_and_a_database_outage_is_retried(
    ai_api: TestClient, admin_session: Session, dispatcher: Dispatcher, ai_tasks: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _organization, scan, _findings = arrange(ai_api, admin_session)
    analysis_id = request_analysis(ai_api, scan.id).json()["id"]

    def no_database(_organization_id: object) -> object:
        raise OperationalError("select", {}, Exception("connection refused"))

    with monkeypatch.context() as patch:
        patch.setattr(ai_tasks, "worker_session_scope", no_database)
        patch.setattr(ai_tasks, "is_transient_database_error", lambda _exc: True)
        with pytest.raises(ai_tasks.TransientAnalysisError):
            ai_tasks.execute_analysis(*dispatcher.calls[0])
    assert ai_api.get(f"{ANALYSES}/{analysis_id}").json()["status"] == "queued"

    def broken(_inputs: Sequence[FindingInput], _settings: Settings) -> Answer:
        raise ZeroDivisionError

    with pytest.raises(ZeroDivisionError):
        ai_tasks.execute_analysis(*dispatcher.calls[0], ask=broken)
    assert ai_api.get(f"{ANALYSES}/{analysis_id}").json()["error"] == "internal_error"


def test_the_analyst_is_off_without_a_model_and_limited_with_one(
    limited_api: TestClient, admin_session: Session, settings: Settings, dispatcher: Dispatcher
) -> None:
    _organization, scan, _findings = arrange(limited_api, admin_session)
    _configure(limited_api.app, settings, dispatcher, AI_MODEL="")
    assert limited_api.get("/api/v1/ai/status").json() == {"available": False}
    refused = request_analysis(limited_api, scan.id)
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "ai_not_configured")

    _configure(limited_api.app, settings, dispatcher, AI_RATE_LIMIT_PER_DAY=1)
    assert request_analysis(limited_api, scan.id).status_code == 202
    assert request_analysis(limited_api, scan.id).status_code == 429


def test_a_viewer_reads_and_does_not_request(
    ai_api: TestClient,
    app: FastAPI,
    admin_session: Session,
    make_client: Callable[[], TestClient],
    add_member: Callable[..., User],
) -> None:
    organization, scan, _findings = arrange(ai_api, admin_session)
    analysis_id = request_analysis(ai_api, scan.id).json()["id"]
    member = add_member(str(organization.id), "viewer")
    viewer = make_client()
    login(viewer, member.email)
    assert viewer.get(f"{ANALYSES}/{analysis_id}").status_code == 200
    assert request_analysis(viewer, scan.id).status_code == 403
    assert not allows(Role.VIEWER, Action.ANALYSIS_CREATE)
    assert allows(Role.ANALYST, Action.ANALYSIS_CREATE)


def test_another_organizations_analyses_do_not_exist(
    ai_api: TestClient, admin_session: Session, make_client: Callable[[], TestClient], dispatcher: Dispatcher
) -> None:
    _organization, scan, _findings = arrange(ai_api, admin_session)
    analysis_id = request_analysis(ai_api, scan.id).json()["id"]
    stranger = make_client()
    sign_in(stranger, organization_name="Stranger Org")
    assert stranger.get(ANALYSES).json()["total"] == 0
    assert stranger.get(f"{ANALYSES}/{analysis_id}").status_code == 404
    assert request_analysis(stranger, scan.id).status_code == 404
    assert len(dispatcher.calls) == 1


def test_deleting_the_asset_deletes_its_analyses(ai_api: TestClient, admin_session: Session) -> None:
    _organization, scan, _findings = arrange(ai_api, admin_session)
    assert request_analysis(ai_api, scan.id).status_code == 202
    assert ai_api.delete(f"/api/v1/assets/{scan.asset_id}", headers=csrf(ai_api)).status_code == 200
    assert ai_api.get(ANALYSES).json()["total"] == 0
    admin_session.expire_all()
    assert admin_session.scalars(select(AiAnalysis)).all() == []
