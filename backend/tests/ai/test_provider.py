"""The request to the AI service and the check of its answer, through the real SDK and a fake transport."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import anthropic
import httpx2
import pytest

from app.core.config import Settings
from app.modules.ai.provider import AnalysisFailed, FindingInput, ask, build_client
from tests.support.settings import production_settings

SETTINGS = Settings(**production_settings(AI_MODEL="test-model", ANTHROPIC_API_KEY="test-key"))


def finding(ref: str) -> FindingInput:
    return FindingInput(ref, 1, "HTTP-003", "medium", "evidence_confirmed", "No CSP", "None was sent.", "Send one.")


FINDINGS = [finding("F1"), finding("F2")]


def advice(*refs: str) -> str:
    items = [{"ref": ref, "explanation": "What.", "impact": "Why.", "steps": ["Do it."]} for ref in refs]
    return json.dumps({"summary": "Two things.", "findings": items})


def streamed(text: str, stop_reason: str = "end_turn") -> bytes:
    usage = {"input_tokens": 120, "output_tokens": 1}
    message = {"id": "msg_1", "type": "message", "role": "assistant", "model": "answering-model", "content": []}
    events: list[dict[str, Any]] = [
        {"type": "message_start", "message": {**message, "stop_reason": None, "stop_sequence": None, "usage": usage}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": stop_reason, "stop_sequence": None},
            "usage": {"output_tokens": 80},
        },
        {"type": "message_stop"},
    ]
    return "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events).encode()


def client_for(handler: Callable[[httpx2.Request], httpx2.Response]) -> anthropic.Anthropic:
    return anthropic.Anthropic(
        api_key="test-key",
        max_retries=0,
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler)),
    )


def answering(text: str, stop_reason: str = "end_turn") -> anthropic.Anthropic:
    return client_for(
        lambda _request: httpx2.Response(
            200, headers={"content-type": "text/event-stream"}, content=streamed(text, stop_reason)
        )
    )


def test_the_request_holds_the_findings_and_the_answer_is_parsed() -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, content=streamed(advice("F2", "F1")))

    answer = ask(FINDINGS, SETTINGS, client=client_for(handler))
    assert [item.ref for item in answer.advice.findings] == ["F2", "F1"]
    assert (answer.model, answer.input_tokens, answer.output_tokens) == ("answering-model", 120, 80)

    body = json.loads(seen[0].content)
    assert body["model"] == "test-model"
    assert body["fallbacks"] == "default"
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert [item["ref"] for item in json.loads(body["messages"][0]["content"])["findings"]] == ["F1", "F2"]


@pytest.mark.parametrize(
    "text",
    [
        advice("F1", "F2", "F3"),  # invented
        advice("F1", "F1"),  # repeated
        advice("F1"),  # left out
        advice("F1", "F2")[:-20],  # cut off
        json.dumps({"summary": " ", "findings": json.loads(advice("F1", "F2"))["findings"]}),
    ],
)
def test_an_answer_that_does_not_match_the_findings_is_discarded(text: str) -> None:
    with pytest.raises(AnalysisFailed) as failure:
        ask(FINDINGS, SETTINGS, client=answering(text))
    assert failure.value.reason == "invalid_answer"


@pytest.mark.parametrize(
    ("stop_reason", "reason"),
    [("refusal", "refused"), ("max_tokens", "invalid_answer"), ("schema_enforcement_failed", "invalid_answer")],
)
def test_an_answer_that_did_not_end_normally_is_not_used(stop_reason: str, reason: str) -> None:
    with pytest.raises(AnalysisFailed) as failure:
        ask(FINDINGS, SETTINGS, client=answering(advice("F1", "F2"), stop_reason))
    assert failure.value.reason == reason


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (400, "provider_rejected"),
        (401, "not_configured"),
        (403, "not_configured"),
        (404, "provider_rejected"),
        (429, "provider_busy"),
        (500, "provider_unavailable"),
        (529, "provider_busy"),
    ],
)
def test_each_error_of_the_service_has_a_reason(status: int, reason: str) -> None:
    error = {"type": "error", "error": {"type": "some_error", "message": "no"}}
    with pytest.raises(AnalysisFailed) as failure:
        ask(FINDINGS, SETTINGS, client=client_for(lambda _request: httpx2.Response(status, json=error)))
    assert failure.value.reason == reason


def test_an_unreachable_service_is_reported() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("unreachable", request=request)

    with pytest.raises(AnalysisFailed) as failure:
        ask(FINDINGS, SETTINGS, client=client_for(handler))
    assert failure.value.reason == "provider_unavailable"


def test_nothing_is_sent_without_a_model_or_credentials(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
    for overrides in ({"AI_MODEL": ""}, {"AI_MODEL": "test-model"}):
        with pytest.raises(AnalysisFailed) as failure:
            ask(FINDINGS, Settings(**production_settings(**overrides)))
        assert failure.value.reason == "not_configured"


def test_the_key_is_used_and_never_printed() -> None:
    assert build_client(SETTINGS).api_key == "test-key"
    assert "test-key" not in repr(SETTINGS)
