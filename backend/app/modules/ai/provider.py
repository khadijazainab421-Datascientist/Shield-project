"""The request to the Claude API, and the check of its answer.

What leaves the platform is the text of the rules that matched: rule id,
severity, title, description, and remediation. That text comes from the rule
catalog, so nothing an assessed site returned can reach the model as an
instruction. Hostnames, evidence, triage notes, and account data are not sent.

The model names findings by the short references it was given. An answer that
adds, repeats, or leaves out one is discarded as a whole, so a finding the
assessment did not store can never be shown.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass

import anthropic
from pydantic import BaseModel, ValidationError

from app.core.config import Settings
from app.core.constants import (
    AI_ERROR_INVALID_ANSWER,
    AI_ERROR_NOT_CONFIGURED,
    AI_ERROR_PROVIDER_BUSY,
    AI_ERROR_PROVIDER_REJECTED,
    AI_ERROR_PROVIDER_UNAVAILABLE,
    AI_ERROR_REFUSED,
)

MAX_TOKENS = 32_000
# Between two pieces of the streamed answer; the task's time limit bounds the whole.
READ_TIMEOUT_SECONDS = 120.0
FALLBACK_BETA = "server-side-fallback-2026-07-01"

SYSTEM_PROMPT = """\
You explain the results of a website configuration assessment to the owner of the site, who is not a security \
specialist and wants to know what to fix first.

You receive the findings as JSON. They come from passive checks: each is an observed configuration, not proof that \
anyone could exploit it. They are all you know about the site.

Return every finding exactly once, by its `ref`, in the order the owner should fix them. Weigh severity, how much a \
fix protects, and how easy it is; put findings that one change would fix next to each other. For each finding write:
- `explanation`: what was observed, in two or three plain sentences.
- `impact`: what it could mean for the site and its visitors, in one or two sentences, without exaggeration.
- `steps`: two to five concrete steps to fix it, in line with the given remediation. Where the steps depend on the \
hosting or server software, say so, because it is not known.

Start with a `summary` of three to five sentences: the overall picture and the first thing to do.

Use only the findings given. Do not add findings, vulnerabilities, CVE numbers, scores, or claims about the site that \
are not in them, and do not describe how to attack it. Write plain text without Markdown."""


class AnalysisFailed(RuntimeError):
    """The analysis ended without a usable answer; `reason` is stored on its row."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class FindingInput:
    ref: str
    host: int
    rule_id: str
    severity: str
    evidence_status: str
    title: str
    description: str
    remediation: str


class FindingAdvice(BaseModel):
    ref: str
    explanation: str
    impact: str
    steps: list[str]


class Advice(BaseModel):
    summary: str
    findings: list[FindingAdvice]


@dataclass(frozen=True)
class Answer:
    advice: Advice
    model: str
    input_tokens: int
    output_tokens: int


def build_client(settings: Settings) -> anthropic.Anthropic:
    """With no key in the settings, the SDK looks for the credentials of a local sign-in."""
    return anthropic.Anthropic(
        api_key=settings.ANTHROPIC_API_KEY.get_secret_value() or None,
        timeout=anthropic.Timeout(READ_TIMEOUT_SECONDS, connect=10.0),
    )


def _payload(findings: Sequence[FindingInput]) -> str:
    return json.dumps({"findings": [vars(finding) for finding in findings]}, ensure_ascii=False)


def _checked(advice: Advice | None, findings: Sequence[FindingInput]) -> Advice:
    if advice is None or not advice.summary.strip():
        raise AnalysisFailed(AI_ERROR_INVALID_ANSWER)
    if sorted(item.ref for item in advice.findings) != sorted(finding.ref for finding in findings):
        raise AnalysisFailed(AI_ERROR_INVALID_ANSWER)
    if not all(item.explanation.strip() and item.impact.strip() and item.steps for item in advice.findings):
        raise AnalysisFailed(AI_ERROR_INVALID_ANSWER)
    return advice


def ask(findings: Sequence[FindingInput], settings: Settings, *, client: anthropic.Anthropic | None = None) -> Answer:
    """One request about the findings. Raises `AnalysisFailed` with a stored reason when there is no usable answer."""
    if not settings.AI_MODEL:
        raise AnalysisFailed(AI_ERROR_NOT_CONFIGURED)
    try:
        with (client or build_client(settings)).beta.messages.stream(
            model=settings.AI_MODEL,
            max_tokens=MAX_TOKENS,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": _payload(findings)}],
            thinking={"type": "adaptive"},
            output_config={"effort": "medium"},
            output_format=Advice,
            # Security topics can be declined by mistake; the service then tries its own substitute model.
            fallbacks="default",
            betas=[FALLBACK_BETA],
        ) as stream:
            message = stream.get_final_message()
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError, anthropic.CredentialsError) as exc:
        raise AnalysisFailed(AI_ERROR_NOT_CONFIGURED) from exc
    except (anthropic.RateLimitError, anthropic.OverloadedError) as exc:
        raise AnalysisFailed(AI_ERROR_PROVIDER_BUSY) from exc
    except anthropic.InternalServerError as exc:
        raise AnalysisFailed(AI_ERROR_PROVIDER_UNAVAILABLE) from exc
    except anthropic.APIStatusError as exc:
        # A wrong model name, an unsupported parameter, or an empty balance.
        raise AnalysisFailed(AI_ERROR_PROVIDER_REJECTED) from exc
    except anthropic.APIConnectionError as exc:
        raise AnalysisFailed(AI_ERROR_PROVIDER_UNAVAILABLE) from exc
    except ValidationError as exc:  # an answer that was cut off
        raise AnalysisFailed(AI_ERROR_INVALID_ANSWER) from exc
    except TypeError as exc:
        # What the SDK raises when it finds no credentials at all.
        if "authentication" not in str(exc):
            raise
        raise AnalysisFailed(AI_ERROR_NOT_CONFIGURED) from exc

    if message.stop_reason == "refusal":
        raise AnalysisFailed(AI_ERROR_REFUSED)
    if message.stop_reason != "end_turn":
        raise AnalysisFailed(AI_ERROR_INVALID_ANSWER)
    return Answer(
        advice=_checked(message.parsed_output, findings),
        model=message.model,
        input_tokens=message.usage.input_tokens,
        output_tokens=message.usage.output_tokens,
    )


__all__ = ["Advice", "AnalysisFailed", "Answer", "FindingAdvice", "FindingInput", "ask", "build_client"]
