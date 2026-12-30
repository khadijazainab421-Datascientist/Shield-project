"""The analysis task: claim, ask, store.

The claim is one conditional update, so a redelivered message never pays for a
second answer. No transaction is open while the AI service is asked. The answer
is joined with the findings that were read at the claim: their titles,
severities, and hostnames are stored as the platform knows them.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from celery import Task
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.constants import (
    AI_ERROR_INTERNAL,
    AI_ERROR_NO_FINDINGS,
    AI_ERROR_TIME_LIMIT,
    AI_HARD_TIME_LIMIT_SECONDS,
    AI_MAX_FINDINGS,
    AI_SOFT_TIME_LIMIT_SECONDS,
    AI_STALE_AFTER_SECONDS,
    ANALYZE_FINDINGS_TASK,
    SEVERITIES,
)
from app.core.logging import get_logger
from app.db.helpers import rowcount
from app.modules.ai.models import AiAnalysis
from app.modules.ai.provider import AnalysisFailed, Answer, FindingInput, ask
from app.modules.ai.schemas import AnalysisItem, AnalysisResult
from app.modules.ai.service import open_findings
from app.modules.assets.models import Asset
from app.modules.audit.service import record
from app.modules.findings.models import Finding
from app.modules.organizations.models import Organization
from app.modules.scans.persistence import notify_user
from app.worker.celery_app import celery_app
from app.worker.db import is_transient_database_error, worker_session_scope

logger = get_logger("app.worker.ai_tasks")

Ask = Callable[[Sequence[FindingInput], Settings], Answer]


class TransientAnalysisError(RuntimeError):
    """A database failure before the analysis was claimed; a later attempt may succeed."""


@dataclass(frozen=True)
class KnownFinding:
    finding_id: uuid.UUID
    hostname: str
    sent: FindingInput


@dataclass(frozen=True)
class AnalysisJob:
    analysis_id: uuid.UUID
    organization_id: uuid.UUID
    findings: tuple[KnownFinding, ...]
    findings_total: int


def _read_findings(session: Session, analysis: AiAnalysis) -> tuple[tuple[KnownFinding, ...], int]:
    """The most severe open findings, up to the limit, and how many there are in all."""
    filters = open_findings(analysis.organization_id, analysis.scan_id)
    total = int(session.scalar(select(func.count()).select_from(Finding).where(*filters)) or 0)
    rank = case({severity: index for index, severity in enumerate(SEVERITIES)}, value=Finding.severity)
    rows = session.execute(
        select(Finding, Asset.hostname)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(*filters)
        .order_by(rank, Finding.rule_id, Finding.id)
        .limit(AI_MAX_FINDINGS)
    ).all()
    hosts: dict[str, int] = {}
    return tuple(
        KnownFinding(
            finding_id=finding.id,
            hostname=hostname,
            sent=FindingInput(
                ref=f"F{number}",
                # The model learns that findings share a host, not which one it is.
                host=hosts.setdefault(hostname, len(hosts) + 1),
                rule_id=finding.rule_id,
                severity=finding.severity,
                evidence_status=finding.evidence_status,
                title=finding.title,
                description=finding.description,
                remediation=finding.remediation,
            ),
        )
        for number, (finding, hostname) in enumerate(rows, start=1)
    ), total


def claim_analysis(analysis_id: uuid.UUID, organization_id: uuid.UUID) -> AnalysisJob | None:
    """Move a queued analysis to `running` and read its findings. `None` when there is nothing to claim."""
    try:
        with worker_session_scope(organization_id) as session:
            claimed = rowcount(
                session.execute(
                    update(AiAnalysis)
                    .where(
                        AiAnalysis.id == analysis_id,
                        AiAnalysis.organization_id == organization_id,
                        or_(
                            AiAnalysis.status == "queued",
                            and_(
                                AiAnalysis.status == "running",
                                AiAnalysis.updated_at < func.now() - timedelta(seconds=AI_STALE_AFTER_SECONDS),
                            ),
                        ),
                    )
                    .values(status="running", updated_at=func.now())
                )
            )
            if not claimed:
                return None
            findings, total = _read_findings(session, session.get_one(AiAnalysis, analysis_id))
            return AnalysisJob(analysis_id, organization_id, findings, total)
    except Exception as exc:
        if is_transient_database_error(exc):
            raise TransientAnalysisError("the analysis could not be claimed") from exc
        raise


def _end(job: AnalysisJob, *, status: str, title: str, body: str, meta: dict[str, Any], **values: Any) -> bool:
    """Store how the analysis ended, with its audit row and notification. False when it had ended already."""
    with worker_session_scope(job.organization_id) as session:
        analysis = session.scalar(select(AiAnalysis).where(AiAnalysis.id == job.analysis_id).with_for_update())
        if analysis is None or analysis.status != "running":
            return False
        analysis.status = status
        for name, value in values.items():
            setattr(analysis, name, value)
        record(
            session,
            action="ai.analysis_completed" if status == "ready" else "ai.analysis_failed",
            organization_id=job.organization_id,
            organization_slug=session.get_one(Organization, job.organization_id).slug,
            actor_user_id=None,
            actor_role="worker",
            resource_type="ai_analysis",
            resource_id=job.analysis_id,
            meta={"scan_id": str(analysis.scan_id), **meta},
            source="worker",
        )
        notify_user(
            session,
            organization_id=job.organization_id,
            user_id=analysis.requested_by_user_id,
            kind=f"ai_analysis_{status}",
            title=title,
            body=body,
            payload={"analysis_id": job.analysis_id, "scan_id": analysis.scan_id},
        )
        return True


def _fail(job: AnalysisJob, reason: str) -> str:
    logger.warning("analysis %s failed: %s", job.analysis_id, reason)
    ended = _end(
        job,
        status="failed",
        title="AI analysis failed",
        body="The findings could not be explained. The findings themselves are not affected.",
        meta={"reason": reason},
        error=reason,
    )
    return "failed" if ended else "skipped"


def _complete(job: AnalysisJob, answer: Answer) -> str:
    known = {finding.sent.ref: finding for finding in job.findings}
    result = AnalysisResult(
        summary=answer.advice.summary,
        findings_total=job.findings_total,
        findings=[
            AnalysisItem(
                finding_id=known[item.ref].finding_id,
                title=known[item.ref].sent.title,
                severity=known[item.ref].sent.severity,  # type: ignore[arg-type]
                hostname=known[item.ref].hostname,
                explanation=item.explanation,
                impact=item.impact,
                steps=item.steps,
            )
            for item in answer.advice.findings
        ],
    )
    usage = {"model": answer.model, "input_tokens": answer.input_tokens, "output_tokens": answer.output_tokens}
    ended = _end(
        job,
        status="ready",
        title="AI analysis ready",
        body="The findings of your assessment have been explained and put in order.",
        meta={"findings": len(result.findings), **usage},
        result=result.model_dump(mode="json"),
        completed_at=datetime.now(UTC),
        **usage,
    )
    return "ready" if ended else "skipped"


def execute_analysis(
    analysis_id: uuid.UUID, organization_id: uuid.UUID, *, settings: Settings | None = None, ask: Ask = ask
) -> str:
    """Run one analysis to its end and return the outcome."""
    job = claim_analysis(analysis_id, organization_id)
    if job is None:
        logger.info("analysis %s is not queued; nothing to do", analysis_id)
        return "skipped"
    if not job.findings:
        return _fail(job, AI_ERROR_NO_FINDINGS)
    try:
        return _complete(job, ask([finding.sent for finding in job.findings], settings or get_settings()))
    except AnalysisFailed as exc:
        # The cause names the service's error; it holds no key and no finding.
        logger.warning("the AI service gave no usable answer", extra={"cause": type(exc.__cause__).__name__})
        return _fail(job, exc.reason)
    except SoftTimeLimitExceeded:
        return _fail(job, AI_ERROR_TIME_LIMIT)
    except Exception:
        logger.exception("analysis %s failed unexpectedly", analysis_id)
        _fail(job, AI_ERROR_INTERNAL)
        raise


@celery_app.task(  # type: ignore[untyped-decorator]  # Celery ships no type information
    bind=True,
    name=ANALYZE_FINDINGS_TASK,
    acks_late=True,
    reject_on_worker_lost=True,
    soft_time_limit=AI_SOFT_TIME_LIMIT_SECONDS,
    time_limit=AI_HARD_TIME_LIMIT_SECONDS,
)
def analyze_findings(self: Task, analysis_id: str, organization_id: str) -> str:
    try:
        return execute_analysis(uuid.UUID(analysis_id), uuid.UUID(organization_id), ask=ask)
    except TransientAnalysisError as exc:
        # Nothing was asked yet. When the retries run out, the next request ends the row as lost.
        raise self.retry(exc=exc, countdown=5 * 2**self.request.retries, max_retries=3) from None
