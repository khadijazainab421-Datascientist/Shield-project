"""Request and response models for the findings API (WP6).

The list view is deliberately small: it omits the evidence and the long rule
texts, so a page of 100 findings stays small. The detail view returns the
evidence exactly as the scanner stored it; the API neither renders nor
enriches it.

The enumerations repeat `app.core.constants` as literals because that is what
the type checker and OpenAPI can read; `tests/findings/test_finding_api.py`
ties every one of them back to the constants, so the two cannot drift apart.
"""

from __future__ import annotations

import unicodedata
import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from app.core.constants import MAX_TEXT_LENGTH, SEVERITIES
from app.core.schemas import StrictModel

Severity = Literal["critical", "high", "medium", "low", "info"]
EvidenceStatus = Literal["evidence_confirmed", "version_indicator", "informational"]
TriageStatus = Literal["open", "in_progress", "accepted", "false_positive", "resolved"]

# The same values as the literals, for code that iterates over them in order.
TRIAGE_STATUS_VALUES: tuple[TriageStatus, ...] = ("open", "in_progress", "accepted", "false_positive", "resolved")

# The statuses whose decision needs a written reason (decision D4).
NOTE_REQUIRED_STATUSES: frozenset[str] = frozenset({"false_positive", "accepted"})

NOTE_REQUIRED_MESSAGE = "A note is required when a finding is marked as false_positive or accepted."

# Unicode categories that never belong in a note: controls (Cc: the C0 and C1
# controls and DEL), format characters (Cf: the bidi overrides, the zero-width
# characters, the byte-order mark), surrogates (Cs), private-use (Co) and
# unassigned (Cn) code points, and the line (Zl) and paragraph (Zp) separators.
_REMOVED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def sanitize_note(value: str) -> str:
    """The note as it is stored: plain text of at most `MAX_TEXT_LENGTH` characters.

    Control, format, surrogate, private-use and unassigned characters and the
    Unicode line and paragraph separators are removed, so that a note cannot
    carry a hidden or reordering character into an interface, an export, or a
    log line. A tab and every other Unicode space become one ordinary space,
    and the ends are trimmed. Nothing is added, so the result is never longer
    than `MAX_TEXT_LENGTH`.

    This is stricter than the scanner's `truncate`, which keeps the Unicode
    format characters; the scanner's own sanitizer is left unchanged.
    """
    kept: list[str] = []
    for character in value:
        category = unicodedata.category(character)
        if character == "\t" or category == "Zs":
            kept.append(" ")
        elif category not in _REMOVED_CATEGORIES:
            kept.append(character)
    return "".join(kept)[:MAX_TEXT_LENGTH].strip()


def normalize_triage(triage_status: str, triage_note: str | None) -> tuple[str, str | None]:
    """The status and the note as they are stored, with the note rule applied.

    The note is plain text (see `sanitize_note`); a note that is empty once
    normalized is no note at all. `ValueError` is raised when a status that
    needs a reason has none.
    """
    note: str | None = None
    if triage_note is not None:
        note = sanitize_note(triage_note) or None
    if triage_status in NOTE_REQUIRED_STATUSES and note is None:
        raise ValueError(NOTE_REQUIRED_MESSAGE)
    return triage_status, note


class TriageFindingRequest(StrictModel):
    """The new triage state of one finding.

    Both fields are always sent: `triage_note` may be `null`, which clears the
    note. A note longer than `MAX_TEXT_LENGTH` is refused rather than cut, so
    what an analyst wrote is never stored in part.
    """

    triage_status: TriageStatus
    triage_note: str | None = Field(max_length=MAX_TEXT_LENGTH)

    @model_validator(mode="after")
    def _note_is_present_when_required(self) -> TriageFindingRequest:
        normalize_triage(self.triage_status, self.triage_note)
        return self


class FindingSummaryOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    asset_hostname: str
    # True when the finding's asset was soft-deleted: the finding stays readable.
    asset_deleted: bool
    rule_id: str
    rule_version: str
    severity: Severity
    evidence_status: EvidenceStatus
    triage_status: TriageStatus
    title: str
    detected_in_latest: bool
    first_seen_at: datetime
    last_seen_at: datetime
    triaged_at: datetime | None


class FindingOut(FindingSummaryOut):
    description: str
    evidence: dict[str, Any]
    remediation: str
    verification_steps: str
    references: list[Any]
    triage_note: str | None
    triaged_by_user_id: uuid.UUID | None
    first_scan_id: uuid.UUID
    last_scan_id: uuid.UUID
    created_at: datetime
    updated_at: datetime


class FindingEventOut(BaseModel):
    id: uuid.UUID
    finding_id: uuid.UUID
    event_type: str
    previous_status: TriageStatus | None
    new_status: TriageStatus | None
    note: str | None
    actor_user_id: uuid.UUID | None
    created_at: datetime


class AssetComponentOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    scan_id: uuid.UUID
    category: str
    name: str
    version: str | None
    detection_source: str
    evidence: dict[str, Any]
    first_seen_at: datetime
    last_seen_at: datetime
    current: bool


class SeverityCounts(BaseModel):
    """How many findings there are of each severity."""

    critical: int
    high: int
    medium: int
    low: int
    info: int

    @classmethod
    def from_counts(cls, counts: Mapping[str, int]) -> SeverityCounts:
        """Build the model from a mapping; a severity that is absent counts zero."""
        return cls(**{severity: int(counts.get(severity, 0)) for severity in SEVERITIES})


class FindingCountsOut(BaseModel):
    """The organization's current counts (decisions D2 and P1).

    `by_triage_status` and `open_risk` count the findings detected in the
    latest assessment of their asset. `posture_score` is computed from
    `open_risk` and is provisional; the per-scan score stored at assessment
    time is never recalculated.
    """

    by_triage_status: dict[TriageStatus, SeverityCounts]
    open_risk: SeverityCounts
    not_detected_in_latest: SeverityCounts
    from_deleted_assets: int
    posture_score: int
    provisional: bool
    formula: str


__all__ = [
    "NOTE_REQUIRED_MESSAGE",
    "NOTE_REQUIRED_STATUSES",
    "TRIAGE_STATUS_VALUES",
    "AssetComponentOut",
    "EvidenceStatus",
    "FindingCountsOut",
    "FindingEventOut",
    "FindingOut",
    "FindingSummaryOut",
    "Severity",
    "SeverityCounts",
    "TriageFindingRequest",
    "TriageStatus",
    "normalize_triage",
    "sanitize_note",
]
