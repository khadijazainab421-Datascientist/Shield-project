"""The PDF report builder (WP9, plan Section 5.3, "Report storage"; Section 5.7, control 5).

`build_report_pdf` turns a `ReportDocument` into the bytes of a PDF. It is a pure
function: no database, no clock, no filesystem, and no network. Everything it
prints comes from the document it is given.

**Evidence safety (risk R7).** Attacker-controlled text — header values,
certificate fields, DNS text, page titles — reaches the report through the
findings. None of it is ever interpreted: the builder uses no markup-parsing
flowable, so a string such as `<b>x</b>` is drawn as the eight characters it
is. `printable` replaces control and formatting characters (a bidi override, a
zero-width space) and characters the fonts cannot draw with a visible escape, so
nothing is silently dropped and nothing can change how a line reads.

**Fonts.** ReportLab's bundled Bitstream Vera faces are registered under project
names, so no font file is added to the repository and every report embeds the
fonts it uses. They cover Latin-1 and a few symbols; any other character is
printed as an escape.

**Theme.** Light and print-friendly, with the brand orange as the only accent
(plan Section 7, decision 9).
"""

from __future__ import annotations

import io
import json
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import reportlab
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import BaseDocTemplate, Flowable, Frame, PageTemplate, Spacer, Table, TableStyle
from reportlab.platypus.flowables import HRFlowable

from app.core.constants import SEVERITIES, TRIAGE_STATUSES
from app.scanner.posture import FORMULA

# --- Page ---------------------------------------------------------------------

PAGE_SIZE = A4
MARGIN_LEFT = 48.0
MARGIN_RIGHT = 48.0
MARGIN_TOP = 64.0
MARGIN_BOTTOM = 56.0
CONTENT_WIDTH = PAGE_SIZE[0] - MARGIN_LEFT - MARGIN_RIGHT

# --- Fonts --------------------------------------------------------------------

FONT_REGULAR = "CyberShield-Regular"
FONT_BOLD = "CyberShield-Bold"
FONT_ITALIC = "CyberShield-Italic"
_FONT_FILES = {
    FONT_REGULAR: "Vera.ttf",
    FONT_BOLD: "VeraBd.ttf",
    FONT_ITALIC: "VeraIt.ttf",
}

# --- Colors (light, print-friendly) ---------------------------------------------

INK = HexColor("#111827")
MUTED = HexColor("#4B5563")
ACCENT = HexColor("#FF5A1F")
RULE = HexColor("#D1D5DB")
PANEL = HexColor("#F3F4F6")
# Darkened for white paper; the interface palette is tuned for a dark background.
SEVERITY_COLORS = {
    "critical": HexColor("#B91C1C"),
    "high": HexColor("#C2410C"),
    "medium": HexColor("#B45309"),
    "low": HexColor("#1D4ED8"),
    "info": HexColor("#475569"),
}

# --- Sizes ----------------------------------------------------------------------

BODY_SIZE = 9.5
SMALL_SIZE = 8.5
HEADING_SIZE = 13.0

# --- Wording (plan Section 5.3: severity rationale, evidence status, posture) -----

SEVERITY_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}
SEVERITY_LEGEND = {
    "critical": (
        "The observed configuration is expected to break the security guarantee for normal use or to expose "
        "all users (for example, no HTTPS, or an invalid certificate)."
    ),
    "high": (
        "The observed configuration removes an important protection or enables a practical attack under "
        "common conditions."
    ),
    "medium": (
        "The observed configuration weakens a protection; misuse requires additional conditions or has limited impact."
    ),
    "low": "A hardening gap with limited direct impact.",
    "info": "An observation or hygiene item with no direct security impact.",
}
SEVERITY_NOTE = (
    "Severity is not proof of exploitability: no exploitation was attempted, and the assessment does not "
    "establish that an attacker can take advantage of an observation on this particular asset. Severity does "
    "not weigh the asset's business importance, its exposure, or compensating controls."
)
EVIDENCE_STATUS_LABELS = {
    "evidence_confirmed": (
        "Evidence-confirmed: the observation was captured directly. This is not a claim that it can be exploited."
    ),
    "version_indicator": "Version indicator: a version was observed. No vulnerability is claimed.",
    "informational": "Informational: an observation that is not a deviation in itself.",
}
TRIAGE_LABELS = {
    "open": "Open",
    "in_progress": "In progress",
    "accepted": "Accepted (risk accepted)",
    "false_positive": "False positive",
    "resolved": "Resolved",
}
NOTICE_TITLE = "What this report is, and what it is not"
NOTICE_TEXT = (
    "This report is not a penetration test. No exploitation was attempted, and nothing in it shows that an "
    "attacker can take advantage of an observation on this asset. Every finding is a configuration observation: "
    'a fact that was directly observed about the asset\'s public configuration. "Evidence-confirmed" means the '
    "observation was captured directly; it is not a claim of exploitability. The posture score is provisional: it "
    "is a published formula applied to the findings of one assessment, not a risk score."
)
LISTING_RULE = (
    "The findings section lists the findings whose most recent observation is this assessment. A finding that a "
    "later assessment observed again is listed under that assessment only, and the evidence shown is the latest "
    "observation of each finding."
)
SCOPE_TEXT = (
    "The assessment made only a small, fixed set of safe requests to the hostnames of its approved scope: no "
    "crawling, no form submission, no injection, and no authentication. A check that could not obtain its "
    'evidence records "not assessed" and produces no finding; absence is never assumed.'
)
COMPONENTS_NOTE = "Technology metadata is informational. It is never a vulnerability claim."
SECTION_TITLES = (
    "Executive summary",
    "Asset information",
    "Assessment scope and coverage",
    "Findings",
    "Severity legend",
    "Detected technologies",
)

# Characters that are never drawn as they are: controls, format characters
# (bidi overrides, zero-width spaces), surrogates, private use, unassigned
# characters, and line or paragraph separators.
_INVISIBLE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_MAX_EVIDENCE_DEPTH = 8


class ReportTooLarge(Exception):
    """The generated PDF is larger than the configured cap."""

    def __init__(self, size: int, max_bytes: int) -> None:
        super().__init__(f"the generated report is {size} bytes, above the cap of {max_bytes} bytes")
        self.size = size
        self.max_bytes = max_bytes


# --- The document ----------------------------------------------------------------


@dataclass(frozen=True)
class FindingEntry:
    """One finding, exactly as it is stored."""

    rule_id: str
    rule_version: str
    title: str
    severity: str
    evidence_status: str
    triage_status: str
    hostname: str
    description: str
    evidence: Any
    remediation: str
    verification_steps: str
    references: tuple[tuple[str, str], ...]
    first_seen_at: datetime | None
    last_seen_at: datetime | None


@dataclass(frozen=True)
class HostEntry:
    """One hostname of the approved scope, with the asset behind it."""

    hostname: str
    role: str
    asset_name: str
    asset_type: str
    scheme: str
    asset_deleted: bool
    final_url: str | None
    assessed: bool
    jobs: tuple[tuple[str, str], ...]
    components: tuple[tuple[str, str, str, str], ...]


@dataclass(frozen=True)
class AssessmentSummary:
    """What the assessment itself recorded."""

    scan_id: uuid.UUID
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    rule_catalog_version: str | None
    truncated_by_deadline: bool | None
    requests: tuple[tuple[str, int], ...]
    posture_score: int | None
    recorded_total: int | None
    recorded_by_severity: tuple[tuple[str, int], ...] | None
    not_assessed: tuple[tuple[str, str, str], ...] = ()
    observations_truncated: int | None = None


@dataclass(frozen=True)
class ReportDocument:
    """Everything one report prints. Built from the database by `app.modules.reports.collector`."""

    report_id: uuid.UUID
    organization_name: str
    generated_at: datetime
    assessment: AssessmentSummary
    hosts: tuple[HostEntry, ...]
    findings: tuple[FindingEntry, ...] = field(default_factory=tuple)


# --- Text safety ------------------------------------------------------------------


@lru_cache(maxsize=1)
def _fonts() -> frozenset[int]:
    """Register the fonts once per process and return the code points they can draw."""
    supported: set[int] = set()
    directory = Path(reportlab.__file__).parent / "fonts"
    for name, filename in _FONT_FILES.items():
        font = pdfmetrics.getFont(name) if name in pdfmetrics.getRegisteredFontNames() else None
        if font is None:
            font = TTFont(name, str(directory / filename))
            pdfmetrics.registerFont(font)
        supported.update(font.face.charToGlyph)
    return frozenset(supported)


def _escape(character: str) -> str:
    code = ord(character)
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def printable(text: str) -> str:
    """`text` with nothing that could change how it reads or that the fonts cannot draw.

    Control and formatting characters and unsupported code points become a
    visible escape; a tab becomes four spaces. A newline is kept, because it is
    a line break and not a character that is drawn.
    """
    supported = _fonts()
    result: list[str] = []
    for character in str(text).replace("\r\n", "\n").replace("\r", "\n"):
        if character == "\n":
            result.append("\n")
        elif character == "\t":
            result.append("    ")
        elif unicodedata.category(character) in _INVISIBLE_CATEGORIES or ord(character) not in supported:
            result.append(_escape(character))
        else:
            result.append(character)
    return "".join(result)


def _scalar(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):  # pragma: no cover - a value JSON cannot express
        return str(value)


def evidence_lines(evidence: Any) -> list[str]:
    """The stored evidence as plain text lines, one per value.

    A nested object becomes one line per leaf (`headers.present: ["Content-Type"]`),
    a list of scalars stays on one line, and keys are sorted so that the same
    evidence always prints the same way. Nothing is interpreted: every value is
    text.
    """
    lines: list[str] = []

    def walk(value: Any, prefix: str, depth: int) -> None:
        if isinstance(value, dict) and depth < _MAX_EVIDENCE_DEPTH:
            if not value:
                lines.append(f"{prefix or 'evidence'}: {{}}")
            for key in sorted(value, key=str):
                walk(value[key], f"{prefix}.{key}" if prefix else str(key), depth + 1)
            return
        if isinstance(value, (list, tuple)) and depth < _MAX_EVIDENCE_DEPTH:
            if all(not isinstance(item, (dict, list, tuple)) for item in value):
                lines.append(f"{prefix or 'evidence'}: {_scalar(list(value))}")
                return
            for index, item in enumerate(value):
                walk(item, f"{prefix}[{index}]", depth + 1)
            return
        lines.append(f"{prefix or 'evidence'}: {_scalar(value)}")

    try:
        walk(evidence, "", 0)
    except RecursionError:  # pragma: no cover - JSONB cannot nest deeper than JSON was written
        return ["[the evidence could not be printed]"]
    return lines


# --- Flowables ----------------------------------------------------------------------


@lru_cache(maxsize=1 << 14)
def _width(font: str, size: float, text: str) -> float:
    return float(pdfmetrics.stringWidth(text, font, size))


def wrap_text(text: str, font: str, size: float, width: float) -> list[str]:
    """`text` broken into lines that fit `width`. A word wider than a line is broken by character."""
    width = max(width, size)
    space = _width(font, size, " ")
    lines: list[str] = []
    for paragraph in text.split("\n"):
        if not paragraph.strip():
            lines.append("")
            continue
        current = ""
        current_width = 0.0
        for word in paragraph.split(" "):
            if not word:
                continue  # runs of spaces collapse into one
            word_width = _width(font, size, word)
            candidate = word_width if not current else current_width + space + word_width
            if candidate <= width:
                current = f"{current} {word}" if current else word
                current_width = candidate
                continue
            if current:
                lines.append(current)
            if word_width <= width:
                current, current_width = word, word_width
                continue
            piece = ""
            for character in word:
                if _width(font, size, piece + character) <= width:
                    piece += character
                else:
                    if piece:
                        lines.append(piece)
                    piece = character
            current, current_width = piece, _width(font, size, piece)
        lines.append(current)
    if not any(line.strip() for line in lines):
        return []
    return lines


class Text(Flowable):  # type: ignore[misc]  # ReportLab ships no type information
    """A block of plain text, wrapped to the available width.

    It never parses markup: every line is drawn with `drawString`, so the text
    is the text. A block that does not fit the rest of a page is split between
    two lines of the block, never inside a line.
    """

    def __init__(
        self,
        text: str,
        *,
        font: str = FONT_REGULAR,
        size: float = BODY_SIZE,
        color: Any = INK,
        width: float = CONTENT_WIDTH,
        indent: float = 0.0,
        keep_with_next: bool = False,
    ) -> None:
        super().__init__()
        self._text = printable(text)
        self._font = font
        self._size = size
        self._leading = round(size * 1.38, 2)
        self._color = color
        self._indent = indent
        self.keepWithNext = keep_with_next
        self._lines: list[str] = []
        self._width = 0.0
        self._layout(width)

    def _layout(self, width: float) -> None:
        self._width = width
        self._lines = wrap_text(self._text, self._font, self._size, width - self._indent)
        self.width = width
        self.height = len(self._lines) * self._leading

    @classmethod
    def _from_lines(cls, source: Text, lines: list[str]) -> Text:
        block = cls.__new__(cls)
        Flowable.__init__(block)
        block._text = "\n".join(lines)
        block._font = source._font
        block._size = source._size
        block._leading = source._leading
        block._color = source._color
        block._indent = source._indent
        block.keepWithNext = source.keepWithNext
        block._lines = lines
        block._width = source._width
        block.width = source._width
        block.height = len(lines) * source._leading
        return block

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        if abs(availWidth - self._width) > 0.01:
            self._layout(availWidth)
        return self.width, self.height

    def split(self, availWidth: float, availHeight: float) -> list[Text]:
        if abs(availWidth - self._width) > 0.01:
            self._layout(availWidth)
        count = int(availHeight // self._leading)
        if count < 1 or count >= len(self._lines):
            # Not even one line fits, or the whole block does: nothing to split.
            # The document template moves the block to the next page.
            return []
        return [Text._from_lines(self, self._lines[:count]), Text._from_lines(self, self._lines[count:])]

    def draw(self) -> None:
        canvas = self.canv
        canvas.saveState()
        canvas.setFont(self._font, self._size)
        canvas.setFillColor(self._color)
        y = self.height - self._leading + (self._leading - self._size) * 0.5
        for line in self._lines:
            if line:
                canvas.drawString(self._indent, y, line)
            y -= self._leading
        canvas.restoreState()


def _gap(points: float) -> Spacer:
    return Spacer(1, points)


def _fit(text: str, font: str, size: float, max_width: float) -> str:
    """`text` cut with an ellipsis when it is wider than `max_width`."""
    if _width(font, size, text) <= max_width:
        return text
    cut = text
    while cut and _width(font, size, cut + "...") > max_width:
        cut = cut[:-1]
    return cut + "..."


def _cell(text: str, *, font: str = FONT_REGULAR, size: float = SMALL_SIZE, color: Any = INK) -> Text:
    return Text(text, font=font, size=size, color=color, width=10.0)


def _table(rows: list[list[Flowable]], widths: list[float]) -> Table:
    """A plain table. Every cell is a `Text` block, so nothing in it is interpreted."""
    table = Table(rows, colWidths=widths, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
                ("LINEBELOW", (0, -1), (-1, -1), 0.8, MUTED),
            ]
        )
    )
    return table


def _timestamp(value: datetime | None) -> str:
    if value is None:
        return "not recorded"
    moment = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _label(labels: dict[str, str], value: str) -> str:
    return labels.get(value, value)


# --- Page chrome ---------------------------------------------------------------------


def _header(document: ReportDocument) -> Any:
    """The header of every page."""

    def draw(canvas: Any, _: Any) -> None:
        width, height = PAGE_SIZE
        canvas.saveState()
        canvas.setFont(FONT_BOLD, 9)
        canvas.setFillColor(ACCENT)
        canvas.drawString(MARGIN_LEFT, height - 40, "CyberShield")
        canvas.setFont(FONT_REGULAR, 8)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(width - MARGIN_RIGHT, height - 40, "Website security assessment report")
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.5)
        canvas.line(MARGIN_LEFT, height - 48, width - MARGIN_RIGHT, height - 48)
        canvas.restoreState()

    return draw


def _footer(document: ReportDocument) -> Any:
    """The footer of every page, drawn after the page's content."""

    def draw(canvas: Any, _: Any) -> None:
        width, _height = PAGE_SIZE
        canvas.saveState()
        canvas.setStrokeColor(RULE)
        canvas.setLineWidth(0.5)
        canvas.line(MARGIN_LEFT, 44, width - MARGIN_RIGHT, 44)
        canvas.setFont(FONT_REGULAR, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawCentredString(width / 2, 33, f"Page {canvas.getPageNumber()}")
        canvas.drawCentredString(
            width / 2,
            23,
            _fit(
                f"Report {document.report_id}  |  Confidential: prepared for {printable(document.organization_name)}",
                FONT_REGULAR,
                7.5,
                CONTENT_WIDTH,
            ),
        )
        canvas.restoreState()

    return draw


# --- Sections --------------------------------------------------------------------------


def _section(number: int) -> list[Flowable]:
    title = SECTION_TITLES[number - 1]
    return [
        _gap(14),
        Text(f"{number}. {title}", font=FONT_BOLD, size=HEADING_SIZE, keep_with_next=True),
        HRFlowable(width="100%", thickness=1.2, color=ACCENT, spaceBefore=3, spaceAfter=8),
    ]


def _cover(document: ReportDocument) -> list[Flowable]:
    assessment = document.assessment
    return [
        Text("CyberShield", font=FONT_BOLD, size=20, color=ACCENT),
        _gap(4),
        Text("Website security assessment report", font=FONT_BOLD, size=16),
        _gap(8),
        Text(f"Prepared for {document.organization_name}", size=12),
        _gap(10),
        Text(f"Report {document.report_id}", size=SMALL_SIZE, color=MUTED),
        Text(f"Assessment {assessment.scan_id}", size=SMALL_SIZE, color=MUTED),
        Text(f"Generated {_timestamp(document.generated_at)}", size=SMALL_SIZE, color=MUTED),
        _gap(16),
        Table(
            [
                [
                    Text(
                        NOTICE_TITLE,
                        font=FONT_BOLD,
                        size=10,
                        width=10.0,
                        keep_with_next=True,
                    )
                ],
                [Text(NOTICE_TEXT, size=9, width=10.0)],
            ],
            colWidths=[CONTENT_WIDTH],
            hAlign="LEFT",
            style=TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), PANEL),
                    ("BOX", (0, 0), (-1, -1), 0.6, RULE),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (0, 0), 9),
                    ("BOTTOMPADDING", (0, 0), (0, 0), 2),
                    ("TOPPADDING", (0, 1), (0, 1), 0),
                    ("BOTTOMPADDING", (0, 1), (0, 1), 10),
                ]
            ),
        ),
    ]


def _severity_table(counts: tuple[tuple[str, int], ...], total: int) -> Table:
    rows: list[list[Flowable]] = [[_cell("Severity", font=FONT_BOLD), _cell("Findings", font=FONT_BOLD)]]
    for severity, count in counts:
        rows.append(
            [
                _cell(_label(SEVERITY_LABELS, severity), font=FONT_BOLD, color=SEVERITY_COLORS.get(severity, INK)),
                _cell(str(count)),
            ]
        )
    rows.append([_cell("Total", font=FONT_BOLD), _cell(str(total), font=FONT_BOLD)])
    return _table(rows, [150.0, 90.0])


def _triage_table(findings: tuple[FindingEntry, ...]) -> Table:
    counts = dict.fromkeys(TRIAGE_STATUSES, 0)
    for finding in findings:
        if finding.triage_status in counts:
            counts[finding.triage_status] += 1
    rows: list[list[Flowable]] = [[_cell("Triage status", font=FONT_BOLD), _cell("Findings", font=FONT_BOLD)]]
    for status in TRIAGE_STATUSES:
        rows.append([_cell(_label(TRIAGE_LABELS, status)), _cell(str(counts[status]))])
    rows.append([_cell("Total", font=FONT_BOLD), _cell(str(len(findings)), font=FONT_BOLD)])
    return _table(rows, [150.0, 90.0])


def _executive_summary(document: ReportDocument) -> list[Flowable]:
    assessment = document.assessment
    listed = len(document.findings)
    story: list[Flowable] = []
    if assessment.posture_score is not None:
        story.append(Text("Provisional posture score", font=FONT_BOLD, size=10, color=MUTED, keep_with_next=True))
        story.append(Text(f"{assessment.posture_score} / 100", font=FONT_BOLD, size=22))
        story.append(Text(f"Formula: {FORMULA}", size=SMALL_SIZE, color=MUTED))
        story.append(
            Text(
                "The score stored with this assessment. It is computed from the findings the assessment recorded "
                "and is not changed by later triage. It is not a risk score.",
                size=9,
            )
        )
    else:
        story.append(Text("This assessment has no stored posture score.", size=9))
    story.append(_gap(8))
    if assessment.finished_at is not None:
        story.append(Text(f"Assessment completed: {_timestamp(assessment.finished_at)}", size=9))
    elif assessment.started_at is not None:
        story.append(Text(f"Assessment started: {_timestamp(assessment.started_at)}", size=9))
    else:
        story.append(Text("Assessment date: not recorded", size=9))
    story.append(Text(f"Report generated: {_timestamp(document.generated_at)}", size=9))
    story.append(_gap(8))

    if assessment.recorded_by_severity is not None:
        recorded = assessment.recorded_total
        if recorded is None:
            recorded = sum(count for _severity, count in assessment.recorded_by_severity)
        story.append(
            Text("Findings recorded by this assessment, by severity", font=FONT_BOLD, size=10, keep_with_next=True)
        )
        story.append(_severity_table(assessment.recorded_by_severity, recorded))
        story.append(_gap(8))

    story.append(
        Text(
            "Triage status of the findings listed in this report, at the time of generation",
            font=FONT_BOLD,
            size=10,
            keep_with_next=True,
        )
    )
    story.append(_triage_table(document.findings))
    story.append(_gap(8))
    story.append(Text(LISTING_RULE, size=9))
    if assessment.recorded_total is not None and assessment.recorded_total != listed:
        difference = (
            " The difference is made up of findings that a later assessment observed again; those are listed "
            "under the later assessment only."
            if assessment.recorded_total > listed
            else ""
        )
        story.append(
            Text(
                f"This assessment recorded {assessment.recorded_total} findings; {listed} are listed in this "
                f"report.{difference}",
                size=9,
                font=FONT_BOLD,
            )
        )
    return story


def _asset_information(document: ReportDocument) -> list[Flowable]:
    story: list[Flowable] = []
    for host in document.hosts:
        role = "Primary asset" if host.role == "primary" else "Additional asset of the approved scope"
        story.append(Text(host.hostname, font=FONT_BOLD, size=11, keep_with_next=True))
        lines = [
            f"{role}. Name: {host.asset_name}. Type: {host.asset_type.replace('_', ' ')}.",
            f"Address assessed: {host.scheme}://{host.hostname}",
            f"Assessed: {'yes' if host.assessed else 'no'}",
        ]
        if host.final_url:
            lines.append(f"Final URL: {host.final_url}")
        if host.asset_deleted:
            lines.append("This asset was deleted after the assessment. Its data stays until retention removes it.")
        for line in lines:
            story.append(Text(line, size=9, indent=10))
        story.append(_gap(6))
    if not document.hosts:
        story.append(Text("The assessment has no stored scope.", size=9))
    return story


def _coverage(document: ReportDocument) -> list[Flowable]:
    assessment = document.assessment
    story: list[Flowable] = [Text(SCOPE_TEXT, size=9), _gap(6)]
    if assessment.requests:
        made = ", ".join(f"{count} {label}" for label, count in assessment.requests)
        story.append(Text(f"Requests made: {made}.", size=9))
    if assessment.duration_ms is not None:
        story.append(Text(f"Duration: {assessment.duration_ms / 1000:.1f} seconds.", size=9))
    if assessment.rule_catalog_version:
        story.append(Text(f"Rule catalog version: {assessment.rule_catalog_version}.", size=9))
    if assessment.truncated_by_deadline:
        story.append(
            Text("The assessment reached its time limit before every check had finished.", size=9, font=FONT_BOLD)
        )
    if assessment.observations_truncated:
        story.append(
            Text(
                f"{assessment.observations_truncated} observations were not stored because the list is bounded.",
                size=9,
            )
        )
    story.append(_gap(8))
    story.append(Text("Check groups", font=FONT_BOLD, size=10, keep_with_next=True))
    rows: list[list[Flowable]] = [
        [_cell("Hostname", font=FONT_BOLD), _cell("Check group", font=FONT_BOLD), _cell("Status", font=FONT_BOLD)]
    ]
    for host in document.hosts:
        for group, status in host.jobs:
            rows.append([_cell(host.hostname), _cell(group.replace("_", " ")), _cell(status.replace("_", " "))])
    if len(rows) > 1:
        story.append(_table(rows, [220.0, 150.0, CONTENT_WIDTH - 370.0]))
    else:
        story.append(Text("No check group was recorded for this assessment.", size=9))
    story.append(_gap(8))
    story.append(Text("Not assessed", font=FONT_BOLD, size=10, keep_with_next=True))
    if assessment.not_assessed:
        for hostname, group, reason in assessment.not_assessed:
            story.append(Text(f"{hostname} - {group}: {reason}", size=9, indent=10))
    else:
        story.append(Text("No check was recorded as not assessed.", size=9))
    return story


def _finding_block(finding: FindingEntry) -> list[Flowable]:
    story: list[Flowable] = [
        _gap(10),
        Text(f"{finding.rule_id} - {finding.title}", font=FONT_BOLD, size=11, keep_with_next=True),
        Text(
            f"Severity: {_label(SEVERITY_LABELS, finding.severity)}",
            font=FONT_BOLD,
            size=9,
            color=SEVERITY_COLORS.get(finding.severity, INK),
            keep_with_next=True,
        ),
        Text(f"Asset: {finding.hostname}", size=9),
        Text(f"Evidence status: {_label(EVIDENCE_STATUS_LABELS, finding.evidence_status)}", size=9),
        Text(f"Triage status: {_label(TRIAGE_LABELS, finding.triage_status)}", size=9),
        Text(f"Rule version: {finding.rule_version}", size=9),
        Text(
            f"First seen: {_timestamp(finding.first_seen_at)}  |  Last seen: {_timestamp(finding.last_seen_at)}",
            size=9,
        ),
        _gap(4),
        Text("Why this matters", font=FONT_BOLD, size=9, keep_with_next=True),
        Text(finding.description, size=9),
        _gap(3),
        Text("Evidence", font=FONT_BOLD, size=9, keep_with_next=True),
    ]
    # Nothing stored (an empty object, or no value at all) is said in words rather than printed as "{}".
    lines = evidence_lines(finding.evidence) if finding.evidence else []
    if lines:
        for line in lines:
            story.append(Text(line, size=SMALL_SIZE, indent=10))
    else:
        story.append(Text("No evidence was stored for this finding.", size=9, indent=10))
    story.extend(
        [
            _gap(3),
            Text("Remediation", font=FONT_BOLD, size=9, keep_with_next=True),
            Text(finding.remediation, size=9),
            _gap(3),
            Text("How to verify", font=FONT_BOLD, size=9, keep_with_next=True),
            Text(finding.verification_steps, size=9),
        ]
    )
    if finding.references:
        story.extend([_gap(3), Text("References", font=FONT_BOLD, size=9, keep_with_next=True)])
        for name, url in finding.references:
            story.append(Text(f"{name} - {url}", size=SMALL_SIZE, color=MUTED, indent=10))
    return story


def _findings(document: ReportDocument) -> list[Flowable]:
    assessment = document.assessment
    if not document.findings:
        if assessment.recorded_total:
            text = (
                "No finding is listed here, because every finding this assessment recorded was observed again "
                "in a later assessment and is listed there."
            )
        elif assessment.recorded_total == 0:
            text = "This assessment recorded no findings."
        else:
            text = "No finding is listed for this assessment."
        return [Text(text, size=9)]
    story: list[Flowable] = []
    for finding in document.findings:
        story.extend(_finding_block(finding))
    return story


def _legend() -> list[Flowable]:
    story: list[Flowable] = []
    for severity in SEVERITIES:
        story.append(
            Text(
                _label(SEVERITY_LABELS, severity),
                font=FONT_BOLD,
                size=9,
                color=SEVERITY_COLORS.get(severity, INK),
                keep_with_next=True,
            )
        )
        story.append(Text(SEVERITY_LEGEND[severity], size=9, indent=10))
    story.extend([_gap(4), Text(SEVERITY_NOTE, size=9)])
    return story


def _components(document: ReportDocument) -> list[Flowable]:
    story: list[Flowable] = [Text(COMPONENTS_NOTE, size=9), _gap(6)]
    rows: list[list[Flowable]] = [
        [
            _cell("Hostname", font=FONT_BOLD),
            _cell("Category", font=FONT_BOLD),
            _cell("Name", font=FONT_BOLD),
            _cell("Version", font=FONT_BOLD),
            _cell("Detected from", font=FONT_BOLD),
        ]
    ]
    for host in document.hosts:
        for category, name, version, source in host.components:
            rows.append([_cell(host.hostname), _cell(category), _cell(name), _cell(version or "-"), _cell(source)])
    if len(rows) > 1:
        story.append(_table(rows, [150.0, 75.0, 110.0, 75.0, CONTENT_WIDTH - 410.0]))
    else:
        story.append(Text("No technology metadata was recorded for this assessment.", size=9))
    return story


def build_story(document: ReportDocument) -> list[Flowable]:
    """Every flowable of the report, in order.

    Exposed so that a test can walk the story and prove that no flowable in it
    parses markup.
    """
    story: list[Flowable] = _cover(document)
    for number, section in enumerate(
        (
            _executive_summary,
            _asset_information,
            _coverage,
            _findings,
            lambda _: _legend(),
            _components,
        ),
        start=1,
    ):
        story.extend(_section(number))
        story.extend(section(document))
    return story


# --- The builder ------------------------------------------------------------------------


def build_report_pdf(document: ReportDocument, *, max_bytes: int) -> bytes:
    """The PDF of one report. Raises `ReportTooLarge` when it is above `max_bytes`."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    _fonts()
    buffer = io.BytesIO()
    template = BaseDocTemplate(
        buffer,
        pagesize=PAGE_SIZE,
        leftMargin=MARGIN_LEFT,
        rightMargin=MARGIN_RIGHT,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        title="CyberShield website security assessment report",
        author="CyberShield",
        subject=f"Assessment report {document.report_id}",
        creator="CyberShield",
    )
    frame = Frame(
        MARGIN_LEFT,
        MARGIN_BOTTOM,
        CONTENT_WIDTH,
        PAGE_SIZE[1] - MARGIN_TOP - MARGIN_BOTTOM,
        id="content",
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
    )
    template.addPageTemplates(
        [PageTemplate(id="report", frames=[frame], onPage=_header(document), onPageEnd=_footer(document))]
    )
    template.build(build_story(document))
    data = buffer.getvalue()
    if len(data) > max_bytes:
        raise ReportTooLarge(len(data), max_bytes)
    return data


__all__ = [
    "BODY_SIZE",
    "CONTENT_WIDTH",
    "EVIDENCE_STATUS_LABELS",
    "FONT_BOLD",
    "FONT_ITALIC",
    "FONT_REGULAR",
    "LISTING_RULE",
    "NOTICE_TEXT",
    "NOTICE_TITLE",
    "SCOPE_TEXT",
    "SECTION_TITLES",
    "SEVERITY_LABELS",
    "SEVERITY_LEGEND",
    "SEVERITY_NOTE",
    "TRIAGE_LABELS",
    "AssessmentSummary",
    "FindingEntry",
    "HostEntry",
    "ReportDocument",
    "ReportTooLarge",
    "Text",
    "build_report_pdf",
    "build_story",
    "evidence_lines",
    "printable",
    "wrap_text",
]
