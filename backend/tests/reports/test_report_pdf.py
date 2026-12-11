"""The PDF builder: sections, plain-text evidence, and size limits (WP9, plan Section 5.3).

The file is read back with `pypdf`, so every assertion is about what a reader
of the report actually gets, not about the builder's internals:

* every section of the report is present, with the disclaimer, the provisional
  posture score, the asset, the assessment date, and the findings;
* evidence is text: a value that looks like markup is printed as the characters
  it is, nothing in the story parses markup, and the file carries no image, no
  link and no script;
* a character that could change how a line reads, or that the fonts cannot
  draw, is printed as a visible escape;
* the file stays under the configured cap, and a file above the cap is refused.
"""

from __future__ import annotations

import io
import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from pypdf import PdfReader
from reportlab.pdfbase import pdfmetrics
from reportlab.platypus import Flowable, Image, Paragraph, Preformatted, Spacer, Table
from reportlab.platypus.flowables import HRFlowable

from app.core.constants import EVIDENCE_STATUSES, SEVERITIES, TRIAGE_STATUSES
from app.modules.reports import pdf
from app.modules.reports.pdf import (
    EVIDENCE_STATUS_LABELS,
    FONT_BOLD,
    FONT_ITALIC,
    FONT_REGULAR,
    SECTION_TITLES,
    SEVERITY_LABELS,
    SEVERITY_LEGEND,
    TRIAGE_LABELS,
    AssessmentSummary,
    FindingEntry,
    HostEntry,
    ReportDocument,
    ReportTooLarge,
    Text,
    build_report_pdf,
    build_story,
    evidence_lines,
    printable,
    wrap_text,
)
from app.scanner.posture import FORMULA

REPORT_ID = uuid.UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
SCAN_ID = uuid.UUID("11111111-2222-4333-8444-555555555555")
MOMENT = datetime(2026, 12, 10, 14, 3, 22, tzinfo=UTC)
CAP = 10 * 1024 * 1024

MARKUP_PAYLOADS = (
    "<b>bold</b>",
    "<i>italic</i>",
    '<font color="red">red</font>',
    "<img src=x onerror=alert(1)>",
    "<para leading='20'>para</para>",
    "<a href='https://attacker.example'>link</a>",
    "&amp;&lt;&#x27;",
    "<![CDATA[raw]]>",
    "</b></font></para>",
    "<?xml version='1.0'?>",
    "<script>alert(1)</script>",
    "<!-- comment -->",
)


def finding(
    *,
    rule_id: str = "HTTP-003",
    severity: str = "medium",
    hostname: str = "example.com",
    evidence: Any = None,
    description: str = "Without HSTS the browser does not enforce HTTPS, so stripping attacks remain possible.",
    triage_status: str = "open",
    evidence_status: str = "evidence_confirmed",
    references: tuple[tuple[str, str], ...] = (("RFC 6797", "https://www.rfc-editor.org/rfc/rfc6797"),),
    first_seen_at: datetime | None = MOMENT,
    last_seen_at: datetime | None = MOMENT,
) -> FindingEntry:
    return FindingEntry(
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Strict-Transport-Security header missing",
        severity=severity,
        evidence_status=evidence_status,
        triage_status=triage_status,
        hostname=hostname,
        description=description,
        evidence={"url": "https://example.com/", "status_code": 200} if evidence is None else evidence,
        remediation="Send a Strict-Transport-Security header with a long max-age.",
        verification_steps="curl -sI https://example.com/ | grep -i strict-transport-security",
        references=references,
        first_seen_at=first_seen_at,
        last_seen_at=last_seen_at,
    )


def host(
    *,
    hostname: str = "example.com",
    role: str = "primary",
    asset_deleted: bool = False,
    assessed: bool = True,
    final_url: str | None = "https://example.com/",
    jobs: tuple[tuple[str, str], ...] = (("https", "completed"), ("tls", "completed"), ("cookies", "not_assessed")),
    components: tuple[tuple[str, str, str, str], ...] = (("server", "nginx", "1.26.0", "response_header"),),
) -> HostEntry:
    return HostEntry(
        hostname=hostname,
        role=role,
        asset_name="Example site",
        asset_type="web_application",
        scheme="https",
        asset_deleted=asset_deleted,
        final_url=final_url,
        assessed=assessed,
        jobs=jobs,
        components=components,
    )


def assessment(**overrides: Any) -> AssessmentSummary:
    values: dict[str, Any] = {
        "scan_id": SCAN_ID,
        "started_at": MOMENT,
        "finished_at": MOMENT,
        "duration_ms": 4321,
        "rule_catalog_version": "1.0.0",
        "truncated_by_deadline": False,
        "requests": (("HTTP requests", 4), ("TLS handshakes", 6), ("DNS queries", 3)),
        "posture_score": 71,
        "recorded_total": 2,
        "recorded_by_severity": (("critical", 1), ("high", 0), ("medium", 1), ("low", 0), ("info", 0)),
        "not_assessed": (("example.com", "cookies", "the landing page could not be fetched"),),
        "observations_truncated": 2,
    }
    values.update(overrides)
    return AssessmentSummary(**values)


def document(**overrides: Any) -> ReportDocument:
    second = host(
        hostname="www.example.com",
        role="additional",
        asset_deleted=True,
        assessed=False,
        final_url=None,
        jobs=(("https", "failed"),),
        components=(),
    )
    values: dict[str, Any] = {
        "report_id": REPORT_ID,
        "organization_name": "Acme Corporation",
        "generated_at": MOMENT,
        "assessment": assessment(),
        "hosts": (host(), second),
        "findings": (
            finding(),
            finding(
                rule_id="TLS-001",
                severity="critical",
                hostname="www.example.com",
                triage_status="false_positive",
                references=(),
            ),
        ),
    }
    values.update(overrides)
    return ReportDocument(**values)


HEADER_TEXT = "CyberShield Website security assessment report"
FOOTER_PREFIX = f"Report {REPORT_ID}  |"


def extract(data: bytes) -> str:
    """The text of every page, as a reader's copy and paste gives it."""
    reader = PdfReader(io.BytesIO(data))
    return "\n".join(page.extract_text() for page in reader.pages)


def flat(text: str) -> str:
    """The extracted text with runs of whitespace collapsed, so a wrapped sentence can be searched."""
    return " ".join(text.split())


def body(data: bytes) -> str:
    """The text of every page without its header and footer, as one flat string.

    A sentence that runs from one page to the next is then not interrupted by
    the page furniture, so the wording of the report can be searched for as it
    is written.
    """
    reader = PdfReader(io.BytesIO(data))
    lines: list[str] = []
    for number, page in enumerate(reader.pages, start=1):
        for line in (page.extract_text() or "").splitlines():
            if line == HEADER_TEXT or line == f"Page {number}" or line.startswith(FOOTER_PREFIX):
                continue
            lines.append(line)
    return flat("\n".join(lines))


# ------------------------------------------------------------------ the sections


def test_every_section_is_present() -> None:
    text = body(build_report_pdf(document(), max_bytes=CAP))
    for number, title in enumerate(SECTION_TITLES, start=1):
        assert f"{number}. {title}" in text
    assert "CyberShield" in text
    assert "Website security assessment report" in text
    assert "Prepared for Acme Corporation" in text
    assert f"Report {REPORT_ID}" in text
    assert f"Assessment {SCAN_ID}" in text


def test_the_report_says_what_it_is_and_what_it_is_not() -> None:
    text = body(build_report_pdf(document(), max_bytes=CAP))
    assert pdf.NOTICE_TITLE in text
    assert flat(pdf.NOTICE_TEXT) in text
    assert "This report is not a penetration test." in text
    assert "No exploitation was attempted" in text
    assert "it is not a claim of exploitability" in text
    assert "Every finding is a configuration observation" in text
    assert flat(pdf.SCOPE_TEXT) in text


def test_the_posture_score_is_the_stored_one_and_is_labelled_provisional() -> None:
    text = body(build_report_pdf(document(), max_bytes=CAP))
    assert "Provisional posture score" in text
    assert "71 / 100" in text
    assert flat(FORMULA) in text
    assert "It is not a risk score." in text

    without = body(build_report_pdf(document(assessment=assessment(posture_score=None)), max_bytes=CAP))
    assert "This assessment has no stored posture score." in without
    assert "71 / 100" not in without


def test_the_asset_the_date_and_the_scope_are_stated() -> None:
    text = body(build_report_pdf(document(), max_bytes=CAP))
    assert "example.com" in text
    assert "Primary asset. Name: Example site. Type: web application." in text
    assert "Address assessed: https://example.com" in text
    assert "Final URL: https://example.com/" in text
    assert "Additional asset of the approved scope." in text
    assert "This asset was deleted after the assessment." in text
    assert "Assessment completed: 2026-12-10 14:03 UTC" in text
    assert "Report generated: 2026-12-10 14:03 UTC" in text
    assert "Requests made: 4 HTTP requests, 6 TLS handshakes, 3 DNS queries." in text
    assert "Duration: 4.3 seconds." in text
    assert "Rule catalog version: 1.0.0." in text
    assert "example.com cookies not assessed" in text
    assert "www.example.com https failed" in text
    assert "example.com - cookies: the landing page could not be fetched" in text
    assert "2 observations were not stored because the list is bounded." in text


def test_a_report_without_dates_scope_or_coverage_says_so() -> None:
    bare = document(
        assessment=assessment(
            started_at=None,
            finished_at=None,
            duration_ms=None,
            rule_catalog_version=None,
            truncated_by_deadline=None,
            requests=(),
            recorded_by_severity=None,
            recorded_total=None,
            not_assessed=(),
            observations_truncated=None,
        ),
        hosts=(),
        findings=(),
    )
    text = body(build_report_pdf(bare, max_bytes=CAP))
    assert "Assessment date: not recorded" in text
    assert "The assessment has no stored scope." in text
    assert "No check group was recorded for this assessment." in text
    assert "No check was recorded as not assessed." in text
    assert "No finding is listed for this assessment." in text
    assert "No technology metadata was recorded for this assessment." in text


def test_a_report_prints_what_it_has_and_says_what_it_lacks() -> None:
    partial = document(
        assessment=assessment(
            finished_at=None,
            duration_ms=None,
            rule_catalog_version=None,
            requests=(),
            recorded_by_severity=None,
            not_assessed=(),
            observations_truncated=None,
        ),
        hosts=(
            host(
                hostname="only.example",
                final_url=None,
                jobs=(),
                components=(("server", "nginx", "", "banner"), ("framework", "React", "18.2.0", "script")),
            ),
        ),
        findings=(
            finding(
                severity="unknown",
                triage_status="custom",
                evidence_status="other",
                evidence={},
                first_seen_at=datetime(2026, 12, 1, 9, 0),
                last_seen_at=None,
                references=(),
                description="First paragraph.\n\nSecond paragraph.",
            ),
        ),
    )
    text = body(build_report_pdf(partial, max_bytes=CAP))
    assert "Assessment started: 2026-12-10 14:03 UTC" in text
    assert "Requests made" not in text
    assert "Duration" not in text
    assert "Rule catalog version" not in text
    assert "Findings recorded by this assessment" not in text
    assert "No check group was recorded for this assessment." in text
    assert "No check was recorded as not assessed." in text
    assert "This assessment recorded 2 findings; 1 are listed in this report." in text
    assert "Severity: unknown" in text
    assert "Triage status: custom" in text
    assert "Evidence status: other" in text
    assert "First seen: 2026-12-01 09:00 UTC | Last seen: not recorded" in text
    assert "No evidence was stored for this finding." in text
    assert "evidence:" not in text
    assert "References" not in text
    assert "Final URL" not in text
    assert "First paragraph. Second paragraph." in text
    assert "only.example server nginx - banner" in text
    assert "only.example framework React 18.2.0 script" in text


def test_an_assessment_that_ran_out_of_time_says_so() -> None:
    document_with_deadline = document(assessment=assessment(truncated_by_deadline=True))
    text = body(build_report_pdf(document_with_deadline, max_bytes=CAP))
    assert "The assessment reached its time limit before every check had finished." in text


def test_every_finding_is_printed_with_its_severity_evidence_and_remediation() -> None:
    text = body(build_report_pdf(document(), max_bytes=CAP))
    for rule_id, severity, hostname in (
        ("HTTP-003", "Medium", "example.com"),
        ("TLS-001", "Critical", "www.example.com"),
    ):
        assert f"{rule_id} - Strict-Transport-Security header missing" in text
        assert f"Severity: {severity}" in text
        assert f"Asset: {hostname}" in text
    assert "Evidence status: Evidence-confirmed: the observation was captured directly." in text
    assert "Triage status: Open" in text
    assert "Triage status: False positive" in text
    assert "Rule version: 1.0.0" in text
    assert "First seen: 2026-12-10 14:03 UTC | Last seen: 2026-12-10 14:03 UTC" in text
    assert "Why this matters" in text
    assert "Without HSTS the browser does not enforce HTTPS" in text
    assert "Remediation" in text
    assert "Send a Strict-Transport-Security header with a long max-age." in text
    assert "How to verify" in text
    assert "curl -sI https://example.com/ | grep -i strict-transport-security" in text
    assert "References" in text
    assert "RFC 6797 - https://www.rfc-editor.org/rfc/rfc6797" in text
    assert 'url: "https://example.com/"' in text
    assert "status_code: 200" in text


def test_the_counts_the_severity_legend_and_the_technologies_are_printed() -> None:
    text = body(build_report_pdf(document(), max_bytes=CAP))
    assert "Findings recorded by this assessment, by severity" in text
    assert "Severity Findings Critical 1 High 0 Medium 1 Low 0 Info 0 Total 2" in text
    triage = (
        "Triage status Findings Open 1 In progress 0 Accepted (risk accepted) 0 False positive 1 Resolved 0 Total 2"
    )
    assert triage in text
    for severity in SEVERITIES:
        assert flat(SEVERITY_LEGEND[severity]) in text
    assert "Severity is not proof of exploitability" in text
    assert "Technology metadata is informational. It is never a vulnerability claim." in text
    assert "example.com server nginx 1.26.0 response_header" in text


def test_the_listing_rule_and_a_count_mismatch_are_stated_in_words() -> None:
    text = body(build_report_pdf(document(), max_bytes=CAP))
    assert flat(pdf.LISTING_RULE) in text
    assert "This assessment recorded 2 findings; 2 are listed in this report." not in text

    fewer = body(build_report_pdf(document(assessment=assessment(recorded_total=5)), max_bytes=CAP))
    assert "This assessment recorded 5 findings; 2 are listed in this report." in fewer
    assert "The difference is made up of findings that a later assessment observed again" in fewer

    more = body(build_report_pdf(document(assessment=assessment(recorded_total=1)), max_bytes=CAP))
    assert "This assessment recorded 1 findings; 2 are listed in this report." in more
    assert "The difference is made up" not in more

    # A stored total that is absent is printed as the sum of the stored severity counts.
    without_total = document(assessment=assessment(recorded_total=None))
    inconsistent = body(build_report_pdf(without_total, max_bytes=CAP))
    assert "Severity Findings Critical 1 High 0 Medium 1 Low 0 Info 0 Total 2" in inconsistent


def test_a_report_without_findings_says_why() -> None:
    seen_again = document(findings=(), assessment=assessment(recorded_total=2))
    assert "every finding this assessment recorded was observed again" in body(
        build_report_pdf(seen_again, max_bytes=CAP)
    )

    none_recorded = document(findings=(), assessment=assessment(recorded_total=0))
    assert "This assessment recorded no findings." in body(build_report_pdf(none_recorded, max_bytes=CAP))

    unknown = document(findings=(), assessment=assessment(recorded_total=None))
    assert "No finding is listed for this assessment." in body(build_report_pdf(unknown, max_bytes=CAP))


def test_the_header_and_the_footer_are_on_every_page() -> None:
    data = build_report_pdf(document(), max_bytes=CAP)
    reader = PdfReader(io.BytesIO(data))
    assert len(reader.pages) >= 2
    for number, page in enumerate(reader.pages, start=1):
        text = flat(page.extract_text() or "")
        assert HEADER_TEXT in text
        assert f"Page {number} Report {REPORT_ID} | Confidential: prepared for Acme Corporation" in text


def test_the_footer_cuts_an_organization_name_that_does_not_fit() -> None:
    long_name = "Acme Corporation " * 40
    data = build_report_pdf(document(organization_name=long_name), max_bytes=CAP)
    reader = PdfReader(io.BytesIO(data))
    text = body(data)
    # The cover still names the organization in full.
    assert flat(long_name) in text

    prefix = f"Report {REPORT_ID}  |"
    footers = [
        line for page in reader.pages for line in (page.extract_text() or "").splitlines() if line.startswith(prefix)
    ]
    assert len(footers) == len(reader.pages)
    for footer in footers:
        assert "Confidential: prepared for Acme Corporation Acme Corporation" in footer
        assert footer.endswith("...")
        assert len(footer) < len(f"Report {REPORT_ID}  |  Confidential: prepared for {long_name}")
    # The name is printed in full once: on the cover.
    assert text.count("Acme Corporation") == 40


def test_the_document_metadata_carries_nothing_a_caller_supplied() -> None:
    data = build_report_pdf(document(organization_name="<b>Acme</b>"), max_bytes=CAP)
    metadata = PdfReader(io.BytesIO(data)).metadata or {}
    assert metadata["/Title"] == "CyberShield website security assessment report"
    assert metadata["/Author"] == "CyberShield"
    assert metadata["/Creator"] == "CyberShield"
    assert metadata["/Subject"] == f"Assessment report {REPORT_ID}"
    assert "Acme" not in " ".join(str(value) for value in metadata.values())


def test_the_labels_cover_every_severity_triage_and_evidence_status() -> None:
    assert tuple(SEVERITY_LABELS) == SEVERITIES
    assert tuple(SEVERITY_LEGEND) == SEVERITIES
    assert tuple(pdf.SEVERITY_COLORS) == SEVERITIES
    assert tuple(TRIAGE_LABELS) == TRIAGE_STATUSES
    assert tuple(EVIDENCE_STATUS_LABELS) == EVIDENCE_STATUSES


# ------------------------------------------------------------------ evidence is text


def _walk(flowables: list[Flowable]) -> list[Flowable]:
    found: list[Flowable] = []
    for flowable in flowables:
        found.append(flowable)
        if isinstance(flowable, Table):
            for row in flowable._cellvalues:
                for cell in row:
                    found.extend(_walk(cell) if isinstance(cell, list) else [cell])
    return found


def test_nothing_in_the_story_parses_markup() -> None:
    everything = _walk(build_story(document()))
    assert everything
    for flowable in everything:
        assert type(flowable) in {Text, Spacer, Table, HRFlowable}, type(flowable)
        assert not isinstance(flowable, (Paragraph, Preformatted, Image))
        # Only a table has a style, and it is a table style, not a paragraph style.
        if not isinstance(flowable, Table):
            assert not hasattr(flowable, "style")
        # Nothing carries the fragments a markup flowable is built from.
        assert not hasattr(flowable, "frags")


def test_evidence_that_looks_like_markup_is_printed_as_the_characters_it_is() -> None:
    evidence = {f"value_{index}": payload for index, payload in enumerate(MARKUP_PAYLOADS)}
    data = build_report_pdf(document(findings=(finding(evidence=evidence),)), max_bytes=CAP)
    text = body(data)
    for index, payload in enumerate(MARKUP_PAYLOADS):
        # A string is printed as JSON, so it keeps its quotes and nothing else changes.
        assert f"value_{index}: {json.dumps(payload, ensure_ascii=False)}" in text


def test_the_file_has_no_image_link_or_script() -> None:
    data = build_report_pdf(document(), max_bytes=CAP)
    reader = PdfReader(io.BytesIO(data))
    root = reader.trailer["/Root"]
    for key in ("/OpenAction", "/AA", "/AcroForm", "/JavaScript", "/EmbeddedFiles", "/URI"):
        assert key not in root
    for page in reader.pages:
        assert "/XObject" not in page.get("/Resources", {})
        assert "/Annots" not in page


def test_a_character_that_could_change_how_a_line_reads_is_printed_as_an_escape() -> None:
    hostile = (
        "safe \u202eevil\u202c nul\x00 bell\x07 zwsp\u200b bom\ufeff cjk \u4e2d\u6587 emoji \U0001f600 arrow \u2192"
    )
    data = build_report_pdf(document(findings=(finding(evidence={"value": hostile}),)), max_bytes=CAP)
    raw = extract(data)
    text = body(data)
    assert 'value: "safe \\u202eevil\\u202c nul\\u0000 bell\\u0007 zwsp\\u200b bom\\ufeff' in text
    assert "cjk \\u4e2d\\u6587 emoji \\U0001f600 arrow \\u2192" in text
    for character in ("\u202e", "\u202c", "\x00", "\x07", "\u200b", "\ufeff", "\u4e2d", "\U0001f600", "\u2192"):
        assert character not in raw


def test_printable_keeps_ordinary_text_and_line_breaks() -> None:
    assert printable("plain ASCII text") == "plain ASCII text"
    kept = "caf\u00e9 \u2014 \u00d7 \u00b7 \u2022 \u201cquoted\u201d"
    assert printable(kept) == kept
    assert printable("one\r\ntwo\rthree\nfour\tfive") == "one\ntwo\nthree\nfour    five"
    assert printable("") == ""
    assert printable("nul\x00end") == "nul\\u0000end"
    assert printable("line\u2028separator\u2029") == "line\\u2028separator\\u2029"


def test_evidence_is_printed_one_leaf_per_line_in_a_stable_order() -> None:
    lines = evidence_lines(
        {
            "url": "https://example.com/",
            "headers": {"present": ["Content-Type", "Server"], "absent": ["Strict-Transport-Security"]},
            "cookies": [{"name": "sid", "secure": False}, {"name": "ga", "secure": True}],
            "empty": {},
            "count": 3,
            "flag": True,
            "nothing": None,
        }
    )
    assert lines == [
        'cookies[0].name: "sid"',
        "cookies[0].secure: false",
        'cookies[1].name: "ga"',
        "cookies[1].secure: true",
        "count: 3",
        "empty: {}",
        "flag: true",
        'headers.absent: ["Strict-Transport-Security"]',
        'headers.present: ["Content-Type", "Server"]',
        "nothing: null",
        'url: "https://example.com/"',
    ]
    # The same evidence always prints the same way, whatever order it was stored in.
    assert evidence_lines({"b": 1, "a": 2}) == evidence_lines({"a": 2, "b": 1})


def test_evidence_of_another_shape_is_still_printed_as_text() -> None:
    assert evidence_lines({}) == ["evidence: {}"]
    assert evidence_lines(None) == ["evidence: null"]
    assert evidence_lines("a string") == ['evidence: "a string"']
    assert evidence_lines([1, "two", None]) == ['evidence: [1, "two", null]']
    assert evidence_lines({"a": []}) == ["a: []"]
    assert evidence_lines({"a": (1, 2)}) == ["a: [1, 2]"]
    assert evidence_lines({"a": [[1, 2], [3]]}) == ["a[0]: [1, 2]", "a[1]: [3]"]
    # Deeper than the builder walks: the value is printed whole, as JSON.
    deep: dict[str, Any] = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": "deep"}}}}}}}}}
    assert evidence_lines(deep) == ['a.b.c.d.e.f.g.h: {"i": "deep"}']
    # A value with a line break stays on one line.
    assert evidence_lines({"header": "one\r\ntwo"}) == ['header: "one\\r\\ntwo"']
    # A value JSON cannot express is printed as text.
    assert evidence_lines({"when": MOMENT}) == ["when: 2026-12-10 14:03:22+00:00"]


def test_a_value_wider_than_a_line_is_broken_by_character() -> None:
    token = "A" * 300
    lines = wrap_text(token, FONT_REGULAR, 9.5, 120.0)
    assert len(lines) > 1
    assert "".join(lines) == token
    for line in lines:
        assert pdfmetrics.stringWidth(line, FONT_REGULAR, 9.5) <= 120.0

    data = build_report_pdf(document(findings=(finding(evidence={"token": token}),)), max_bytes=CAP)
    assert "A" * 40 in extract(data)


def test_wrap_text_handles_paragraphs_blank_lines_and_narrow_widths() -> None:
    assert wrap_text("one two three", FONT_REGULAR, 9.5, 500.0) == ["one two three"]
    assert wrap_text("one\n\ntwo", FONT_REGULAR, 9.5, 500.0) == ["one", "", "two"]
    assert wrap_text("   \n\t", FONT_REGULAR, 9.5, 500.0) == []
    assert wrap_text("", FONT_REGULAR, 9.5, 500.0) == []
    # A width narrower than one character still makes progress.
    assert "".join(wrap_text("abcdef", FONT_REGULAR, 9.5, 1.0)) == "abcdef"
    # Runs of spaces collapse.
    assert wrap_text("one   two", FONT_REGULAR, 9.5, 500.0) == ["one two"]


def test_a_block_is_split_between_lines_and_never_inside_one() -> None:
    block = Text("word " * 200, size=9.0)
    lines = block._lines
    assert len(lines) >= 8

    assert block.split(pdf.CONTENT_WIDTH, block.height + 1) == []  # it fits: nothing to split
    assert block.split(pdf.CONTENT_WIDTH, 1.0) == []  # not even one line fits

    head, tail = block.split(pdf.CONTENT_WIDTH, block._leading * 4 + 0.5)
    assert len(head._lines) == 4
    assert head._lines + tail._lines == lines
    assert tail._leading == head._leading == block._leading

    # A block laid out for another width is laid out again before it is split.
    narrow = Text("word " * 200, size=9.0, width=200.0)
    assert len(narrow._lines) > len(lines)
    parts = narrow.split(pdf.CONTENT_WIDTH, narrow._leading * 5 + 0.5)
    assert len(parts) == 2
    assert len(parts[0]._lines) == 5
    assert all(line in narrow._lines for line in parts[0]._lines)


def test_a_heading_keeps_with_what_follows_it() -> None:
    story = build_story(document())
    headings = [flowable for flowable in story if isinstance(flowable, Text) and flowable.getKeepWithNext()]
    titles = [flowable._text for flowable in headings]
    for number, title in enumerate(SECTION_TITLES, start=1):
        assert f"{number}. {title}" in titles
    assert "HTTP-003 - Strict-Transport-Security header missing" in titles
    assert "Evidence" in titles
    assert "Remediation" in titles


def test_a_finding_longer_than_a_page_is_split_across_pages() -> None:
    long_description = " ".join(f"sentence-{index}" for index in range(4000))
    data = build_report_pdf(document(findings=(finding(description=long_description),)), max_bytes=CAP)
    reader = PdfReader(io.BytesIO(data))
    assert len(reader.pages) >= 4
    text = body(data)
    assert "sentence-0 sentence-1" in text
    assert "sentence-3998 sentence-3999" in text

    unbroken = "X" * 20000
    data = build_report_pdf(document(findings=(finding(description=unbroken),)), max_bytes=CAP)
    assert "X" * 40 in extract(data)


# ------------------------------------------------------------------ size


def test_a_file_above_the_cap_is_refused() -> None:
    with pytest.raises(ReportTooLarge) as info:
        build_report_pdf(document(), max_bytes=1024)
    assert info.value.max_bytes == 1024
    assert info.value.size > 1024
    assert str(info.value.size) in str(info.value)

    with pytest.raises(ValueError, match="max_bytes must be positive"):
        build_report_pdf(document(), max_bytes=0)


def test_a_large_report_stays_under_the_cap_and_can_be_read_back() -> None:
    findings = tuple(
        finding(
            rule_id=f"HTTP-{index:03d}",
            severity=SEVERITIES[index % len(SEVERITIES)],
            evidence={
                "url": f"https://example.com/{index}",
                "header_value": "v" * 400,
                "nested": {"a": list(range(20))},
            },
        )
        for index in range(150)
    )
    data = build_report_pdf(document(findings=findings), max_bytes=CAP)
    assert len(data) < CAP
    reader = PdfReader(io.BytesIO(data))
    assert len(reader.pages) > 10
    text = body(data)
    assert "HTTP-000 - Strict-Transport-Security header missing" in text
    assert "HTTP-149 - Strict-Transport-Security header missing" in text
    assert "This assessment recorded 2 findings; 150 are listed in this report." in text


def test_the_fonts_are_the_bundled_ones_and_are_registered_once() -> None:
    build_report_pdf(document(), max_bytes=CAP)
    registered = pdfmetrics.getRegisteredFontNames()
    for name in (FONT_REGULAR, FONT_BOLD, FONT_ITALIC):
        assert name in registered
    assert pdf._fonts() is pdf._fonts()
    # Every character the builder draws is one the fonts can draw.
    supported = pdf._fonts()
    assert ord("A") in supported and ord("\u00e9") in supported and ord("\u2014") in supported
    assert ord("\u4e2d") not in supported


def test_the_fonts_are_registered_once_per_process() -> None:
    """A later call (a cleared cache, a worker that registers its fonts again) reuses the loaded fonts."""
    first = pdf._fonts()
    pdf._fonts.cache_clear()
    second = pdf._fonts()

    assert second == first
    assert set(pdf._FONT_FILES) <= set(pdfmetrics.getRegisteredFontNames())
    assert pdf._fonts() is second  # cached again
