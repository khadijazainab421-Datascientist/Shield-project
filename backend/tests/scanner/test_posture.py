"""The provisional posture score.

The formula is fixed for this phase: 100 minus 25 per critical finding (cap
50), 10 per high (cap 30), 4 per medium (cap 16), and 1 per low (cap 4).
Informational findings do not count. The score is computed from the findings
of one assessment; it is not a risk score.
"""

from __future__ import annotations

import pytest

from app.scanner.posture import DEDUCTIONS, FORMULA, posture_score


def test_no_findings_is_a_hundred() -> None:
    assert posture_score({}) == 100


def test_each_severity_subtracts_its_weight() -> None:
    assert posture_score({"critical": 1}) == 75
    assert posture_score({"high": 1}) == 90
    assert posture_score({"medium": 1}) == 96
    assert posture_score({"low": 1}) == 99


def test_informational_findings_do_not_count() -> None:
    assert posture_score({"info": 500}) == 100


def test_each_severity_has_its_own_cap() -> None:
    assert posture_score({"critical": 2}) == 50
    assert posture_score({"critical": 9}) == 50
    assert posture_score({"high": 3}) == 70
    assert posture_score({"high": 99}) == 70
    assert posture_score({"medium": 4}) == 84
    assert posture_score({"medium": 99}) == 84
    assert posture_score({"low": 4}) == 96
    assert posture_score({"low": 99}) == 96


def test_the_caps_add_up_to_a_floor_of_zero() -> None:
    assert posture_score({"critical": 9, "high": 9, "medium": 9, "low": 9}) == 0
    assert sum(cap for _, cap in DEDUCTIONS.values()) == 100


def test_an_unknown_severity_is_ignored() -> None:
    assert posture_score({"severe": 5, "unknown": 1}) == 100


def test_a_negative_count_is_treated_as_zero() -> None:
    assert posture_score({"critical": -3, "high": -1}) == 100


def test_the_formula_is_published_next_to_the_score() -> None:
    assert "25" in FORMULA and "cap 50" in FORMULA
    assert "informational" in FORMULA
    assert "false positives" in FORMULA


@pytest.mark.parametrize("severity", sorted(DEDUCTIONS))
def test_the_weights_are_the_approved_ones(severity: str) -> None:
    assert DEDUCTIONS[severity] == {"critical": (25, 50), "high": (10, 30), "medium": (4, 16), "low": (1, 4)}[severity]
