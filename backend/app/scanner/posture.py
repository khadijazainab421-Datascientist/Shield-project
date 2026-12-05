"""The provisional posture score (plan Section 5.3, approved by Q4 = A).

Start at 100. Subtract 25 per critical finding (cap 50), 10 per high (cap 30),
4 per medium (cap 16), and 1 per low (cap 4). Informational findings and
findings marked as false positives do not affect the score. The score is
computed from the findings of one assessment; it is not a risk score.
"""

from __future__ import annotations

from collections.abc import Mapping

DEDUCTIONS: dict[str, tuple[int, int]] = {
    "critical": (25, 50),
    "high": (10, 30),
    "medium": (4, 16),
    "low": (1, 4),
}

FORMULA = (
    "100 − 25 × critical (cap 50) − 10 × high (cap 30) − 4 × medium (cap 16) − 1 × low (cap 4); "
    "informational findings and false positives are excluded"
)


def posture_score(counts: Mapping[str, int]) -> int:
    """Compute the score from severity counts. Unknown severities are ignored."""
    score = 100
    for severity, (per_finding, cap) in DEDUCTIONS.items():
        score -= min(per_finding * max(0, int(counts.get(severity, 0))), cap)
    return max(0, score)
