"""The audit half of `python -m app.cli retention run` (plan Section 5.3).

The database function does the work: it takes the cutoff from
`retention_policy`, deletes one batch, and writes `audit.retention_purge` in the
same transaction. Only the retention role may execute it, so `session` has to
be connected as that role.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session


def purge_audit_logs(session: Session, *, batch_size: int) -> int:
    """Remove every audit row older than the policy's period; returns how many. Each batch commits."""
    total = 0
    while True:
        removed = int(session.execute(text("SELECT audit_retention_purge(:size)"), {"size": batch_size}).scalar_one())
        session.commit()
        total += removed
        if removed < batch_size:
            return total


__all__ = ["purge_audit_logs"]
