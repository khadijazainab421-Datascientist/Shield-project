"""Per-host DNS budget.

The guarded client resolves addresses through the assessment's cached
resolver. The DNS checks read records through this wrapper, which counts every
query for one hostname and refuses to exceed the assessment's budget instead of
letting a check loop.
"""

from __future__ import annotations

from app.scanner.egress.resolver import Resolver
from app.scanner.errors import ResolutionError


class BudgetedResolver:
    """Counts record lookups for one hostname and enforces the query limit."""

    def __init__(self, inner: Resolver, limit: int) -> None:
        self._inner = inner
        self._limit = max(0, limit)
        self._used = 0

    @property
    def query_count(self) -> int:
        return self._used

    @property
    def remaining(self) -> int:
        return max(0, self._limit - self._used)

    def addresses(self, hostname: str, timeout: float) -> list[str]:
        self._spend(f"A/AAAA {hostname}")
        return self._inner.addresses(hostname, timeout)

    def records(self, name: str, rtype: str, timeout: float) -> list[str]:
        self._spend(f"{rtype} {name}")
        return self._inner.records(name, rtype, timeout)

    def _spend(self, what: str) -> None:
        if self._used >= self._limit:
            raise ResolutionError("budget_exhausted", f"the DNS query budget is exhausted before {what}")
        self._used += 1
