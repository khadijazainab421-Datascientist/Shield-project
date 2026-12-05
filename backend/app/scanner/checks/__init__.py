"""The check groups and their fixed order.

Each group is a module with `RULES` (the rule ids it can emit) and
`run(ctx)`. The order is the job order the worker persists: https, tls,
headers, cookies, content, metadata, dns.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from app.scanner.checks import content, cookies, dns, headers, https, metadata, tls
from app.scanner.checks.base import CheckContext, GroupResult

__all__ = ["CHECKS", "GROUP_ORDER", "CheckContext", "CheckGroup", "GroupResult"]


@dataclass(frozen=True)
class CheckGroup:
    name: str
    rules: tuple[str, ...]
    run: Callable[[CheckContext], GroupResult]


CHECKS: dict[str, CheckGroup] = {
    group.name: group
    for group in (
        CheckGroup("https", https.RULES, https.run),
        CheckGroup("tls", tls.RULES, tls.run),
        CheckGroup("headers", headers.RULES, headers.run),
        CheckGroup("cookies", cookies.RULES, cookies.run),
        CheckGroup("content", content.RULES, content.run),
        CheckGroup("metadata", metadata.RULES, metadata.run),
        CheckGroup("dns", dns.RULES, dns.run),
    )
}

GROUP_ORDER: tuple[str, ...] = tuple(CHECKS)
