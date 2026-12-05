"""The DNS group: mail and zone records for the asset's zone.

Rules: DNS-001 to DNS-007.

SPF and DMARC are read at the zone apex only, as decided for this phase: the
zone is found by walking SOA records upward from the hostname, at most
`MAX_ZONE_WALK` queries, and never above a single-label name. CAA is read at
the hostname and its parents up to the apex, which is how a certificate
authority looks it up (RFC 8659). DNSSEC is read at the apex.

No name outside the asset's own zone is queried, and no record is fetched over
HTTP: a CAA issuer URL is never followed.
"""

from __future__ import annotations

import re

from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.errors import ResolutionError
from app.scanner.redact import truncate

RULES = ("DNS-001", "DNS-002", "DNS-003", "DNS-004", "DNS-005", "DNS-006", "DNS-007")

MAX_ZONE_WALK = 6
MAX_CAA_QUERIES = 4
_ALL_MECHANISM = re.compile(r"^[+\-~?]?all$", re.IGNORECASE)
_DMARC_POLICIES = frozenset({"quarantine", "reject"})


def run(ctx: CheckContext) -> GroupResult:
    result = GroupResult()
    apex, problem = _zone_apex(ctx)
    if apex is None:
        result.add_not_assessed(ctx.host, "dns", problem or "zone_apex_not_found", RULES)
        return result
    _spf(ctx, result, apex)
    _dmarc(ctx, result, apex)
    _caa(ctx, result, apex)
    _dnssec(ctx, result, apex)
    return result


def _records(ctx: CheckContext, name: str, rtype: str) -> tuple[list[str], str | None]:
    try:
        return ctx.resolver.records(name, rtype, ctx.budgets.dns_timeout), None
    except ResolutionError as exc:
        return [], exc.reason


def _zone_apex(ctx: CheckContext) -> tuple[str | None, str | None]:
    """The zone apex of the hostname, found through SOA records."""
    labels = ctx.host.split(".")
    for index in range(0, min(len(labels) - 1, MAX_ZONE_WALK)):
        name = ".".join(labels[index:])
        records, error = _records(ctx, name, "SOA")
        if error:
            return None, f"soa_lookup_{error}"
        if records:
            apex = records[0].strip().rstrip(".").lower()
            if apex and (ctx.host == apex or ctx.host.endswith(f".{apex}")):
                return apex, None
            return None, "zone_apex_not_found"
    return None, "zone_apex_not_found"


def _spf(ctx: CheckContext, result: GroupResult, apex: str) -> None:
    txt, error = _records(ctx, apex, "TXT")
    if error:
        result.add_not_assessed(ctx.host, "dns", f"spf_lookup_{error}", ("DNS-001", "DNS-002", "DNS-003"))
        return
    spf = [record for record in txt if record.strip().lower().startswith("v=spf1")]
    if not spf:
        result.add_finding(
            "DNS-001", ctx.host, "", {"queried": apex, "scope": "zone_apex", "txt_records_seen": len(txt)}
        )
        return
    if len(spf) > 1:
        result.add_observation(ctx.host, "spf_multiple_records", {"queried": apex, "count": len(spf)})
        result.add_not_assessed(ctx.host, "dns", "spf_multiple_records", ("DNS-002", "DNS-003"))
        return
    record = spf[0].strip()
    mechanisms = [token for token in record.split()[1:] if _ALL_MECHANISM.match(token)]
    redirect = any(token.lower().startswith("redirect=") for token in record.split()[1:])
    evidence: dict[str, object] = {"queried": apex, "scope": "zone_apex", "record": truncate(record, 500)}
    if not mechanisms:
        if redirect:
            # The policy is defined by another name that this assessment does not query.
            result.add_not_assessed(ctx.host, "dns", "spf_redirect_not_followed", ("DNS-002", "DNS-003"))
            return
        result.add_finding("DNS-002", ctx.host, "", {**evidence, "reason": "no_all_mechanism"})
        return
    last = mechanisms[-1]
    qualifier = last[0] if last[0] in "+-~?" else "+"
    if qualifier in "+?":
        result.add_finding("DNS-002", ctx.host, "", {**evidence, "all": last})
    elif qualifier == "~":
        result.add_finding("DNS-003", ctx.host, "", {**evidence, "all": last})


def _dmarc(ctx: CheckContext, result: GroupResult, apex: str) -> None:
    name = f"_dmarc.{apex}"
    txt, error = _records(ctx, name, "TXT")
    if error:
        result.add_not_assessed(ctx.host, "dns", f"dmarc_lookup_{error}", ("DNS-004", "DNS-005"))
        return
    dmarc = [record for record in txt if record.strip().lower().startswith("v=dmarc1")]
    if not dmarc:
        result.add_finding(
            "DNS-004", ctx.host, "", {"queried": name, "scope": "zone_apex", "txt_records_seen": len(txt)}
        )
        return
    if len(dmarc) > 1:
        result.add_observation(ctx.host, "dmarc_multiple_records", {"queried": name, "count": len(dmarc)})
        result.add_not_assessed(ctx.host, "dns", "dmarc_multiple_records", ("DNS-005",))
        return
    record = dmarc[0].strip()
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, _, value = part.partition("=")
        key = key.strip().lower()
        if key and key not in tags:
            tags[key] = value.strip()
    policy = tags.get("p", "").lower()
    evidence: dict[str, object] = {"queried": name, "scope": "zone_apex", "record": truncate(record, 500)}
    if policy == "none":
        result.add_finding("DNS-005", ctx.host, "", {**evidence, "policy": "none"})
    elif policy not in _DMARC_POLICIES:
        result.add_not_assessed(ctx.host, "dns", "dmarc_policy_missing_or_invalid", ("DNS-005",))


def _caa_names(host: str, apex: str) -> list[str]:
    labels = host.split(".")
    start = max(0, len(labels) - len(apex.split(".")))
    names = [".".join(labels[index:]) for index in range(0, start + 1)]
    if len(names) > MAX_CAA_QUERIES:
        names = [*names[: MAX_CAA_QUERIES - 1], apex]
    return names


def _caa(ctx: CheckContext, result: GroupResult, apex: str) -> None:
    names = _caa_names(ctx.host, apex)
    for name in names:
        records, error = _records(ctx, name, "CAA")
        if error:
            result.add_not_assessed(ctx.host, "dns", f"caa_lookup_{error}", ("DNS-006",))
            return
        if records:
            return
    result.add_finding("DNS-006", ctx.host, "", {"queried": names, "records_seen": 0})


def _dnssec(ctx: CheckContext, result: GroupResult, apex: str) -> None:
    records, error = _records(ctx, apex, "DNSKEY")
    if error:
        result.add_not_assessed(ctx.host, "dns", f"dnskey_lookup_{error}", ("DNS-007",))
        return
    if not records:
        result.add_finding("DNS-007", ctx.host, "", {"queried": apex, "records_seen": 0})
