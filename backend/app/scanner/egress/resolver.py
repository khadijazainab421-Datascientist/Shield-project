"""DNS resolution behind one interface.

The guarded client and the DNS checks use a `Resolver`, so tests can inject a
fake with recorded answers and never touch the network (plan Section 5.8).
"""

from __future__ import annotations

from typing import Protocol

import dns.exception
import dns.resolver

from app.scanner.errors import ResolutionError


class Resolver(Protocol):
    @property
    def query_count(self) -> int: ...

    def addresses(self, hostname: str, timeout: float) -> list[str]:
        """Every A and AAAA address of the hostname.

        Raises ResolutionError with reason nxdomain, no_answer, timeout, or
        resolver_error. A partial answer is never returned.
        """

    def records(self, name: str, rtype: str, timeout: float) -> list[str]:
        """Records of `rtype` as strings; an empty list when the name or type does not exist.

        TXT values split into several strings are joined, as a resolver must.
        Raises ResolutionError on timeout or resolver failure.
        """


class DnsResolver:
    """dnspython-backed resolver using the system configuration."""

    def __init__(self) -> None:
        self._count = 0

    @property
    def query_count(self) -> int:
        return self._count

    def _resolver(self, timeout: float) -> dns.resolver.Resolver:
        try:
            resolver = dns.resolver.Resolver()
        except dns.resolver.NoResolverConfiguration as exc:
            raise ResolutionError("resolver_error", "no DNS resolver is configured") from exc
        resolver.timeout = timeout
        resolver.lifetime = timeout
        return resolver

    def addresses(self, hostname: str, timeout: float) -> list[str]:
        resolver = self._resolver(timeout)
        found: list[str] = []
        for rtype in ("A", "AAAA"):
            self._count += 1
            try:
                answer = resolver.resolve(hostname, rtype, lifetime=timeout, raise_on_no_answer=False)
            except dns.resolver.NXDOMAIN as exc:
                raise ResolutionError("nxdomain", hostname) from exc
            except dns.exception.Timeout as exc:
                raise ResolutionError("timeout", hostname) from exc
            except dns.exception.DNSException as exc:
                raise ResolutionError("resolver_error", str(exc)) from exc
            for record in answer.rrset or []:
                found.append(str(record.address))
        if not found:
            raise ResolutionError("no_answer", hostname)
        return found

    def records(self, name: str, rtype: str, timeout: float) -> list[str]:
        resolver = self._resolver(timeout)
        self._count += 1
        try:
            answer = resolver.resolve(name, rtype, lifetime=timeout, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.Timeout as exc:
            raise ResolutionError("timeout", f"{rtype} {name}") from exc
        except dns.exception.DNSException as exc:
            raise ResolutionError("resolver_error", str(exc)) from exc
        rrset = answer.rrset
        if rrset is None:
            return []
        if rtype == "SOA":
            # The owner name of an SOA record is the zone apex. It is carried by
            # the answer's record set; the record data itself has no name.
            return [str(rrset.name).rstrip(".").lower()] * len(rrset)
        return [_record_to_string(record, rtype) for record in rrset]


def _record_to_string(record: object, rtype: str) -> str:
    if rtype == "TXT":
        strings = getattr(record, "strings", ())
        return "".join(part.decode("utf-8", "replace") if isinstance(part, bytes) else str(part) for part in strings)
    if rtype == "CAA":
        tag = getattr(record, "tag", b"")
        value = getattr(record, "value", b"")
        tag_text = tag.decode("ascii", "replace") if isinstance(tag, bytes) else str(tag)
        value_text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
        return f'{int(getattr(record, "flags", 0))} {tag_text} "{value_text}"'
    if rtype == "DNSKEY":
        return (
            f"flags={int(getattr(record, 'flags', 0))} "
            f"protocol={int(getattr(record, 'protocol', 0))} "
            f"algorithm={int(getattr(record, 'algorithm', 0))}"
        )
    return str(record)


class CachedResolver:
    """Caches address lookups for the lifetime of one assessment.

    Address lookups are repeated for every fetch of the same hostname; caching
    keeps the number of DNS queries fixed and makes the validated set of
    addresses the one the connection uses.
    """

    def __init__(self, inner: Resolver) -> None:
        self._inner = inner
        self._addresses: dict[str, list[str]] = {}

    @property
    def query_count(self) -> int:
        return self._inner.query_count

    def addresses(self, hostname: str, timeout: float) -> list[str]:
        cached = self._addresses.get(hostname)
        if cached is None:
            cached = self._inner.addresses(hostname, timeout)
            self._addresses[hostname] = cached
        return list(cached)

    def records(self, name: str, rtype: str, timeout: float) -> list[str]:
        return self._inner.records(name, rtype, timeout)
