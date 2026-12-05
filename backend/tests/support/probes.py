"""In-memory stand-ins for the two ownership probes.

The verification service talks to `TxtResolver` and `FileFetcher` only, so the
tests never touch the network: they publish values in these fakes and assert
what was queried.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.modules.assets.probes import FileFetch, TxtLookup


@dataclass
class FakeTxtResolver:
    """Answers with `records` for every name, or with `error`."""

    records: tuple[str, ...] = ()
    error: str | None = None
    calls: list[str] = field(default_factory=list)

    def resolve_txt(self, name: str) -> TxtLookup:
        self.calls.append(name)
        if self.error is not None:
            return TxtLookup((), self.error)
        return TxtLookup(self.records)


@dataclass
class FakeFileFetcher:
    """Answers with `response` for every URL."""

    response: FileFetch = field(default_factory=lambda: FileFetch(status_code=404))
    calls: list[str] = field(default_factory=list)

    def fetch(self, url: str) -> FileFetch:
        self.calls.append(url)
        return self.response

    def serve(self, body: str) -> None:
        self.response = FileFetch(status_code=200, body=body)
