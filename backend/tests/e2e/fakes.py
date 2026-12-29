"""What the browser suite replaces: the public internet, and nothing else.

A test "publishes" a DNS record or a website file by writing a file below
`E2E_STATE_DIR`, as a user would publish it at their provider. The API reads it
back through the same two interfaces that its real probes implement, so the
challenge, the comparison, and the attempt limits are the application's own.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from app.modules.assets.probes import FileFetch, TxtLookup

# Hostnames the assessment worker can reach; each is served by a local fixture.
WEAK_HOST = "weak.example.com"
HARDENED_HOST = "hardened.example.com"


def state_dir() -> Path:
    return Path(os.environ["E2E_STATE_DIR"]).resolve()


def _published(kind: str, name: str) -> str | None:
    if "/" in name or name.startswith("."):
        return None
    path = state_dir() / kind / name
    return path.read_text(encoding="utf-8") if path.is_file() else None


class PublishedTxtResolver:
    def resolve_txt(self, name: str) -> TxtLookup:
        value = _published("dns", name)
        return TxtLookup((), "not_found") if value is None else TxtLookup(tuple(value.splitlines()))


class PublishedFileFetcher:
    def fetch(self, url: str) -> FileFetch:
        body = _published("files", urlsplit(url).hostname or "")
        return FileFetch(status_code=404) if body is None else FileFetch(status_code=200, body=body)
