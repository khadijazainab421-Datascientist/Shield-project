"""Private storage for generated report files (WP9, plan Section 5.3, "Report storage").

The application depends on the `ReportStorage` interface, never on a filesystem
or a cloud SDK. `LocalReportStorage` keeps the files in `REPORT_STORAGE_DIR`,
outside any web root; the same implementation serves development and, on a
private volume, production.

A key is `{organization_id}/{report_id}.pdf`, built from UUIDs only and never
from user input. The storage validates every key it is given, so no key can
name a path outside the root, whatever a caller passes. A file is written under
a temporary name and renamed, with mode `0600` inside a `0700` directory, so a
reader never sees a partial file and no other user can read one.

Nothing here is served over HTTP. The API reads a file only after the report
row has been found for the caller's organization, and the key it reads comes
from that row.
"""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
import uuid
from pathlib import Path
from typing import Protocol

from app.core.config import Settings

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_KEY_PATTERN = re.compile(rf"{_UUID}/{_UUID}\.pdf")

DIRECTORY_MODE = 0o700
FILE_MODE = 0o600

_INVALID_KEY = "A report key must be two canonical UUIDs and a .pdf suffix."


class InvalidReportKey(ValueError):
    """The key is not `{organization_id}/{report_id}.pdf` with two canonical UUIDs."""


def report_key(organization_id: uuid.UUID | str, report_id: uuid.UUID | str) -> str:
    """The storage key of one report. Both parts are rendered as canonical UUIDs."""
    return f"{uuid.UUID(str(organization_id))}/{uuid.UUID(str(report_id))}.pdf"


class ReportStorage(Protocol):
    """What the application needs from report storage (plan Section 5.3)."""

    def put(self, key: str, data: bytes) -> None:
        """Store `data` under `key`, replacing an earlier file atomically."""

    def get(self, key: str) -> bytes:
        """The stored file. Raises `FileNotFoundError` when there is none."""

    def delete(self, key: str) -> bool:
        """Remove the stored file. True when a file was removed, False when there was none."""

    def exists(self, key: str) -> bool:
        """Whether a file is stored under `key`."""


class LocalReportStorage:
    """Report files in a directory of the local filesystem."""

    def __init__(self, root: Path | str) -> None:
        self._root = Path(root)

    @property
    def root(self) -> Path:
        return self._root

    def _path(self, key: str) -> Path:
        if not isinstance(key, str) or _KEY_PATTERN.fullmatch(key) is None:
            raise InvalidReportKey(_INVALID_KEY)
        path = self._root / key
        # The pattern already excludes separators, `..`, and absolute paths. This
        # is the second line: a symlinked directory inside the root must not lead
        # anywhere else either.
        if not path.resolve().is_relative_to(self._root.resolve()):
            raise InvalidReportKey(_INVALID_KEY)
        return path

    def _directory(self, path: Path) -> Path:
        """The organization directory of `path`, created with mode `0700` when it is missing."""
        directory = path.parent
        if not self._root.exists():
            self._root.mkdir(mode=DIRECTORY_MODE, parents=True, exist_ok=True)
        directory.mkdir(mode=DIRECTORY_MODE, exist_ok=True)
        # `mkdir` leaves an existing directory as it is. The organization
        # directory belongs to this storage, so its mode is enforced every time.
        directory.chmod(DIRECTORY_MODE)
        return directory

    def _temporary_file(self, path: Path) -> tuple[int, str]:
        """An open descriptor and the name of a new temporary file next to `path`.

        `mkstemp` creates the file with mode `0600` and a name no other process
        can guess or reuse.
        """
        for attempt in (1, 2):
            directory = self._directory(path)
            try:
                descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".report-", suffix=".tmp")
            except FileNotFoundError:
                # A concurrent `delete` removed the empty directory between the
                # check in `_directory` and this call. Once is enough to recover.
                if attempt == 2:
                    raise
                continue
            return descriptor, temporary
        raise AssertionError("unreachable")  # pragma: no cover - the loop always returns or raises

    def put(self, key: str, data: bytes) -> None:
        path = self._path(key)
        descriptor, temporary = self._temporary_file(path)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, FILE_MODE)
            os.replace(temporary, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise

    def get(self, key: str) -> bytes:
        path = self._path(key)
        try:
            return path.read_bytes()
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError) as exc:
            raise FileNotFoundError(key) from exc

    def delete(self, key: str) -> bool:
        path = self._path(key)
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        # Remove the organization's directory once its last file is gone. It is
        # left alone when it still holds a file or a temporary file of a `put`
        # that is running at this moment.
        with contextlib.suppress(OSError):
            path.parent.rmdir()
        return True

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()


def build_report_storage(settings: Settings) -> ReportStorage:
    """The storage the application runs with."""
    return LocalReportStorage(settings.REPORT_STORAGE_DIR)


__all__ = [
    "DIRECTORY_MODE",
    "FILE_MODE",
    "InvalidReportKey",
    "LocalReportStorage",
    "ReportStorage",
    "build_report_storage",
    "report_key",
]
