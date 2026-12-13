"""Private report storage: keys, permissions, atomic writes, and deletion (WP9, plan Section 5.3).

The properties under test:

* a key is `{organization_id}/{report_id}.pdf`, built from two canonical UUIDs,
  and no other key is accepted, whatever a caller passes;
* a stored file is readable by its owner process only (`0600` inside a `0700`
  directory), is written under a temporary name and renamed, and never leaves
  a partial file behind;
* the directory is outside every web root and is not tracked by Git;
* a file is deleted with its row: the organization purge and the deletion of
  an asset both remove the files before the rows.
"""

from __future__ import annotations

import hashlib
import os
import stat
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import BACKEND_ROOT, PROJECT_ROOT, Settings
from app.db.session import session_scope
from app.modules.assets.models import Asset
from app.modules.audit.models import AuditLog
from app.modules.organizations import purge
from app.modules.organizations.models import Organization
from app.modules.reports import storage as storage_module
from app.modules.reports.deletion import DeletedReports, delete_reports_for_asset
from app.modules.reports.dependencies import get_report_storage
from app.modules.reports.models import Report
from app.modules.reports.storage import (
    DIRECTORY_MODE,
    FILE_MODE,
    InvalidReportKey,
    LocalReportStorage,
    build_report_storage,
    report_key,
)
from app.modules.scans.models import Scan
from tests.reports.conftest import (
    REPORTS_URL,
    add_asset,
    add_ready_report,
    add_report,
    add_scan,
    age_report,
    arrange_organization,
    arrange_rows,
    download_url,
    report_audit_actions,
    report_url,
    stored_summary,
)
from tests.support.assets import asset_url, csrf
from tests.support.factories import now
from tests.support.http import login

# Hex letters in both ids, so that an upper-case spelling is a different string.
ORGANIZATION = uuid.UUID("11111111-1111-4111-8111-11111111111a")
REPORT = uuid.UUID("22222222-2222-4222-8222-22222222222b")
KEY = f"{ORGANIZATION}/{REPORT}.pdf"
DATA = b"%PDF-1.7\n% stored\n%%EOF\n"


def _modes(storage: LocalReportStorage, key: str) -> tuple[int, int]:
    path = storage.root / key
    return stat.S_IMODE(path.stat().st_mode), stat.S_IMODE(path.parent.stat().st_mode)


# ------------------------------------------------------------------ keys


def test_a_key_is_two_canonical_uuids_and_a_pdf_suffix() -> None:
    assert report_key(ORGANIZATION, REPORT) == KEY
    # An id in another notation is rendered canonically, so one report has one key.
    assert report_key(str(ORGANIZATION).upper(), str(REPORT).upper()) == KEY
    assert report_key(str(ORGANIZATION), REPORT) == KEY
    for invalid in ("not-a-uuid", "", "../x", f"{ORGANIZATION}/{REPORT}.pdf"):
        with pytest.raises(ValueError):
            report_key(invalid, REPORT)


@pytest.mark.parametrize(
    "key",
    [
        "",
        "/etc/passwd",
        "../escape.pdf",
        f"../{ORGANIZATION}/{REPORT}.pdf",
        f"{ORGANIZATION}/../../{REPORT}.pdf",
        f"{ORGANIZATION}\\{REPORT}.pdf",
        f"{ORGANIZATION}/{REPORT}.PDF",
        f"{ORGANIZATION}/{REPORT}.pdf/",
        f"{ORGANIZATION}/{REPORT}.pdf ",
        f" {ORGANIZATION}/{REPORT}.pdf",
        f"{ORGANIZATION}/{REPORT}.pdf\n../../x",
        f"{ORGANIZATION}/{REPORT}.pdf\x00",
        f"{ORGANIZATION}/{REPORT}",
        f"{ORGANIZATION}/{REPORT}.pdf.bak",
        f"{ORGANIZATION}/{REPORT}/{REPORT}.pdf",
        f"{ORGANIZATION}/{REPORT}extra.pdf",
        f"{str(ORGANIZATION).upper()}/{REPORT}.pdf",
        "reports/00000000-0000-4000-8000-000000000000.pdf",
        "00000000-0000-4000-8000-000000000000/00000000-0000-4000-8000-000000000000.pdf/../x.pdf",
        "café/22222222-2222-4222-8222-22222222222b.pdf",
        f"{ORGANIZATION}/{{22222222-2222-4222-8222-22222222222b}}.pdf",
    ],
)
def test_no_key_outside_the_pattern_is_accepted(tmp_path: Path, key: str) -> None:
    storage = LocalReportStorage(tmp_path)
    with pytest.raises(InvalidReportKey):
        storage.put(key, DATA)
    with pytest.raises(InvalidReportKey):
        storage.get(key)
    with pytest.raises(InvalidReportKey):
        storage.delete(key)
    with pytest.raises(InvalidReportKey):
        storage.exists(key)
    # Nothing was created anywhere under the root.
    assert not tmp_path.exists() or list(tmp_path.rglob("*")) == []


def test_a_key_that_is_not_a_string_is_refused(tmp_path: Path) -> None:
    storage = LocalReportStorage(tmp_path)
    with pytest.raises(InvalidReportKey):
        storage.get(Path(KEY))  # type: ignore[arg-type]  # a path is not a key
    with pytest.raises(InvalidReportKey):
        storage.exists(123)  # type: ignore[arg-type]


def test_a_symlinked_directory_cannot_lead_out_of_the_root(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / str(ORGANIZATION)).symlink_to(outside, target_is_directory=True)
    storage = LocalReportStorage(root)

    with pytest.raises(InvalidReportKey):
        storage.put(KEY, DATA)
    with pytest.raises(InvalidReportKey):
        storage.exists(KEY)
    assert list(outside.iterdir()) == []


# ------------------------------------------------------------------ the file


def test_a_stored_file_is_private_and_round_trips(tmp_path: Path) -> None:
    storage = LocalReportStorage(tmp_path / "reports")
    assert storage.exists(KEY) is False

    storage.put(KEY, DATA)

    assert storage.get(KEY) == DATA
    assert storage.exists(KEY) is True
    file_mode, directory_mode = _modes(storage, KEY)
    assert file_mode == FILE_MODE == 0o600
    assert directory_mode == DIRECTORY_MODE == 0o700
    assert stat.S_IMODE(storage.root.stat().st_mode) == 0o700
    # The organization directory and the file are the only entries: no temporary file is left.
    assert [path.name for path in storage.root.iterdir()] == [str(ORGANIZATION)]
    assert [path.name for path in (storage.root / str(ORGANIZATION)).iterdir()] == [f"{REPORT}.pdf"]


def test_an_existing_directory_is_turned_private_again(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    (root / str(ORGANIZATION)).mkdir(parents=True)
    os.chmod(root / str(ORGANIZATION), 0o755)
    storage = LocalReportStorage(root)

    storage.put(KEY, DATA)

    assert _modes(storage, KEY) == (0o600, 0o700)


def test_a_second_put_replaces_the_file_atomically(tmp_path: Path) -> None:
    storage = LocalReportStorage(tmp_path)
    storage.put(KEY, DATA)
    first = (storage.root / KEY).stat().st_ino

    storage.put(KEY, b"%PDF-1.7\n% the second file\n%%EOF\n")

    assert storage.get(KEY) == b"%PDF-1.7\n% the second file\n%%EOF\n"
    assert (storage.root / KEY).stat().st_ino != first  # renamed into place, not written in place
    assert [path.name for path in (storage.root / str(ORGANIZATION)).iterdir()] == [f"{REPORT}.pdf"]


def test_a_failed_write_leaves_the_earlier_file_and_no_temporary_file(tmp_path: Path, monkeypatch: Any) -> None:
    storage = LocalReportStorage(tmp_path)
    storage.put(KEY, DATA)

    def failing_replace(source: Any, target: Any) -> None:
        raise OSError("the rename was refused")

    monkeypatch.setattr(storage_module.os, "replace", failing_replace)
    with pytest.raises(OSError, match="the rename was refused"):
        storage.put(KEY, b"a partial file")

    monkeypatch.undo()
    assert storage.get(KEY) == DATA
    assert [path.name for path in (storage.root / str(ORGANIZATION)).iterdir()] == [f"{REPORT}.pdf"]


def test_a_put_survives_a_directory_that_disappears_underneath_it(tmp_path: Path, monkeypatch: Any) -> None:
    storage = LocalReportStorage(tmp_path)
    real_mkstemp = storage_module.tempfile.mkstemp
    calls: list[int] = []

    def flaky_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        calls.append(1)
        if len(calls) == 1:
            raise FileNotFoundError("the directory was removed")
        return real_mkstemp(*args, **kwargs)

    monkeypatch.setattr(storage_module.tempfile, "mkstemp", flaky_mkstemp)
    storage.put(KEY, DATA)
    assert len(calls) == 2
    assert storage.get(KEY) == DATA


def test_a_put_fails_when_no_temporary_file_can_be_created(tmp_path: Path, monkeypatch: Any) -> None:
    storage = LocalReportStorage(tmp_path)

    def failing_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        raise FileNotFoundError("the directory was removed")

    monkeypatch.setattr(storage_module.tempfile, "mkstemp", failing_mkstemp)
    with pytest.raises(FileNotFoundError):
        storage.put(KEY, DATA)
    monkeypatch.undo()
    assert storage.exists(KEY) is False


# ------------------------------------------------------------------ reading and deleting


def test_get_and_delete_of_a_missing_file(tmp_path: Path) -> None:
    storage = LocalReportStorage(tmp_path)
    with pytest.raises(FileNotFoundError):
        storage.get(KEY)
    assert storage.delete(KEY) is False
    assert storage.exists(KEY) is False


def test_get_refuses_a_directory_that_was_put_in_the_files_place(tmp_path: Path) -> None:
    storage = LocalReportStorage(tmp_path)
    (storage.root / str(ORGANIZATION) / f"{REPORT}.pdf").mkdir(parents=True)
    with pytest.raises(FileNotFoundError):
        storage.get(KEY)
    assert storage.exists(KEY) is False


def test_delete_removes_the_file_and_the_empty_organization_directory(tmp_path: Path) -> None:
    storage = LocalReportStorage(tmp_path)
    other = report_key(ORGANIZATION, uuid.UUID("33333333-3333-4333-8333-33333333333c"))
    storage.put(KEY, DATA)
    storage.put(other, DATA)

    assert storage.delete(KEY) is True
    assert storage.exists(KEY) is False
    # Another file of the organization is still stored.
    assert (storage.root / str(ORGANIZATION)).is_dir()
    assert storage.get(other) == DATA

    assert storage.delete(other) is True
    assert not (storage.root / str(ORGANIZATION)).exists()
    assert storage.root.is_dir()  # the root itself stays


def test_delete_keeps_a_directory_that_holds_a_temporary_file(tmp_path: Path) -> None:
    storage = LocalReportStorage(tmp_path)
    storage.put(KEY, DATA)
    (storage.root / str(ORGANIZATION) / ".report-in-flight.tmp").write_bytes(b"partial")

    assert storage.delete(KEY) is True
    assert (storage.root / str(ORGANIZATION)).is_dir()


# ------------------------------------------------------------------ where the files live


def test_the_configured_directory_is_outside_every_web_root_and_is_not_tracked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The default, whatever the test session exported for the other suites.
    monkeypatch.delenv("REPORT_STORAGE_DIR", raising=False)
    settings = Settings(_env_file=None, APP_ENV="development", DATABASE_URL="postgresql+psycopg://x@/x")
    directory = settings.REPORT_STORAGE_DIR
    assert directory == BACKEND_ROOT / "var" / "reports"
    for web_root in (PROJECT_ROOT / "frontend", BACKEND_ROOT / "app", PROJECT_ROOT / ".next"):
        assert not directory.is_relative_to(web_root)
    # No API route serves the directory: every route of the application is under `/api/v1` or is a health check.
    ignored = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "backend/var/" in ignored


def test_the_built_storage_is_the_local_one_in_the_configured_directory() -> None:
    settings = Settings(_env_file=None, APP_ENV="development", DATABASE_URL="postgresql+psycopg://x@/x")
    storage = build_report_storage(settings)
    assert isinstance(storage, LocalReportStorage)
    assert storage.root == settings.REPORT_STORAGE_DIR


# ------------------------------------------------------------------ deletion with the row


def _arrange_reports(
    admin_session: Session, storage: LocalReportStorage, client: TestClient
) -> tuple[Any, Asset, Scan, list[Report]]:
    """An organization with one asset, one assessment, and three reports: two with a file, one without."""
    arranged = arrange_organization(client, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    reports = [
        add_ready_report(admin_session, storage, arranged.organization, scan, data=b"%PDF-1.7\n% one\n%%EOF\n"),
        add_ready_report(admin_session, storage, arranged.organization, scan, data=b"%PDF-1.7\n% two\n%%EOF\n"),
        add_report(admin_session, arranged.organization, scan, status="failed"),  # never had a file
    ]
    return arranged, asset, scan, reports


def _report_count(admin_session: Session, *, asset_id: object | None = None) -> int:
    statement = select(func.count()).select_from(Report)
    if asset_id is not None:
        statement = statement.where(Report.asset_id == asset_id)
    return int(admin_session.scalar(statement) or 0)


def _asset_deleted_audit(admin_session: Session, asset_id: object) -> AuditLog | None:
    admin_session.expire_all()
    return admin_session.scalar(
        select(AuditLog).where(AuditLog.action == "asset.deleted", AuditLog.resource_id == asset_id)
    )


@pytest.mark.integration
def test_the_purge_removes_report_files_before_the_rows(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged, _asset, _scan, reports = _arrange_reports(admin_session, storage, reports_api)
    keys = [report.storage_key for report in reports[:2]]
    assert all(storage.exists(str(key)) for key in keys)
    organization = admin_session.get(Organization, arranged.organization.id)
    assert organization is not None
    organization.deletion_requested_at = now()
    admin_session.commit()

    with session_scope() as session:  # the application role, with row-level security
        result = purge.purge_organization(session, arranged.organization.id, batch_size=1, storage=storage)

    assert result is not None
    assert result.deleted["reports"] == 3
    for key in keys:
        assert storage.exists(str(key)) is False
    assert not (storage.root / str(arranged.organization.id)).exists()
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Report)) == 0


@pytest.mark.integration
def test_the_purge_stops_when_a_report_file_cannot_be_removed(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged, _asset, _scan, reports = _arrange_reports(admin_session, storage, reports_api)
    organization = admin_session.get(Organization, arranged.organization.id)
    assert organization is not None
    organization.deletion_requested_at = now()
    admin_session.commit()

    class RefusingStorage:
        def put(self, key: str, data: bytes) -> None:  # pragma: no cover - the purge only deletes
            raise AssertionError("the purge must not write")

        def get(self, key: str) -> bytes:  # pragma: no cover - the purge only deletes
            raise AssertionError("the purge must not read")

        def delete(self, key: str) -> bool:
            raise OSError("the file is locked")

        def exists(self, key: str) -> bool:  # pragma: no cover - the purge only deletes
            return True

    with pytest.raises(OSError, match="the file is locked"), session_scope() as session:
        purge.purge_organization(session, arranged.organization.id, storage=RefusingStorage())

    # Nothing was deleted: the rows and the files are still there, and the next run continues.
    admin_session.expire_all()
    assert admin_session.scalar(select(func.count()).select_from(Report)) == 3
    assert all(storage.exists(str(report.storage_key)) for report in reports[:2])
    with session_scope() as session:
        result = purge.purge_organization(session, arranged.organization.id, storage=storage)
    assert result is not None and result.deleted["reports"] == 3


# ------------------------------------------------------------------ deletion with the asset


@pytest.mark.integration
def test_deleting_an_asset_removes_its_report_rows_and_their_files(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged, asset, scan, reports = _arrange_reports(admin_session, storage, reports_api)
    asset_id = asset.id
    keys = [str(report.storage_key) for report in reports[:2]]
    # One report requested through the API, so that it has an audit row of its own.
    requested = reports_api.post(REPORTS_URL, json={"scan_id": str(scan.id)}, headers=csrf(reports_api))
    assert requested.status_code == 202, requested.text
    requested_id = requested.json()["id"]
    # A report whose file is already gone, and one a worker has claimed but not written yet.
    missing = add_report(admin_session, arranged.organization, scan, status="missing")
    missing.storage_key = report_key(arranged.organization.id, missing.id)
    missing.error = "file_missing"
    generating = add_report(admin_session, arranged.organization, scan, status="generating")
    generating.storage_key = report_key(arranged.organization.id, generating.id)
    admin_session.commit()

    response = reports_api.delete(asset_url(asset_id), headers=csrf(reports_api))

    assert response.status_code == 200, response.text
    assert response.json() == {"message": "The asset was deleted."}
    assert reports_api.get(REPORTS_URL).json()["total"] == 0
    assert reports_api.get(download_url(requested_id)).status_code == 404

    admin_session.expire_all()
    assert _report_count(admin_session, asset_id=asset_id) == 0
    for key in keys:
        assert storage.exists(key) is False
    assert not (storage.root / str(arranged.organization.id)).exists()  # the last file of the organization is gone
    # The asset itself is only soft deleted: its row and its assessment stay.
    row = admin_session.get(Asset, asset_id)
    assert row is not None and row.deleted_at is not None
    assert admin_session.get(Scan, scan.id) is not None

    audit = _asset_deleted_audit(admin_session, asset_id)
    assert audit is not None
    assert audit.meta == {
        "hostname": "example.com",
        "scheme": "https",
        "challenges_cancelled": 0,
        "reports_deleted": 6,
        "report_files_deleted": 2,
    }
    # The audit rows of the deleted reports are kept.
    assert report_audit_actions(admin_session, requested_id) == ["report.requested"]


@pytest.mark.integration
def test_deleting_an_asset_leaves_the_reports_of_the_organizations_other_assets_alone(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged = arrange_organization(reports_api, admin_session)
    removed_asset = add_asset(admin_session, arranged.organization, hostname="removed.example")
    kept_asset = add_asset(admin_session, arranged.organization, hostname="kept.example")
    removed_scan = add_scan(admin_session, arranged.organization, removed_asset, summary=stored_summary())
    kept_scan = add_scan(admin_session, arranged.organization, kept_asset, summary=stored_summary())
    removed_data = b"%PDF-1.7\n% removed\n%%EOF\n"
    kept_data = b"%PDF-1.7\n% kept\n%%EOF\n"
    removed = add_ready_report(admin_session, storage, arranged.organization, removed_scan, data=removed_data)
    kept = [
        add_ready_report(admin_session, storage, arranged.organization, kept_scan, data=kept_data) for _ in range(2)
    ]
    removed_key = str(removed.storage_key)
    kept_keys = [str(report.storage_key) for report in kept]
    kept_ids = [report.id for report in kept]

    response = reports_api.delete(asset_url(removed_asset.id), headers=csrf(reports_api))

    assert response.status_code == 200, response.text
    admin_session.expire_all()
    assert _report_count(admin_session, asset_id=removed_asset.id) == 0
    assert _report_count(admin_session, asset_id=kept_asset.id) == 2
    assert storage.exists(removed_key) is False
    # The other asset is not deleted, and its reports still download from their files.
    assert reports_api.get(asset_url(kept_asset.id)).status_code == 200
    for key, report_id in zip(kept_keys, kept_ids, strict=True):
        assert storage.get(key) == kept_data
        downloaded = reports_api.get(download_url(report_id))
        assert downloaded.status_code == 200
        assert downloaded.content == kept_data
    audit = _asset_deleted_audit(admin_session, removed_asset.id)
    assert audit is not None
    assert audit.meta["reports_deleted"] == 1
    assert audit.meta["report_files_deleted"] == 1


@pytest.mark.integration
def test_deleting_an_asset_leaves_another_organization_alone(
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    storage: LocalReportStorage,
) -> None:
    first = arrange_organization(reports_api, admin_session)
    asset = add_asset(admin_session, first.organization)
    scan = add_scan(admin_session, first.organization, asset, summary=stored_summary())
    report = add_ready_report(admin_session, storage, first.organization, scan)
    report_key_ = str(report.storage_key)

    other_client = make_client()
    other = arrange_organization(other_client, admin_session, organization_name="Other Org")
    other_asset = add_asset(admin_session, other.organization, hostname="other.example")
    other_scan = add_scan(admin_session, other.organization, other_asset, summary=stored_summary())
    other_data = b"%PDF-1.7\n% other\n%%EOF\n"
    other_report = add_ready_report(admin_session, storage, other.organization, other_scan, data=other_data)
    other_key = str(other_report.storage_key)
    other_id = other_report.id

    # The other organization cannot delete the first one's asset, and nothing changes.
    refused = other_client.delete(asset_url(asset.id), headers=csrf(other_client))
    assert refused.status_code == 404
    assert reports_api.get(asset_url(asset.id)).status_code == 200
    assert storage.exists(report_key_) is True
    assert _report_count(admin_session) == 2

    # The first organization deletes its own asset.
    assert reports_api.delete(asset_url(asset.id), headers=csrf(reports_api)).status_code == 200

    admin_session.expire_all()
    assert _report_count(admin_session) == 1
    assert storage.exists(report_key_) is False
    assert storage.exists(other_key) is True
    assert admin_session.get(Report, other_id) is not None
    # The other organization still reads and downloads its report.
    assert other_client.get(report_url(other_id)).status_code == 200
    downloaded = other_client.get(download_url(other_id))
    assert downloaded.status_code == 200
    assert downloaded.content == other_data


@pytest.mark.integration
def test_the_deletion_names_the_organization_as_well_as_the_asset(
    admin_session: Session, storage: LocalReportStorage
) -> None:
    first = arrange_rows(admin_session, name="First Org")
    second = arrange_rows(admin_session, name="Second Org")
    first_asset = add_asset(admin_session, first.organization)
    second_asset = add_asset(admin_session, second.organization, hostname="second.example")
    first_report = add_ready_report(
        admin_session, storage, first.organization, add_scan(admin_session, first.organization, first_asset)
    )
    second_report = add_ready_report(
        admin_session, storage, second.organization, add_scan(admin_session, second.organization, second_asset)
    )
    second_key = str(second_report.storage_key)
    first_key = str(first_report.storage_key)

    # The superuser session bypasses row-level security: only the query's own filter keeps the other organization out.
    removed = delete_reports_for_asset(
        admin_session, organization_id=first.organization.id, asset_id=second_asset.id, storage=storage
    )
    admin_session.commit()

    assert removed == DeletedReports(rows=0, files=0)
    assert storage.exists(second_key) is True
    assert _report_count(admin_session) == 2

    removed = delete_reports_for_asset(
        admin_session, organization_id=first.organization.id, asset_id=first_asset.id, storage=storage
    )
    admin_session.commit()

    assert removed == DeletedReports(rows=1, files=1)
    assert storage.exists(first_key) is False
    assert storage.exists(second_key) is True
    assert _report_count(admin_session) == 1


@pytest.mark.integration
def test_row_level_security_hides_another_organizations_reports_from_the_deletion(
    admin_session: Session, storage: LocalReportStorage
) -> None:
    first = arrange_rows(admin_session, name="First Org")
    second = arrange_rows(admin_session, name="Second Org")
    first_asset = add_asset(admin_session, first.organization)
    second_asset = add_asset(admin_session, second.organization, hostname="second.example")
    first_report = add_ready_report(
        admin_session, storage, first.organization, add_scan(admin_session, first.organization, first_asset)
    )
    second_report = add_ready_report(
        admin_session, storage, second.organization, add_scan(admin_session, second.organization, second_asset)
    )
    first_key = str(first_report.storage_key)
    second_key = str(second_report.storage_key)

    with session_scope(first.organization.id) as session:  # the application role, bound to the first organization
        hidden = delete_reports_for_asset(
            session, organization_id=second.organization.id, asset_id=second_asset.id, storage=storage
        )
        own = delete_reports_for_asset(
            session, organization_id=first.organization.id, asset_id=first_asset.id, storage=storage
        )

    # The same session deletes its own organization's report and cannot see the other organization's.
    assert hidden == DeletedReports(rows=0, files=0)
    assert own == DeletedReports(rows=1, files=1)
    assert storage.exists(first_key) is False
    assert storage.exists(second_key) is True
    assert _report_count(admin_session) == 1


@pytest.mark.integration
def test_a_report_whose_generation_has_not_ended_is_deleted_and_its_worker_writes_nothing(
    reports_api: TestClient,
    admin_session: Session,
    storage: LocalReportStorage,
    report_tasks: Any,
    settings: Settings,
) -> None:
    arranged = arrange_organization(reports_api, admin_session)
    asset = add_asset(admin_session, arranged.organization)
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    queued = add_report(admin_session, arranged.organization, scan, status="queued")
    generating = add_report(admin_session, arranged.organization, scan, status="generating")
    generating.storage_key = report_key(arranged.organization.id, generating.id)
    admin_session.commit()
    # Old enough for a worker to take it over, so that only the missing row can stop it.
    age_report(admin_session, generating, seconds=settings.REPORT_STALE_AFTER_SECONDS + 60)
    report_ids = [queued.id, generating.id]
    key = str(generating.storage_key)

    assert reports_api.delete(asset_url(asset.id), headers=csrf(reports_api)).status_code == 200

    for report_id in report_ids:
        outcome = report_tasks.execute_report(report_id, arranged.organization.id, settings=settings, storage=storage)
        assert outcome == report_tasks.OUTCOME_SKIPPED
    assert storage.exists(key) is False
    assert not (storage.root / str(arranged.organization.id)).exists()
    assert _report_count(admin_session) == 0


@pytest.mark.integration
def test_the_deletion_waits_for_a_worker_that_is_storing_the_file(
    admin_session: Session, storage: LocalReportStorage
) -> None:
    """The race the row lock closes: a worker writes the file while the deletion is running.

    The worker holds the row while it writes the file, as `_complete` does.
    Without the lock, the deletion would read the row before the file exists,
    delete the row, and the worker would leave a file that no row names.
    """
    from app.worker.db import worker_session_scope

    arranged = arrange_rows(admin_session)
    organization_id = arranged.organization.id
    asset = add_asset(admin_session, arranged.organization)
    asset_id = asset.id
    scan = add_scan(admin_session, arranged.organization, asset, summary=stored_summary())
    report = add_report(admin_session, arranged.organization, scan, status="generating")
    key = report_key(organization_id, report.id)
    report.storage_key = key
    admin_session.commit()
    data = b"%PDF-1.7\n% written by the worker\n%%EOF\n"

    started = threading.Event()
    finished = threading.Event()
    outcome: list[DeletedReports] = []
    errors: list[BaseException] = []

    def delete() -> None:
        try:
            started.set()
            with session_scope(organization_id) as session:
                outcome.append(
                    delete_reports_for_asset(
                        session, organization_id=organization_id, asset_id=asset_id, storage=storage
                    )
                )
        except BaseException as exc:  # reported by the test, not swallowed
            errors.append(exc)
        finally:
            finished.set()

    with worker_session_scope(organization_id) as worker:  # the worker's last step, one statement at a time
        worker.execute(select(Report.id).where(Report.id == report.id).with_for_update()).scalar_one()
        thread = threading.Thread(target=delete)
        thread.start()
        assert started.wait(5)
        assert not finished.wait(1.0)  # the deletion waits for the row the worker holds
        worker.execute(
            update(Report)
            .where(Report.id == report.id)
            .values(status="ready", size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        )
        storage.put(key, data)
    thread.join(10)

    assert finished.is_set()
    assert errors == []
    assert outcome == [DeletedReports(rows=1, files=1)]
    assert storage.exists(key) is False  # the file the worker wrote is gone with the row
    assert not (storage.root / str(organization_id)).exists()
    assert _report_count(admin_session) == 0


@pytest.mark.integration
def test_the_asset_is_kept_when_a_report_file_cannot_be_removed(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    _arranged, asset, _scan, reports = _arrange_reports(admin_session, storage, reports_api)
    asset_id = asset.id
    keys = [str(report.storage_key) for report in reports[:2]]

    class RefusingStorage:
        def put(self, key: str, data: bytes) -> None:  # pragma: no cover - the deletion only deletes
            raise AssertionError("the deletion must not write")

        def get(self, key: str) -> bytes:  # pragma: no cover - the deletion only deletes
            raise AssertionError("the deletion must not read")

        def delete(self, key: str) -> bool:
            raise OSError("the file is locked")

        def exists(self, key: str) -> bool:  # pragma: no cover - the deletion only deletes
            return True

    overrides = reports_api.app.dependency_overrides  # type: ignore[attr-defined]
    overrides[get_report_storage] = lambda: RefusingStorage()

    response = reports_api.delete(asset_url(asset_id), headers=csrf(reports_api))

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "service_unavailable"
    # The asset and its reports are as they were.
    assert reports_api.get(asset_url(asset_id)).status_code == 200
    admin_session.expire_all()
    kept = admin_session.get(Asset, asset_id)
    assert kept is not None and kept.deleted_at is None
    assert _report_count(admin_session, asset_id=asset_id) == 3
    assert all(storage.exists(key) for key in keys)
    assert _asset_deleted_audit(admin_session, asset_id) is None

    # With a storage that can remove the files, the deletion goes through.
    overrides[get_report_storage] = lambda: storage
    assert reports_api.delete(asset_url(asset_id), headers=csrf(reports_api)).status_code == 200
    assert _report_count(admin_session, asset_id=asset_id) == 0
    assert all(storage.exists(key) is False for key in keys)


@pytest.mark.integration
def test_deleting_an_asset_needs_the_permission_and_keeps_the_reports(
    reports_api: TestClient,
    make_client: Callable[[], TestClient],
    admin_session: Session,
    storage: LocalReportStorage,
    add_member: Callable[..., Any],
) -> None:
    _arranged, asset, _scan, reports = _arrange_reports(admin_session, storage, reports_api)
    asset_id = asset.id
    keys = [str(report.storage_key) for report in reports[:2]]
    member = add_member(_arranged.organization.id, "analyst")
    member_client = make_client()
    assert login(member_client, member.email).status_code == 200

    response = member_client.delete(asset_url(asset_id), headers=csrf(member_client))

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"
    assert reports_api.get(asset_url(asset_id)).status_code == 200
    admin_session.expire_all()
    assert _report_count(admin_session, asset_id=asset_id) == 3
    assert all(storage.exists(key) for key in keys)
    assert _asset_deleted_audit(admin_session, asset_id) is None


@pytest.mark.integration
def test_the_purge_still_removes_what_is_left_after_an_asset_was_deleted(
    reports_api: TestClient, admin_session: Session, storage: LocalReportStorage
) -> None:
    arranged = arrange_organization(reports_api, admin_session)
    deleted_asset = add_asset(admin_session, arranged.organization, hostname="deleted.example")
    kept_asset = add_asset(admin_session, arranged.organization, hostname="kept.example")
    deleted_scan = add_scan(admin_session, arranged.organization, deleted_asset, summary=stored_summary())
    kept_scan = add_scan(admin_session, arranged.organization, kept_asset, summary=stored_summary())
    removed = add_ready_report(admin_session, storage, arranged.organization, deleted_scan)
    kept = add_ready_report(admin_session, storage, arranged.organization, kept_scan)
    removed_key = str(removed.storage_key)
    kept_key = str(kept.storage_key)
    deleted_asset_id = deleted_asset.id
    kept_asset_id = kept_asset.id

    assert reports_api.delete(asset_url(deleted_asset_id), headers=csrf(reports_api)).status_code == 200
    assert storage.exists(removed_key) is False
    assert storage.exists(kept_key) is True

    organization = admin_session.get(Organization, arranged.organization.id)
    assert organization is not None
    organization.deletion_requested_at = now()
    admin_session.commit()
    with session_scope() as session:
        results = purge.purge_pending(session, storage=storage)

    # The purge removes the reports that were left, and the soft-deleted asset's row with the rest.
    assert [result.deleted["reports"] for result in results] == [1]
    assert [result.deleted["assets"] for result in results] == [2]
    assert storage.exists(kept_key) is False
    admin_session.expire_all()
    assert admin_session.get(Asset, deleted_asset_id) is None
    assert admin_session.get(Asset, kept_asset_id) is None
    assert _report_count(admin_session) == 0
    # The record of the asset deletion is an audit row, and audit rows are kept.
    assert _asset_deleted_audit(admin_session, deleted_asset_id) is not None
