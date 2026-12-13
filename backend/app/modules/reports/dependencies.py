"""Dependencies of the report routes that other modules share (WP9).

The report storage is read by the report routes and written by the worker. The
asset routes remove report files when an asset is deleted, so the dependency
that builds the storage lives here, outside the report router, and both routers
depend on the same function.
"""

from __future__ import annotations

from fastapi import Depends

from app.core.config import Settings
from app.core.dependencies import get_app_settings
from app.modules.reports.storage import ReportStorage, build_report_storage


def get_report_storage(settings: Settings = Depends(get_app_settings)) -> ReportStorage:
    """The private storage the report files are read from and removed from."""
    return build_report_storage(settings)


__all__ = ["get_report_storage"]
