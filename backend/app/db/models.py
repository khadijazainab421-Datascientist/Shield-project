"""Import every model so that Alembic and the tests see the full metadata."""

from __future__ import annotations

from app.modules.ai.models import AiAnalysis
from app.modules.assets.models import Asset, AssetComponent, AssetVerification
from app.modules.audit.models import AuditLog, RetentionPolicy
from app.modules.auth.models import EmailToken, User, UserSession
from app.modules.findings.models import Finding, FindingEvent
from app.modules.monitoring.models import AssetMonitor
from app.modules.notifications.models import Notification
from app.modules.organizations.models import Organization, OrganizationMember
from app.modules.reports.models import Report
from app.modules.scans.models import Scan, ScanJob, ScanScope

__all__ = [
    "AiAnalysis",
    "Asset",
    "AssetComponent",
    "AssetMonitor",
    "AssetVerification",
    "AuditLog",
    "EmailToken",
    "Finding",
    "FindingEvent",
    "Notification",
    "Organization",
    "OrganizationMember",
    "Report",
    "RetentionPolicy",
    "Scan",
    "ScanJob",
    "ScanScope",
    "User",
    "UserSession",
]
