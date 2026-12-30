"""Fixed values that are part of the approved design and are not configurable.

These are kept in one place so that the database, the API, the scanner, and the
tests cannot drift apart.
"""

from __future__ import annotations

# --- Audit retention purge (plan Section 5.3, owner rule 8) -------------------
# The database function `audit_retention_purge` refuses any batch limit outside
# 1..AUDIT_PURGE_BATCH_HARD_MAX. The CLI default is AUDIT_PURGE_BATCH_DEFAULT.
AUDIT_PURGE_BATCH_HARD_MAX = 100_000
AUDIT_PURGE_BATCH_DEFAULT = 10_000

# --- Organization purge (plan Section 5.3) -------------------------------------
# Rows removed per transaction when an organization whose owner requested
# deletion is purged. Each batch commits, so the command can be interrupted
# and run again.
ORGANIZATION_PURGE_BATCH_SIZE = 1000

# --- Assessment retention (plan Section 5.3) -----------------------------------
# Old assessments removed per transaction by `retention run`, each with its
# findings, jobs, and reports.
SCAN_RETENTION_BATCH_SIZE = 100

# --- Ownership verification (plan Section 5.3) --------------------------------
DNS_CHALLENGE_LABEL = "_cybershield-challenge"
VERIFICATION_VALUE_PREFIX = "cybershield-verification="
HTTP_CHALLENGE_PATH = "/.well-known/cybershield-verify.txt"
VERIFICATION_TOKEN_BYTES = 32  # 256 bits, rendered as 43 base64url characters
VERIFICATION_MAX_BODY_BYTES = 4096
# The verification probes use the assessment budget's connect and read timeouts.
VERIFICATION_CONNECT_TIMEOUT_SECONDS = 5.0
VERIFICATION_READ_TIMEOUT_SECONDS = 10.0
VERIFICATION_DNS_TIMEOUT_SECONDS = 5.0
VERIFICATION_USER_AGENT = "CyberShield-Verification/1.0"

# --- Database roles (plan Section 5.3) -----------------------------------------
APP_ROLE = "cybershield_app"
PURGER_ROLE = "audit_purger"
RETENTION_ROLE = "audit_retention"
# The assessment worker connects as this role and no other. It may read and
# write only the assessment tables (never users, sessions, memberships,
# challenges, or the retention policy), may never delete a row, and may not add
# a hostname to an approved scope. Since WP9 it may also read and update the
# `reports` rows the API created, so that the report task can store the outcome
# of a generation; it may never create or delete a report.
WORKER_ROLE = "cybershield_worker"

# --- Tenant context -------------------------------------------------------------
# Both settings are transaction-local (set with `set_config(..., true)`), so a
# pooled connection never carries one request's context into the next.
TENANT_SETTING = "app.current_org_id"
# Identifies the authenticated user before the organization is known. The only
# use is the sign-in step, which has to find the caller's own membership row;
# see migration 0002 for the row-level security policy that reads it.
ACTOR_SETTING = "app.current_user_id"

# --- Authorization attestation ---------------------------------------------------
# The wording is owner-provided; the version is recorded with every attestation.
ATTESTATION_VERSION = "2026-12-03.v1"

# --- Rule catalog ----------------------------------------------------------------
RULE_CATALOG_VERSION = "1.0.0"

# --- Evidence bounds (plan Section 5.7) --------------------------------------------
MAX_EVIDENCE_BYTES = 16 * 1024
MAX_TEXT_LENGTH = 2000
MAX_HEADER_VALUE_LENGTH = 512
MAX_URL_LENGTH = 2048

# --- Scanner request budget (plan Section 5.3) -------------------------------------
# One "request" is one fetch chain: the initial request plus its validated
# redirect hops (at most SCAN_MAX_REDIRECTS_PER_FETCH of them).
MAX_HTTP_REQUESTS_PER_HOST = 4
MAX_TLS_HANDSHAKES_PER_HOST = 12
MAX_DNS_QUERIES_PER_HOST = 24
SCAN_MAX_REDIRECTS_PER_FETCH = 5
# One primary asset plus at most three additional assets (plan Section 5.3,
# "Approved scope"). The API enforces the same limit before a scan is created.
MAX_ASSESSMENT_HOSTNAMES = 4
# A response header block larger than this is refused instead of being parsed.
MAX_RESPONSE_HEADER_BYTES = 64 * 1024
# HSTS benchmark used by HTTP-004: 18 weeks (plan Section 5.3).
HSTS_BENCHMARK_MAX_AGE_SECONDS = 10_886_400
# The window for "expires within 14 / 30 days" (TLS-006, TLS-007).
CERTIFICATE_EXPIRY_CRITICAL_DAYS = 14
CERTIFICATE_EXPIRY_WARNING_DAYS = 30

# --- Severity and evidence vocabulary ------------------------------------------------
SEVERITIES = ("critical", "high", "medium", "low", "info")
EVIDENCE_STATUSES = ("evidence_confirmed", "version_indicator", "informational")
TRIAGE_STATUSES = ("open", "in_progress", "accepted", "false_positive", "resolved")
ASSET_TYPES = ("website", "web_application")
VERIFICATION_METHODS = ("dns_txt", "http_file")
VERIFICATION_STATUSES = ("pending", "verified", "failed", "expired", "superseded", "cancelled")
SCAN_STATUSES = ("queued", "running", "completed", "failed", "cancelled")
SCAN_JOB_GROUPS = ("https", "tls", "headers", "cookies", "content", "metadata", "dns")
SCAN_JOB_STATUSES = ("queued", "running", "completed", "failed", "skipped", "not_assessed")
REPORT_STATUSES = ("queued", "generating", "ready", "failed", "missing")
MEMBER_ROLES = ("owner", "admin", "analyst", "viewer")

# --- Assessment worker (plan Section 5.3, "Worker behavior") ------------------------
# Celery queues. `scans` carries the assessments; `maintenance` carries the
# periodic stale-scan reconciliation, so that the sweep can run on a worker
# process of its own and is never queued behind assessments. With a single
# worker at concurrency 1 the sweep runs between two assessments.
SCAN_QUEUE = "scans"
MAINTENANCE_QUEUE = "maintenance"
RUN_SCAN_TASK = "scans.run_scan"
RECONCILE_SCANS_TASK = "scans.reconcile_stale"
START_DUE_MONITORS_TASK = "monitoring.start_due"
# Schedules one sweep handles at most; the next sweep continues.
MONITOR_SWEEP_LIMIT = 50
# A scan that is queued or running occupies its hostnames in the approved
# scope; the partial unique index on `scan_scope` uses the same two statuses.
ACTIVE_SCAN_STATUSES = ("queued", "running")
# A job in one of these states will not change again.
TERMINAL_JOB_STATUSES = ("completed", "failed", "skipped", "not_assessed")
# Machine-readable scan failure reasons stored in `scans.error`.
SCAN_ERROR_WORKER_LOST = "worker_lost"
SCAN_ERROR_WORKER_UNAVAILABLE = "worker_unavailable"
SCAN_ERROR_TIME_LIMIT = "time_limit_exceeded"
SCAN_ERROR_ASSET_NOT_SCANNABLE = "asset_not_scannable"
SCAN_ERROR_ENQUEUE_FAILED = "enqueue_failed"
SCAN_ERROR_INTERNAL = "internal_error"
# The observations list of a scan is bounded before it is stored.
MAX_SCAN_OBSERVATIONS = 500
MAX_SCAN_OBSERVATIONS_BYTES = 256 * 1024

# --- Report worker (WP9, plan Section 5.3, "Report storage") -------------------------
# The `reports` queue carries the PDF generation, so that a report never waits
# behind an assessment and an assessment never waits behind a report.
REPORTS_QUEUE = "reports"
GENERATE_REPORT_TASK = "reports.generate"
# Machine-readable report failure reasons stored in `reports.error`.
REPORT_ERROR_ENQUEUE_FAILED = "enqueue_failed"
REPORT_ERROR_WORKER_LOST = "worker_lost"
REPORT_ERROR_WORKER_UNAVAILABLE = "worker_unavailable"
REPORT_ERROR_SCAN_NOT_COMPLETED = "scan_not_completed"
REPORT_ERROR_TOO_LARGE = "report_too_large"
REPORT_ERROR_STORAGE = "storage_error"
REPORT_ERROR_TIME_LIMIT = "time_limit_exceeded"
REPORT_ERROR_INTERNAL = "internal_error"
# `reports.error` of a report whose stored file cannot be served: it is absent,
# or its size or SHA-256 no longer matches the row.
REPORT_ERROR_FILE_MISSING = "file_missing"
REPORT_ERROR_INTEGRITY = "integrity_check_failed"

# --- AI analyst ---------------------------------------------------------------------
# A queue of its own, so that only the worker that consumes it needs the API key.
AI_QUEUE = "ai"
ANALYZE_FINDINGS_TASK = "ai.analyze_findings"
# The most severe findings of an assessment that one analysis explains.
AI_MAX_FINDINGS = 50
# The visibility timeout must exceed the hard limit (config.py), and a row older
# than the stale threshold has lost its worker.
AI_SOFT_TIME_LIMIT_SECONDS = 300
AI_HARD_TIME_LIMIT_SECONDS = 330
AI_STALE_AFTER_SECONDS = 420
# Machine-readable reasons stored in `ai_analyses.error`.
AI_ERROR_ENQUEUE_FAILED = "enqueue_failed"
AI_ERROR_WORKER_LOST = "worker_lost"
AI_ERROR_NOT_CONFIGURED = "not_configured"
AI_ERROR_NO_FINDINGS = "no_open_findings"
AI_ERROR_PROVIDER_BUSY = "provider_busy"
AI_ERROR_PROVIDER_UNAVAILABLE = "provider_unavailable"
AI_ERROR_PROVIDER_REJECTED = "provider_rejected"
AI_ERROR_REFUSED = "refused"
AI_ERROR_INVALID_ANSWER = "invalid_answer"
AI_ERROR_TIME_LIMIT = "time_limit_exceeded"
AI_ERROR_INTERNAL = "internal_error"
