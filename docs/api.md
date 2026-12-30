# API

The API has **50 routes**, 47 of them under `/api/v1`. The route tables, the query-parameter table, and the model appendix were generated from the application on 2026-12-12 and extended with the notification and audit-log routes on 2026-12-29. The OpenAPI document a running instance serves is the machine-readable reference; this document adds the conventions, the authorization matrix, and the rate limits that the OpenAPI document does not carry.

## Addresses

| Path | What it serves |
|---|---|
| `/api/v1` | Every feature route |
| `/` | Service index: JSON for API clients, a static page for browsers |
| `/health/live`, `/health/ready` | Liveness and readiness probes |
| `/api/openapi.json`, `/api/docs` | OpenAPI document and Swagger UI. Served only when documentation is enabled, which is the default in every environment except production; a production start refuses `API_DOCS_ENABLED=true` |

In the tables below, a feature path is relative to `/api/v1`: `/auth/login` is `/api/v1/auth/login`. The three routes outside that prefix (`/`, `/health/live`, `/health/ready`) are written in full.

## Authentication and CSRF

- **Session cookie.** `SESSION_COOKIE_NAME` (default `cybershield_session`), `HttpOnly`, `SameSite=Lax`, `Secure` when `COOKIE_SECURE=true` (required in production), path `/`. The value is an opaque 256-bit token; only its SHA-256 is stored. A request is authenticated when the cookie matches an active session row. The organization and the role are read from the database on every request, never from the cookie, so a role change or a removed membership takes effect at once.
- **CSRF token.** `CSRF_COOKIE_NAME` (default `cybershield_csrf`) is readable by the frontend. Every `POST`, `PATCH`, `PUT`, and `DELETE` request to an authenticated route must send its value in the `X-CSRF-Token` header. A missing or wrong token is `403` with code `csrf_failed`.
- **Lifetimes.** Idle timeout `SESSION_IDLE_TIMEOUT_HOURS` (12 by default), absolute timeout `SESSION_ABSOLUTE_TIMEOUT_DAYS` (7 by default). Sign-in revokes the session the request carried. Sign-out revokes the session. A password change revokes every other session of the user.
- **Public routes.** No session is needed for `GET /`, `GET /health/live`, `GET /health/ready`, `POST /auth/register`, `POST /auth/login`, `POST /auth/verify-email`, `POST /auth/resend-verification`, `POST /auth/forgot-password`, and `POST /auth/reset-password`. Every other route requires a session and declares one action.

## Request conventions

- Request bodies are JSON. Schemas derived from `StrictModel` refuse unknown fields with `422`.
- Path parameters are UUIDs. A malformed one is a `422`.
- `X-Request-ID` is accepted when it matches `^[A-Za-z0-9_-]{8,64}$`; otherwise the application generates one. Every response carries the id in the `X-Request-ID` header, and every error body carries it in `error.request_id`.
- A request body larger than `MAX_REQUEST_BODY_BYTES` (1 MiB by default) is refused with `413`.
- CORS headers are sent only when `CORS_ORIGINS` lists origins; `*` is refused. The normal deployment is same-origin: the Next.js server proxies `/api/*` to the API, so the cookies are first-party and no CORS configuration is needed.
- Every response carries these headers:

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Permissions-Policy` | `accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` (production only) |
| `Cache-Control` | `no-store` on every `/api/*` response |

## Response conventions

**Lists** are pages: `{"items": [...], "total": n, "limit": n, "offset": n}`. `limit` is 1 to 100 (20 by default) and `offset` is 0 or more.

**Errors** use one envelope:

```json
{"error": {"code": "not_found", "message": "…", "request_id": "…", "details": {}}}
```

`details` is present only when the error carries it.

| Status | `error.code` | When |
|---|---|---|
| `400` | `bad_request` | The request is understood but refused |
| `401` | `unauthorized`, `unauthenticated` | No session, or the session is no longer valid |
| `403` | `forbidden`, `csrf_failed` | The role may not perform the action, or the CSRF token is missing or wrong. A role refusal carries `details.action` and `details.required_role` |
| `404` | `not_found` | No such record for the caller's organization. Another organization's record is never distinguished from one that does not exist |
| `405` | `method_not_allowed` | The path exists, the method does not |
| `409` | `conflict` | The request conflicts with the current state. Some routes use a specific code, for example `scan_not_completed`, `report_in_progress`, `report_not_ready`, `report_file_missing`, `report_integrity_failed` |
| `413` | `payload_too_large` | The body exceeds `MAX_REQUEST_BODY_BYTES` |
| `415` | `unsupported_media_type` | The content type is not accepted |
| `422` | `validation_error` | The body or the parameters are invalid. `details.errors` lists `location`, `message`, and `type` for each problem |
| `429` | `rate_limited` | A rate limit was exceeded. The `Retry-After` header and `details.bucket`, `details.limit`, `details.window_seconds` say which |
| `500` | `internal_error` | An unexpected error. The message is generic; the request id links the response to the log record |
| `503` | `service_unavailable` | A dependency is unavailable: the readiness probe, the broker when a task is published, or the rate limiter |

## Authorization

Permissions are cumulative: `viewer` < `analyst` < `admin` < `owner`. Each action has a minimum role, and a role may perform every action whose minimum is at or below it. The matrix lives in `backend/app/core/permissions.py`; the API and its tests use the same one. An action that is not in the matrix is denied for every role.

Every route that is not public declares exactly one action; `backend/tests/security/test_route_inventory.py` proves it. No endpoint contains its own role check. No route adds a member, changes a role, or removes a member: those changes are made with the operator command `python -m app.cli members …`.

| Action | Minimum role | Routes that declare it |
|---|---|---|
| `organization.read` | `viewer` | `GET /organizations/current` |
| `members.read` | `viewer` | `GET /organizations/current/members` |
| `asset.read` | `viewer` | `GET /assets`, `GET /assets/{asset_id}` |
| `verification.read` | `viewer` | `GET /assets/{asset_id}/verifications` |
| `component.read` | `viewer` | `GET /assets/{asset_id}/components`, `GET /infrastructure` |
| `scan.read` | `viewer` | `GET /assets/{asset_id}/scans`, `GET /scans`, `GET /scans/{scan_id}`, `GET /scans/{scan_id}/findings` |
| `finding.read` | `viewer` | `GET /findings`, `GET /findings/summary`, `GET /findings/{finding_id}`, `GET /findings/{finding_id}/events` |
| `report.read` | `viewer` | `GET /reports`, `GET /reports/{report_id}` |
| `dashboard.read` | `viewer` | `GET /dashboard/severity-distribution`, `GET /dashboard/summary`, `GET /dashboard/trends` |
| `monitor.read` | `viewer` | `GET /monitors` |
| `analysis.read` | `viewer` | `GET /ai/analyses`, `GET /ai/analyses/{analysis_id}`, `GET /ai/status` |
| `report.download` | `viewer` | `GET /reports/{report_id}/download` |
| `profile.update` | `viewer` | `GET /auth/me`, `PATCH /auth/me` |
| `password.change` | `viewer` | `POST /auth/change-password` |
| `session.revoke` | `viewer` | `POST /auth/logout`, `GET /auth/sessions`, `DELETE /auth/sessions/{session_id}` |
| `notification.update` | `viewer` | `GET /notifications`, `POST /notifications/read-all`, `POST /notifications/{notification_id}/read` |
| `asset.create` | `analyst` | `POST /assets` |
| `asset.verify` | `analyst` | `POST /assets/{asset_id}/verify`, `POST /assets/{asset_id}/verify/challenge` |
| `scan.create` | `analyst` | `POST /scans` |
| `scan.cancel` | `analyst` | `POST /scans/{scan_id}/cancel` |
| `finding.triage` | `analyst` | `PATCH /findings/{finding_id}` |
| `report.create` | `analyst` | `POST /reports` |
| `monitor.manage` | `analyst` | `PUT /assets/{asset_id}/monitor`, `DELETE /assets/{asset_id}/monitor` |
| `analysis.create` | `analyst` | `POST /ai/analyses` |
| `asset.update` | `admin` | `PATCH /assets/{asset_id}` |
| `asset.delete` | `admin` | `DELETE /assets/{asset_id}` |
| `audit.read` | `admin` | `GET /audit-logs` |
| `members.manage` | `admin` | no route in Phase 1 |
| `members.manage_owner` | `owner` | no route in Phase 1 |
| `organization.update` | `owner` | `PATCH /organizations/current` |
| `organization.delete` | `owner` | `DELETE /organizations/current` |

## Rate limits

Counters are fixed windows. Production uses Redis (`RATE_LIMIT_BACKEND=redis`, one Lua round trip per check); tests and lightweight development use an in-memory limiter with the same behaviour. When Redis is unavailable the limiter fails closed with `503` instead of allowing unlimited attempts.

The client address is the socket peer, unless `TRUSTED_PROXY=true`, in which case the first entry of `X-Forwarded-For` is used. Set it only behind a proxy that overwrites that header.

| Bucket | Counted per | Limit (setting, default) | Window | Applies to |
|---|---|---|---|---|
| `register` | client address | `REGISTRATION_RATE_LIMIT_PER_HOUR`, 10 | 1 hour | `POST /auth/register` |
| `login` | client address | `LOGIN_RATE_LIMIT_PER_MINUTE`, 5 | 1 minute | `POST /auth/login` |
| `email-verification` | client address | `VERIFICATION_RATE_LIMIT_PER_HOUR`, 10 | 1 hour | `POST /auth/verify-email`, `POST /auth/resend-verification` |
| `password-reset` | client address | `PASSWORD_RESET_RATE_LIMIT_PER_HOUR`, 5 | 1 hour | `POST /auth/forgot-password`, `POST /auth/reset-password` |
| `verification` | organization | `VERIFICATION_RATE_LIMIT_PER_HOUR`, 10 | 1 hour | `POST /assets/{asset_id}/verify/challenge`, `POST /assets/{asset_id}/verify` (shared) |
| `scan` | organization | `SCAN_RATE_LIMIT_PER_HOUR`, 5 | 1 hour | `POST /scans` |
| `report` | organization | `REPORT_RATE_LIMIT_PER_HOUR`, 20 | 1 hour | `POST /reports` |
| `ai_analysis` | organization | `AI_RATE_LIMIT_PER_DAY`, 10 | 24 hours | `POST /ai/analyses` |
| `password-change` | user | `PASSWORD_CHANGE_RATE_LIMIT_PER_HOUR`, 5 | 1 hour | `POST /auth/change-password` |
| `organization-delete` | user | `ORGANIZATION_DELETE_RATE_LIMIT_PER_HOUR`, 5 | 1 hour | `DELETE /organizations/current` |
| `findings.read.member`, then `findings.read` | member, then organization | `FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR`, 600; `FINDINGS_READ_RATE_LIMIT_PER_HOUR`, 6000 | 1 hour | the six findings read routes: `GET /findings`, `GET /findings/summary`, `GET /findings/{finding_id}`, `GET /findings/{finding_id}/events`, `GET /scans/{scan_id}/findings`, `GET /assets/{asset_id}/components` |
| `findings.triage.member`, then `findings.triage` | member, then organization | `FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR`, 120; `FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR`, 1200 | 1 hour | `PATCH /findings/{finding_id}` |
| `dashboard.read.member`, then `dashboard.read` | member, then organization | `DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR`, 1200; `DASHBOARD_READ_RATE_LIMIT_PER_HOUR`, 12000 | 1 hour | the three dashboard routes |
| `notifications.member` | member | `NOTIFICATIONS_RATE_LIMIT_PER_MEMBER_PER_HOUR`, 1200 | 1 hour | the three notification routes |
| `audit.read.member` | member | `AUDIT_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR`, 600 | 1 hour | `GET /audit-logs` |

For the member-then-organization buckets the member's own allowance is checked first, so a member who is over it does not use any of the organization's allowance; the organization limit is the ceiling for all members together. The bucket in the `429` says which of the two refused.

## Routes

### Health and service index

Three public routes outside `/api/v1`. `GET /` is the service index: API clients get JSON, browsers get a static page with no scripts, forms, or cookies. `GET /health/live` answers `{"status": "ok"}` while the process runs. `GET /health/ready` connects to the database and to Redis and answers `503` with the failed check in `error.details.checks` when either is unreachable. None of the three reveals a configuration value.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /` | Service index | public | — | — | `200` JSON or HTML | — | — |
| `GET /health/live` | Liveness probe | public | — | — | `200` `{"status": "ok"}` | — | — |
| `GET /health/ready` | Readiness probe | public | — | — | `200` or `503` | — | — |

### Authentication and sessions

Registration creates the user and their organization with the `owner` role and signs them in. Sign-in replaces the session the request carried. `forgot-password` and `resend-verification` answer `202` with the same message for every address, so they cannot be used to find out which accounts exist. `verify-email` and `reset-password` take a single-use token. `GET /auth/me` returns the user, the organization, the role, the permissions of that role, the session id, and the CSRF token. The session list and revocation cover the caller's own sessions.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `POST /auth/change-password` | Change the password | `password.change` | `viewer` | required | `200` `MessageOut` | `ChangePasswordRequest` | — |
| `POST /auth/forgot-password` | Request a password reset link | public | — | — | `202` `MessageOut` | `EmailRequest` | — |
| `POST /auth/login` | Sign in | public | — | — | `200` `MeOut` | `LoginRequest` | — |
| `POST /auth/logout` | Sign out | `session.revoke` | `viewer` | required | `200` `MessageOut` | — | — |
| `GET /auth/me` | The signed-in user | `profile.update` | `viewer` | — | `200` `MeOut` | — | — |
| `PATCH /auth/me` | Update the profile | `profile.update` | `viewer` | required | `200` `MeOut` | `UpdateProfileRequest` | — |
| `POST /auth/register` | Create an account and its organization | public | — | — | `201` `MeOut` | `RegisterRequest` | — |
| `POST /auth/resend-verification` | Send a new verification link | public | — | — | `202` `MessageOut` | `EmailRequest` | — |
| `POST /auth/reset-password` | Choose a new password with a reset link | public | — | — | `200` `MessageOut` | `ResetPasswordRequest` | — |
| `GET /auth/sessions` | List the caller's active sessions | `session.revoke` | `viewer` | — | `200` `SessionListOut` | — | — |
| `DELETE /auth/sessions/{session_id}` | Revoke one of the caller's sessions | `session.revoke` | `viewer` | required | `200` `MessageOut` | — | — |
| `POST /auth/verify-email` | Confirm an email address | public | — | — | `200` `MessageOut` | `TokenRequest` | — |

### Organization

A user belongs to one organization, created at registration. Only the `owner` updates or deletes it. Deletion takes the owner's password and the organization slug; it revokes every session, cancels assessments that have not finished, and marks the organization as pending deletion. The tenant data is removed afterwards by the operator command `python -m app.cli organizations purge`; audit rows are never removed by it. No page in the frontend calls the deletion route (see `docs/09`, G13).

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `DELETE /organizations/current` | Request deletion of the organization | `organization.delete` | `owner` | required | `202` `MessageOut` | `DeleteOrganizationRequest` | — |
| `GET /organizations/current` | The caller's organization | `organization.read` | `viewer` | — | `200` `OrganizationOut` | — | — |
| `PATCH /organizations/current` | Update the organization | `organization.update` | `owner` | required | `200` `OrganizationOut` | `UpdateOrganizationRequest` | — |
| `GET /organizations/current/members` | List the organization's members | `members.read` | `viewer` | — | `200` `Page[MemberOut]` | — | `limit`, `offset` |

### Assets, ownership verification, and components

An asset is one origin: a hostname with scheme `http` or `https`, on port 80 or 443. Creating an asset records the caller's authorization attestation (user, time, address, attestation version). A new asset is not verified and cannot be assessed. Verification has two steps: `POST /assets/{asset_id}/verify/challenge` returns a challenge for the DNS TXT record `_cybershield-challenge.<hostname>` or the file `https://<hostname>/.well-known/cybershield-verify.txt`; the value is shown once and only its SHA-256 is stored. `POST /assets/{asset_id}/verify` reads the record or the file and compares the hash. A successful attempt answers `200`; any other outcome is an error whose `details` carry `reason`, `attempts`, and `attempts_remaining`. The challenge history never returns the value or its hash. Deletion is a soft delete: the asset leaves the list and can no longer be assessed, while its findings stay readable with `asset_deleted` set. Components are informational technology metadata, never a vulnerability claim.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /assets` | List the organization's assets | `asset.read` | `viewer` | — | `200` `Page[AssetOut]` | — | `type`, `status`, `search`, `limit`, `offset` |
| `POST /assets` | Create an asset | `asset.create` | `analyst` | required | `201` `AssetOut` | `CreateAssetRequest` | — |
| `DELETE /assets/{asset_id}` | Delete an asset | `asset.delete` | `admin` | required | `200` `MessageOut` | — | — |
| `GET /assets/{asset_id}` | Read one asset | `asset.read` | `viewer` | — | `200` `AssetOut` | — | — |
| `PATCH /assets/{asset_id}` | Update an asset | `asset.update` | `admin` | required | `200` `AssetOut` | `UpdateAssetRequest` | — |
| `GET /assets/{asset_id}/components` | List an asset's detected components | `component.read` | `viewer` | — | `200` `Page[AssetComponentOut]` | — | `current`, `limit`, `offset` |
| `GET /assets/{asset_id}/scans` | List an asset's assessments | `scan.read` | `viewer` | — | `200` `Page[ScanOut]` | — | `limit`, `offset` |
| `GET /assets/{asset_id}/verifications` | List an asset's verification challenges | `verification.read` | `viewer` | — | `200` `Page[VerificationOut]` | — | `limit`, `offset` |
| `POST /assets/{asset_id}/verify` | Attempt an ownership verification | `asset.verify` | `analyst` | required | `200` `VerificationAttemptOut` | `VerifyAssetRequest` | — |
| `POST /assets/{asset_id}/verify/challenge` | Issue an ownership challenge | `asset.verify` | `analyst` | required | `201` `ChallengeOut` | `IssueChallengeRequest` | — |

### Assessments

An assessment covers a primary asset and, optionally, up to three further verified assets of the same organization and type. Every asset must be verified and not deleted, no queued or running assessment may already hold one of the hostnames, and the caller needs a verified email address. The approved scope is stored with the assessment and is the scanner's only allow-list. Cancellation is a durable request that the worker notices between check groups. `GET /scans/{scan_id}/findings` lists the findings whose most recent observation is that assessment; it is not a snapshot.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /scans` | List the organization's assessments | `scan.read` | `viewer` | — | `200` `Page[ScanOut]` | — | `status`, `asset_id`, `limit`, `offset` |
| `POST /scans` | Start an assessment | `scan.create` | `analyst` | required | `201` `ScanOut` | `CreateScanRequest` | — |
| `GET /scans/{scan_id}` | Read one assessment | `scan.read` | `viewer` | — | `200` `ScanDetailOut` | — | — |
| `POST /scans/{scan_id}/cancel` | Cancel an assessment | `scan.cancel` | `analyst` | required | `200` `ScanDetailOut` | — | — |
| `GET /scans/{scan_id}/findings` | List an assessment's findings | `scan.read` | `viewer` | — | `200` `Page[FindingSummaryOut]` | — | `limit`, `offset` |

### Findings

A finding stores the rule id, the rule version, the severity and evidence status of the rule, structured evidence, and the rule texts. The list omits the evidence and the long texts; one finding returns them. `GET /findings/summary` returns the current counts and the provisional posture score. Triage changes the status and the note; a note is required for `false_positive` and `accepted`, and a request that changes nothing writes no event and no audit row.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /findings` | List the organization's findings | `finding.read` | `viewer` | — | `200` `Page[FindingSummaryOut]` | — | `severity`, `triage_status`, `asset_id`, `detected_in_latest`, `rule_id`, `limit`, `offset` |
| `GET /findings/summary` | Read the organization's current counts | `finding.read` | `viewer` | — | `200` `FindingCountsOut` | — | `asset_id` |
| `GET /findings/{finding_id}` | Read one finding | `finding.read` | `viewer` | — | `200` `FindingOut` | — | — |
| `PATCH /findings/{finding_id}` | Triage one finding | `finding.triage` | `analyst` | required | `200` `FindingOut` | `TriageFindingRequest` | — |
| `GET /findings/{finding_id}/events` | List a finding's history | `finding.read` | `viewer` | — | `200` `Page[FindingEventOut]` | — | `limit`, `offset` |

### Reports

A report is generated by the worker, not by the API. `POST /reports` queues a report of a completed assessment and answers `202` with status `queued`; a second report is refused while one for the same assessment is being generated. The download returns the stored PDF only when its size and SHA-256 match the row; otherwise the report is marked `missing` and the request fails with `409`. The storage key is never returned.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /reports` | List the organization's reports | `report.read` | `viewer` | — | `200` `Page[ReportOut]` | — | `scan_id`, `status`, `limit`, `offset` |
| `POST /reports` | Request a PDF report of an assessment | `report.create` | `analyst` | required | `202` `ReportOut` | `CreateReportRequest` | — |
| `GET /reports/{report_id}` | Read one report | `report.read` | `viewer` | — | `200` `ReportOut` | — | — |
| `GET /reports/{report_id}/download` | Download a report's PDF | `report.download` | `viewer` | — | `200` `application/pdf` | — | — |

### Dashboard

Three read routes that share one rate-limit allowance. The summary's `range` applies to the number of assessments created inside it; every other number is the current state. No response contains evidence, a triage note, an actor, or audit content.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /dashboard/severity-distribution` | Read the organization's open risk by severity | `dashboard.read` | `viewer` | — | `200` `SeverityDistributionOut` | — | — |
| `GET /dashboard/summary` | Read the organization's dashboard summary | `dashboard.read` | `viewer` | — | `200` `DashboardSummaryOut` | — | `range` |
| `GET /dashboard/trends` | Read the organization's posture trend and assessment history | `dashboard.read` | `viewer` | — | `200` `DashboardTrendsOut` | — | `range` |

### Monitoring

A schedule belongs to one verified asset. The worker starts the assessment when it is due, so no route here contacts a target. The first assessment is one full period after the schedule was set or changed. Repeating a `PUT` changes nothing. `latest` and `previous` are the asset's two latest completed assessments, scheduled or not. An organization can have `MONITOR_MAX_PER_ORGANIZATION` (25) schedules; one more answers `409` `monitor_limit_reached`. An asset that is not verified answers `409` `asset_not_verified`, and a caller without a verified email address gets `403` `email_not_verified`.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /monitors` | List the organization's schedules | `monitor.read` | `viewer` | — | `200` `Page[MonitorOut]` | — | `limit`, `offset` |
| `PUT /assets/{asset_id}/monitor` | Schedule an asset's assessments | `monitor.manage` | `analyst` | required | `200` `MonitorOut` | `SetMonitorRequest` | — |
| `DELETE /assets/{asset_id}/monitor` | Remove an asset's schedule | `monitor.manage` | `analyst` | required | `204` | — | — |

### Infrastructure

The servers behind the organization's assets, by hostname, as the latest completed assessment whose scope held the hostname saw them. The route reads stored assessments and contacts no target. Assessments contact ports 80 and 443 only. `snapshot` is null when that assessment has no record of the server, which is the case for one that ran before the record existed. `changes` compares it with the assessment before, whose time is `compared_with`; something that either of them could not determine is not a change.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /infrastructure` | List the servers behind the organization's assets | `component.read` | `viewer` | — | `200` `Page[InfrastructureHostOut]` | — | `limit`, `offset` |

### AI analyst

An analysis explains the open and in-progress findings of an asset's latest completed assessment and puts them in the order to fix them. The worker asks the AI service, so no route here contacts it: poll `GET /ai/analyses/{analysis_id}` until `status` is `ready` or `failed`. `POST` answers `409` with `ai_not_configured` when the operator has not set the analyst up, `scan_not_completed`, `scan_not_latest` when the asset has a newer completed assessment, `no_open_findings`, or `analysis_in_progress`. It is limited to `AI_RATE_LIMIT_PER_DAY` (10) requests per organization in 24 hours. `result` covers the 50 most severe findings; `findings_total` counts all of them. `error` is a reason such as `not_configured`, `provider_busy`, or `invalid_answer`.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /ai/status` | Read whether the AI analyst is set up | `analysis.read` | `viewer` | — | `200` `AiStatusOut` | — | — |
| `GET /ai/analyses` | List the organization's analyses | `analysis.read` | `viewer` | — | `200` `Page[AnalysisSummaryOut]` | — | `limit`, `offset` |
| `GET /ai/analyses/{analysis_id}` | Read one analysis | `analysis.read` | `viewer` | — | `200` `AnalysisOut` | — | — |
| `POST /ai/analyses` | Request an explanation of an assessment's findings | `analysis.create` | `analyst` | required | `202` `AnalysisOut` | `CreateAnalysisRequest` | — |

### Notifications

Each notification belongs to one member of one organization, and only that member can read or mark it. The kinds are `asset_verified`, `scan_completed`, `scan_failed`, `scan_cancelled`, `critical_finding`, `monitor_changes`, `report_ready`, `report_failed`, `ai_analysis_ready`, and `ai_analysis_failed`; a scheduled assessment writes `monitor_changes` in place of `scan_completed`, and only when its findings differ from the assessment before it; `critical_finding` is written once, when an assessment is the first to report a critical finding. `GET /notifications` is newest first and carries `unread_count` for the whole feed. Marking a notification that is already read changes nothing. The console's bell polls `GET /notifications` once a minute, so that route alone does not count as activity for the idle timeout of the session.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /notifications` | List the caller's notifications | `notification.update` | `viewer` | — | `200` `NotificationPage` | — | `unread`, `limit`, `offset` |
| `POST /notifications/read-all` | Mark all of the caller's notifications as read | `notification.update` | `viewer` | required | `200` `NotificationsReadOut` | — | — |
| `POST /notifications/{notification_id}/read` | Mark one notification as read | `notification.update` | `viewer` | required | `200` `NotificationOut` | — | — |

### Audit log

Read-only, newest first, for the caller's organization. No route writes, changes, or removes an entry. `created_from` is inclusive, `created_to` is exclusive, and both need a time zone.

| Route | Purpose | Action | Min role | CSRF | Success | Body | Query |
|---|---|---|---|---|---|---|---|
| `GET /audit-logs` | List the organization's audit log | `audit.read` | `admin` | — | `200` `Page[AuditLogOut]` | — | `action`, `actor_user_id`, `resource_type`, `resource_id`, `created_from`, `created_to`, `limit`, `offset` |

## Query parameters

`limit` and `offset` are the page parameters of `PageParams` and are accepted by every list route. The other parameters are listed with the description the OpenAPI document gives.

| Route | Parameter | Type | Default | Meaning |
|---|---|---|---|---|
| `GET /ai/analyses` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /ai/analyses` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /assets` | `type` | enum: `website`, `web_application` or null | — | Filter by asset type. |
| `GET /assets` | `status` | enum: `pending_verification`, `verified`, `revoked` or null | — | Filter by verification status. |
| `GET /assets` | `search` | string (max 200) or null | — | Match part of the hostname or name. |
| `GET /assets` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /assets` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /assets/{asset_id}/components` | `current` | boolean or null | — | Only components detected (or no longer detected) in the asset's latest assessment. |
| `GET /assets/{asset_id}/components` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /assets/{asset_id}/components` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /assets/{asset_id}/scans` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /assets/{asset_id}/scans` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /assets/{asset_id}/verifications` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /assets/{asset_id}/verifications` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /audit-logs` | `action` | string (max 80) or null | — | Filter by action, such as `auth.login`. |
| `GET /audit-logs` | `actor_user_id` | string (uuid) or null | — | Only entries of this user. |
| `GET /audit-logs` | `resource_type` | string (max 60) or null | — | Filter by resource type. |
| `GET /audit-logs` | `resource_id` | string (uuid) or null | — | Only entries about this resource. |
| `GET /audit-logs` | `created_from` | string (date-time) or null | — | Only entries at or after this time. |
| `GET /audit-logs` | `created_to` | string (date-time) or null | — | Only entries before this time. |
| `GET /audit-logs` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /audit-logs` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /dashboard/summary` | `range` | enum: `7d`, `30d`, `90d`, `all` | `30d` | The time range: `7d`, `30d` (default), `90d`, or `all`. Boundaries are UTC. |
| `GET /dashboard/trends` | `range` | enum: `7d`, `30d`, `90d`, `all` | `30d` | The time range: `7d`, `30d` (default), `90d`, or `all`. Boundaries are UTC. |
| `GET /findings` | `severity` | enum: `critical`, `high`, `medium`, `low`, `info` or null | — | Filter by severity. |
| `GET /findings` | `triage_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` or null | — | Filter by triage status. |
| `GET /findings` | `asset_id` | string (uuid) or null | — | Only findings of this asset. |
| `GET /findings` | `detected_in_latest` | boolean or null | — | Only findings detected (or not detected) in the asset's latest assessment. |
| `GET /findings` | `rule_id` | string (max 20) or null | — | Filter by rule id. |
| `GET /findings` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /findings` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /findings/summary` | `asset_id` | string (uuid) or null | — | Narrow the counts to this asset. |
| `GET /findings/{finding_id}/events` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /findings/{finding_id}/events` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /notifications` | `unread` | boolean or null | — | Only unread (or only read) notifications. |
| `GET /notifications` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /notifications` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /infrastructure` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /infrastructure` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /organizations/current/members` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /organizations/current/members` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /reports` | `scan_id` | string (uuid) or null | — | Only the reports of this assessment. |
| `GET /reports` | `status` | enum: `queued`, `generating`, `ready`, `failed`, `missing` or null | — | Only the reports in this status. |
| `GET /reports` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /reports` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /scans` | `status` | enum: `queued`, `running`, `completed`, `failed`, `cancelled` or null | — | Filter by scan status. |
| `GET /scans` | `asset_id` | string (uuid) or null | — | Only scans whose scope contains this asset. |
| `GET /scans` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /scans` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |
| `GET /scans/{scan_id}/findings` | `limit` | integer (1–100) | `20` | Page size, 1 to 100. |
| `GET /scans/{scan_id}/findings` | `offset` | integer (min 0) | `0` | Rows to skip, 0 or more. |

## Notes on selected fields

- `FindingOut.evidence` is the structured evidence the check captured. It is redacted and size-bounded before it is stored, and it is rendered as text, never as markup.
- `FindingOut.references` holds the rule's references as `{name, url}` objects.
- `ScanDetailOut.configuration` is the assessment's configuration as stored when it was created: the hostnames, the asset ids, and the limits (base and extra-host timeouts, maximum redirects, maximum body size). `summary` is the stored result (rule catalog version, start and end, duration, request counts, per-host outcome, finding counts, and the posture score); `observations` is a bounded list (at most 500 entries and 256 KiB; when entries are dropped, a final `truncated` entry says how many).
- `ReportOut` never includes the storage key. `retention_until` is when the operator's retention command removes the report with its assessment. It is recorded when the report is requested; the command applies the period configured when it runs.
- `ChallengeOut.value` is the only place the challenge value is ever returned. `VerificationOut` has neither the value nor its hash.
- `MeOut.permissions` is the list of action codes the caller's role may perform. The frontend uses it to hide controls; the API enforces the same matrix on every request.

## Models

The 68 schemas of the OpenAPI document, with their fields as the application declares them. `HTTPValidationError` and `ValidationError` are FastAPI's default models for a validation error; the application's own `422` body is the error envelope described above, with the problems in `error.details.errors`.

### ActivityItem

| Field | Type | Required | Default |
|---|---|---|---|
| `kind` | enum: `assessment_requested`, `assessment_started`, `assessment_completed`, `assessment_failed`, `assessment_cancelled`, `finding_triaged`, `finding_evidence_changed` | yes | — |
| `at` | string (date-time) | yes | — |
| `scan_id` | string (uuid) or null | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `asset_hostname` | string | yes | — |
| `asset_deleted` | boolean | yes | — |
| `finding_id` | string (uuid) or null | yes | — |
| `finding_title` | string or null | yes | — |
| `severity` | enum: `critical`, `high`, `medium`, `low`, `info` or null | yes | — |
| `previous_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` or null | yes | — |
| `new_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` or null | yes | — |

### AiStatusOut

| Field | Type | Required | Default |
|---|---|---|---|
| `available` | boolean | yes | — |

### AnalysisItem

| Field | Type | Required | Default |
|---|---|---|---|
| `finding_id` | string (uuid) | yes | — |
| `title` | string | yes | — |
| `severity` | enum: `critical`, `high`, `medium`, `low`, `info` | yes | — |
| `hostname` | string | yes | — |
| `explanation` | string | yes | — |
| `impact` | string | yes | — |
| `steps` | array of string | yes | — |

### AnalysisOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `scan_id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `hostname` | string | yes | — |
| `status` | enum: `queued`, `running`, `ready`, `failed` | yes | — |
| `error` | string or null | yes | — |
| `model` | string or null | yes | — |
| `created_at` | string (date-time) | yes | — |
| `completed_at` | string (date-time) or null | yes | — |
| `result` | `AnalysisResult` or null | yes | — |

### AnalysisResult

| Field | Type | Required | Default |
|---|---|---|---|
| `summary` | string | yes | — |
| `findings_total` | integer | yes | — |
| `findings` | array of `AnalysisItem` | yes | — |

### AnalysisSummaryOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `scan_id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `hostname` | string | yes | — |
| `status` | enum: `queued`, `running`, `ready`, `failed` | yes | — |
| `error` | string or null | yes | — |
| `model` | string or null | yes | — |
| `created_at` | string (date-time) | yes | — |
| `completed_at` | string (date-time) or null | yes | — |

### AssessmentBucket

| Field | Type | Required | Default |
|---|---|---|---|
| `start` | string (date) | yes | — |
| `end` | string (date) | yes | — |
| `queued` | integer | yes | — |
| `running` | integer | yes | — |
| `completed` | integer | yes | — |
| `failed` | integer | yes | — |
| `cancelled` | integer | yes | — |

### AssessmentCounts

| Field | Type | Required | Default |
|---|---|---|---|
| `total` | integer | yes | — |
| `in_range` | integer | yes | — |
| `by_status` | object | yes | — |

### AssessmentHistory

| Field | Type | Required | Default |
|---|---|---|---|
| `bucket` | enum: `day`, `week` | yes | — |
| `buckets` | array of `AssessmentBucket` | yes | — |
| `truncated` | boolean | yes | — |

### AssetComponentOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `scan_id` | string (uuid) | yes | — |
| `category` | string | yes | — |
| `name` | string | yes | — |
| `version` | string or null | yes | — |
| `detection_source` | string | yes | — |
| `evidence` | object | yes | — |
| `first_seen_at` | string (date-time) | yes | — |
| `last_seen_at` | string (date-time) | yes | — |
| `current` | boolean | yes | — |

### AssetCounts

| Field | Type | Required | Default |
|---|---|---|---|
| `total` | integer | yes | — |
| `verified` | integer | yes | — |
| `pending_verification` | integer | yes | — |
| `revoked` | integer | yes | — |

### AssetOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `type` | enum: `website`, `web_application` | yes | — |
| `name` | string | yes | — |
| `hostname` | string | yes | — |
| `scheme` | enum: `http`, `https` | yes | — |
| `notes` | string or null | yes | — |
| `verification_status` | enum: `pending_verification`, `verified`, `revoked` | yes | — |
| `verification_method` | enum: `dns_txt`, `http_file` or null | yes | — |
| `verified_at` | string (date-time) or null | yes | — |
| `verification_id` | string (uuid) or null | yes | — |
| `scannable` | boolean | yes | — |
| `attested_by_user_id` | string (uuid) or null | yes | — |
| `attested_at` | string (date-time) or null | yes | — |
| `attestation_version` | string or null | yes | — |
| `created_at` | string (date-time) | yes | — |
| `updated_at` | string (date-time) | yes | — |

### AuditLogOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `action` | string | yes | — |
| `actor_user_id` | string (uuid) or null | yes | — |
| `actor_role` | string or null | yes | — |
| `resource_type` | string or null | yes | — |
| `resource_id` | string (uuid) or null | yes | — |
| `ip_address` | string or null | yes | — |
| `user_agent` | string or null | yes | — |
| `metadata` | object | yes | — |
| `source` | string | yes | — |
| `created_at` | string (date-time) | yes | — |

### CertificateOut

| Field | Type | Required | Default |
|---|---|---|---|
| `subject` | string | yes | — |
| `issuer` | string | yes | — |
| `not_before` | string (date-time) | yes | — |
| `not_after` | string (date-time) | yes | — |
| `fingerprint_sha256` | string | yes | — |

### ChallengeOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `method` | enum: `dns_txt`, `http_file` | yes | — |
| `status` | enum: `pending`, `verified`, `failed`, `expired`, `superseded`, `cancelled` | yes | — |
| `record_name` | string or null | yes | — |
| `file_url` | string or null | yes | — |
| `value` | string | yes | — |
| `issued_at` | string (date-time) | yes | — |
| `expires_at` | string (date-time) | yes | — |
| `instructions` | string | yes | — |

### ChangePasswordRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `current_password` | string (min 1, max 256) | yes | — |
| `new_password` | string (min 1, max 256) | yes | — |

### CreateAnalysisRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `scan_id` | string (uuid) | yes | — |

### CreateAssetRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `type` | enum: `website`, `web_application` | yes | — |
| `hostname` | string | yes | — |
| `scheme` | enum: `http`, `https` | no | `https` |
| `name` | string (min 1, max 200) or null | no | — |
| `notes` | string (max 2000) or null | no | — |
| `authorization_attestation` | boolean | yes | — |

### CreateReportRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `scan_id` | string (uuid) | yes | — |

### CreateScanRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `asset_id` | string (uuid) | yes | — |
| `additional_asset_ids` | array of string (uuid) | no | — |

### CurrentPosture

| Field | Type | Required | Default |
|---|---|---|---|
| `score` | integer | yes | — |
| `provisional` | boolean | yes | — |
| `formula` | string | yes | — |

### DashboardSummaryOut

| Field | Type | Required | Default |
|---|---|---|---|
| `range` | enum: `7d`, `30d`, `90d`, `all` | yes | — |
| `from` | string (date-time) | yes | — |
| `to` | string (date-time) | yes | — |
| `generated_at` | string (date-time) | yes | — |
| `has_assessments` | boolean | yes | — |
| `assets` | `AssetCounts` | yes | — |
| `assessments` | `AssessmentCounts` | yes | — |
| `findings` | `FindingOverview` | yes | — |
| `recent_activity` | array of `ActivityItem` | yes | — |

### DashboardTrendsOut

| Field | Type | Required | Default |
|---|---|---|---|
| `range` | enum: `7d`, `30d`, `90d`, `all` | yes | — |
| `from` | string (date-time) | yes | — |
| `to` | string (date-time) | yes | — |
| `posture` | `PostureTrend` | yes | — |
| `assessments` | `AssessmentHistory` | yes | — |

### DeleteOrganizationRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `password` | string (min 1, max 256) | yes | — |
| `slug` | string | yes | — |

### EmailRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `email` | string (email) | yes | — |

### FindingCountsOut

| Field | Type | Required | Default |
|---|---|---|---|
| `by_triage_status` | object | yes | — |
| `open_risk` | `SeverityCounts` | yes | — |
| `not_detected_in_latest` | `SeverityCounts` | yes | — |
| `from_deleted_assets` | integer | yes | — |
| `posture_score` | integer | yes | — |
| `provisional` | boolean | yes | — |
| `formula` | string | yes | — |

### FindingEventOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `finding_id` | string (uuid) | yes | — |
| `event_type` | string | yes | — |
| `previous_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` or null | yes | — |
| `new_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` or null | yes | — |
| `note` | string or null | yes | — |
| `actor_user_id` | string (uuid) or null | yes | — |
| `created_at` | string (date-time) | yes | — |

### FindingOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `asset_hostname` | string | yes | — |
| `asset_deleted` | boolean | yes | — |
| `rule_id` | string | yes | — |
| `rule_version` | string | yes | — |
| `severity` | enum: `critical`, `high`, `medium`, `low`, `info` | yes | — |
| `evidence_status` | enum: `evidence_confirmed`, `version_indicator`, `informational` | yes | — |
| `triage_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` | yes | — |
| `title` | string | yes | — |
| `detected_in_latest` | boolean | yes | — |
| `first_seen_at` | string (date-time) | yes | — |
| `last_seen_at` | string (date-time) | yes | — |
| `triaged_at` | string (date-time) or null | yes | — |
| `description` | string | yes | — |
| `evidence` | object | yes | — |
| `remediation` | string | yes | — |
| `verification_steps` | string | yes | — |
| `references` | array | yes | — |
| `triage_note` | string or null | yes | — |
| `triaged_by_user_id` | string (uuid) or null | yes | — |
| `first_scan_id` | string (uuid) | yes | — |
| `last_scan_id` | string (uuid) | yes | — |
| `created_at` | string (date-time) | yes | — |
| `updated_at` | string (date-time) | yes | — |

### FindingOverview

| Field | Type | Required | Default |
|---|---|---|---|
| `confirmed` | integer | yes | — |
| `critical_risks` | integer | yes | — |
| `open_risk_total` | integer | yes | — |
| `posture_score` | integer | yes | — |
| `provisional` | boolean | yes | — |
| `formula` | string | yes | — |

### FindingSummaryOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `asset_hostname` | string | yes | — |
| `asset_deleted` | boolean | yes | — |
| `rule_id` | string | yes | — |
| `rule_version` | string | yes | — |
| `severity` | enum: `critical`, `high`, `medium`, `low`, `info` | yes | — |
| `evidence_status` | enum: `evidence_confirmed`, `version_indicator`, `informational` | yes | — |
| `triage_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` | yes | — |
| `title` | string | yes | — |
| `detected_in_latest` | boolean | yes | — |
| `first_seen_at` | string (date-time) | yes | — |
| `last_seen_at` | string (date-time) | yes | — |
| `triaged_at` | string (date-time) or null | yes | — |

### HTTPValidationError

| Field | Type | Required | Default |
|---|---|---|---|
| `detail` | array of `ValidationError` | no | — |

### InfrastructureChangeOut

| Field | Type | Required | Default |
|---|---|---|---|
| `kind` | enum: `addresses`, `ports`, `certificate`, `tls_versions` | yes | — |
| `removed` | array of string | yes | — |
| `added` | array of string | yes | — |

### InfrastructureHostOut

| Field | Type | Required | Default |
|---|---|---|---|
| `asset_id` | string (uuid) | yes | — |
| `asset_name` | string | yes | — |
| `hostname` | string | yes | — |
| `scan_id` | string (uuid) or null | yes | — |
| `assessed_at` | string (date-time) or null | yes | — |
| `snapshot` | `SnapshotOut` or null | yes | — |
| `compared_with` | string (date-time) or null | yes | — |
| `changes` | array of `InfrastructureChangeOut` | yes | — |
| `technologies` | array of `TechnologyOut` | yes | — |

### IssueChallengeRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `method` | enum: `dns_txt`, `http_file` | yes | — |

### LoginRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `email` | string (email) | yes | — |
| `password` | string (min 1, max 256) | yes | — |

### MeOut

| Field | Type | Required | Default |
|---|---|---|---|
| `user` | `UserOut` | yes | — |
| `organization` | `OrganizationOut` | yes | — |
| `role` | `Role` | yes | — |
| `permissions` | array of string | yes | — |
| `session_id` | string (uuid) | yes | — |
| `csrf_token` | string | yes | — |

### MemberOut

| Field | Type | Required | Default |
|---|---|---|---|
| `user_id` | string (uuid) | yes | — |
| `email` | string | yes | — |
| `full_name` | string or null | yes | — |
| `role` | `Role` | yes | — |
| `joined_at` | string (date-time) | yes | — |

### MessageOut

| Field | Type | Required | Default |
|---|---|---|---|
| `message` | string | yes | — |

### MonitorAssessmentOut

| Field | Type | Required | Default |
|---|---|---|---|
| `scan_id` | string (uuid) | yes | — |
| `finished_at` | string (date-time) or null | yes | — |
| `posture_score` | integer or null | yes | — |
| `findings` | integer or null | yes | — |
| `new` | integer or null | yes | — |
| `returned` | integer or null | yes | — |
| `no_longer_detected` | integer or null | yes | — |

`returned` and `no_longer_detected` are null for an assessment stored before they were recorded.

### MonitorOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `asset_name` | string | yes | — |
| `hostname` | string | yes | — |
| `asset_verified` | boolean | yes | — |
| `frequency` | enum: `daily`, `weekly`, `monthly` | yes | — |
| `next_run_at` | string (date-time) | yes | — |
| `last_run_at` | string (date-time) or null | yes | — |
| `last_outcome` | enum: `queued`, `already_active`, `asset_not_verified` or null | yes | — |
| `latest` | `MonitorAssessmentOut` or null | yes | — |
| `previous` | `MonitorAssessmentOut` or null | yes | — |
| `created_at` | string (date-time) | yes | — |
| `updated_at` | string (date-time) | yes | — |

### NotificationOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `type` | string | yes | — |
| `title` | string | yes | — |
| `body` | string or null | yes | — |
| `payload` | object | yes | — |
| `read_at` | string (date-time) or null | yes | — |
| `created_at` | string (date-time) | yes | — |

### NotificationPage

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `NotificationOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |
| `unread_count` | integer | yes | — |

### NotificationsReadOut

| Field | Type | Required | Default |
|---|---|---|---|
| `updated` | integer | yes | — |
| `unread_count` | integer | yes | — |

### OrganizationOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `name` | string | yes | — |
| `slug` | string | yes | — |
| `created_at` | string (date-time) | yes | — |
| `updated_at` | string (date-time) | yes | — |

### Page[AnalysisSummaryOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `AnalysisSummaryOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[AssetComponentOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `AssetComponentOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[AssetOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `AssetOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[AuditLogOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `AuditLogOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[FindingEventOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `FindingEventOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[FindingSummaryOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `FindingSummaryOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[InfrastructureHostOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `InfrastructureHostOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[MemberOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `MemberOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[MonitorOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `MonitorOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[ReportOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `ReportOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[ScanOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `ScanOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### Page[VerificationOut]

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `VerificationOut` | yes | — |
| `total` | integer | yes | — |
| `limit` | integer | yes | — |
| `offset` | integer | yes | — |

### PortOut

| Field | Type | Required | Default |
|---|---|---|---|
| `port` | integer | yes | — |
| `state` | enum: `open`, `closed`, `unknown` | yes | — |

### PosturePoint

| Field | Type | Required | Default |
|---|---|---|---|
| `scan_id` | string (uuid) | yes | — |
| `finished_at` | string (date-time) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `asset_hostname` | string | yes | — |
| `asset_deleted` | boolean | yes | — |
| `score` | integer | yes | — |

### PostureTrend

| Field | Type | Required | Default |
|---|---|---|---|
| `current` | `CurrentPosture` | yes | — |
| `points` | array of `PosturePoint` | yes | — |
| `truncated` | boolean | yes | — |

### RegisterRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `email` | string (email) | yes | — |
| `password` | string (min 1, max 256) | yes | — |
| `full_name` | string (min 1, max 200) | yes | — |
| `organization_name` | string (min 1, max 200) | yes | — |

### ReportOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `organization_id` | string (uuid) | yes | — |
| `scan_id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `requested_by_user_id` | string (uuid) or null | yes | — |
| `type` | constant `assessment` | yes | — |
| `status` | enum: `queued`, `generating`, `ready`, `failed`, `missing` | yes | — |
| `size_bytes` | integer or null | yes | — |
| `sha256` | string or null | yes | — |
| `generator` | string | yes | — |
| `error` | string or null | yes | — |
| `retention_until` | string (date-time) or null | yes | — |
| `generated_at` | string (date-time) or null | yes | — |
| `created_at` | string (date-time) | yes | — |
| `updated_at` | string (date-time) | yes | — |

### ResetPasswordRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `token` | string (min 16, max 256) | yes | — |
| `new_password` | string (min 1, max 256) | yes | — |

### Role

Enum: `viewer`, `analyst`, `admin`, `owner`.

### ScanDetailOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `organization_id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `requested_by_user_id` | string (uuid) or null | yes | — |
| `status` | enum: `queued`, `running`, `completed`, `failed`, `cancelled` | yes | — |
| `cancel_requested_at` | string (date-time) or null | yes | — |
| `configuration` | object | yes | — |
| `summary` | object or null | yes | — |
| `observations` | array | yes | — |
| `error` | string or null | yes | — |
| `started_at` | string (date-time) or null | yes | — |
| `finished_at` | string (date-time) or null | yes | — |
| `created_at` | string (date-time) | yes | — |
| `updated_at` | string (date-time) | yes | — |
| `scope` | array of `ScanScopeOut` | yes | — |
| `jobs` | array of `ScanJobOut` | yes | — |
| `progress` | `ScanProgress` | yes | — |

### ScanJobOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `hostname` | string | yes | — |
| `check_group` | enum: `https`, `tls`, `headers`, `cookies`, `content`, `metadata`, `dns` | yes | — |
| `status` | enum: `queued`, `running`, `completed`, `failed`, `skipped`, `not_assessed` | yes | — |
| `attempt` | integer | yes | — |
| `started_at` | string (date-time) or null | yes | — |
| `finished_at` | string (date-time) or null | yes | — |
| `duration_ms` | integer or null | yes | — |
| `error` | string or null | yes | — |

### ScanOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `organization_id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `requested_by_user_id` | string (uuid) or null | yes | — |
| `status` | enum: `queued`, `running`, `completed`, `failed`, `cancelled` | yes | — |
| `cancel_requested_at` | string (date-time) or null | yes | — |
| `configuration` | object | yes | — |
| `summary` | object or null | yes | — |
| `observations` | array | yes | — |
| `error` | string or null | yes | — |
| `started_at` | string (date-time) or null | yes | — |
| `finished_at` | string (date-time) or null | yes | — |
| `created_at` | string (date-time) | yes | — |
| `updated_at` | string (date-time) | yes | — |

### ScanProgress

| Field | Type | Required | Default |
|---|---|---|---|
| `total` | integer | yes | — |
| `queued` | integer | yes | — |
| `running` | integer | yes | — |
| `completed` | integer | yes | — |
| `failed` | integer | yes | — |
| `skipped` | integer | yes | — |
| `not_assessed` | integer | yes | — |

### ScanScopeOut

| Field | Type | Required | Default |
|---|---|---|---|
| `asset_id` | string (uuid) | yes | — |
| `hostname` | string | yes | — |
| `role` | enum: `primary`, `additional` | yes | — |

### SessionListOut

| Field | Type | Required | Default |
|---|---|---|---|
| `items` | array of `SessionOut` | yes | — |

### SessionOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `created_at` | string (date-time) | yes | — |
| `last_seen_at` | string (date-time) | yes | — |
| `expires_at` | string (date-time) | yes | — |
| `ip_address` | string or null | yes | — |
| `user_agent` | string or null | yes | — |
| `current` | boolean | yes | — |

### SetMonitorRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `frequency` | enum: `daily`, `weekly`, `monthly` | yes | — |

### SeverityCounts

| Field | Type | Required | Default |
|---|---|---|---|
| `critical` | integer | yes | — |
| `high` | integer | yes | — |
| `medium` | integer | yes | — |
| `low` | integer | yes | — |
| `info` | integer | yes | — |

### SeverityDistributionOut

| Field | Type | Required | Default |
|---|---|---|---|
| `total` | integer | yes | — |
| `rows` | array of `SeverityRow` | yes | — |
| `provisional` | boolean | yes | — |

### SeverityRow

| Field | Type | Required | Default |
|---|---|---|---|
| `severity` | enum: `critical`, `high`, `medium`, `low`, `info` | yes | — |
| `count` | integer | yes | — |
| `share` | number | yes | — |

### SnapshotOut

| Field | Type | Required | Default |
|---|---|---|---|
| `addresses` | array of string | yes | — |
| `ports` | array of `PortOut` | yes | — |
| `certificate` | `CertificateOut` or null | yes | — |
| `tls_versions` | array of string | yes | — |
| `tls_versions_unknown` | array of string | yes | — |

### TechnologyOut

| Field | Type | Required | Default |
|---|---|---|---|
| `category` | string | yes | — |
| `name` | string | yes | — |
| `version` | string or null | yes | — |

### TokenRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `token` | string (min 16, max 256) | yes | — |

### TriageFindingRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `triage_status` | enum: `open`, `in_progress`, `accepted`, `false_positive`, `resolved` | yes | — |
| `triage_note` | string (max 2000) or null | yes | — |

### UpdateAssetRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `name` | string (min 1, max 200) or null | no | — |
| `type` | enum: `website`, `web_application` or null | no | — |
| `notes` | string (max 2000) or null | no | — |
| `hostname` | string or null | no | — |
| `scheme` | enum: `http`, `https` or null | no | — |

### UpdateOrganizationRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `name` | string (min 1, max 200) or null | no | — |
| `slug` | string or null | no | — |

### UpdateProfileRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `full_name` | string (min 1, max 200) | yes | — |

### UserOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `email` | string | yes | — |
| `full_name` | string or null | yes | — |
| `email_verified` | boolean | yes | — |
| `created_at` | string (date-time) | yes | — |

### ValidationError

| Field | Type | Required | Default |
|---|---|---|---|
| `loc` | array of string or integer | yes | — |
| `msg` | string | yes | — |
| `type` | string | yes | — |
| `input` | object | no | — |
| `ctx` | object | no | — |

### VerificationAttemptOut

| Field | Type | Required | Default |
|---|---|---|---|
| `outcome` | constant `verified` | yes | — |
| `asset` | `AssetOut` | yes | — |
| `verification` | `VerificationOut` | yes | — |

### VerificationOut

| Field | Type | Required | Default |
|---|---|---|---|
| `id` | string (uuid) | yes | — |
| `asset_id` | string (uuid) | yes | — |
| `method` | enum: `dns_txt`, `http_file` | yes | — |
| `status` | enum: `pending`, `verified`, `failed`, `expired`, `superseded`, `cancelled` | yes | — |
| `record_name` | string or null | yes | — |
| `file_url` | string or null | yes | — |
| `issued_at` | string (date-time) | yes | — |
| `expires_at` | string (date-time) | yes | — |
| `verified_at` | string (date-time) or null | yes | — |
| `attempt_count` | integer | yes | — |
| `attempts_remaining` | integer | yes | — |
| `failure_reason` | string or null | yes | — |
| `evidence` | object or null | yes | — |

### VerifyAssetRequest

| Field | Type | Required | Default |
|---|---|---|---|
| `verification_id` | string (uuid) | yes | — |

## Deferred routes

The roadmap (`docs/01` §5.5) names routes that belong to later phases. They are not reserved paths: a request to one of them is a `404`.

| Route | Phase | State |
|---|---|---|
| `/ai/analyze` | 3 | Delivered as `/ai/analyses` |
| CVE intelligence routes; infrastructure scanning beyond `GET /infrastructure` | 2 | Deferred |
| Invitations | 4 | Deferred |

## Regenerating this document

The route table, the query-parameter table, and the model appendix were produced by a script outside the repository (decision D5(a) of `docs/09-wp12-documentation-runbook-and-acceptance.md`). The route table can be printed from `backend/` with:

```bash
cd backend
APP_ENV=test DATABASE_URL='postgresql+psycopg://placeholder@127.0.0.1/placeholder' \
  ./.venv/bin/python -c "
from app.main import app
from app.core.permissions import MINIMUM_ROLE, PUBLIC_ROUTES, declared_action
from tests.support.routes import iter_routes
for route in iter_routes(app.routes):
    action = declared_action(route)
    for method in sorted(set(route.methods) - {'HEAD', 'OPTIONS'}):
        key = f'{method} {route.path.replace(\"/api/v1\", \"\", 1)}'
        role = MINIMUM_ROLE[action].value if action else 'public'
        print(method, route.path, key in PUBLIC_ROUTES, action, role, route.summary)
"
```

The document is a copy of the application at the commit that introduced it. When a route or a schema changes, regenerate it; nothing in the test suite compares the two.
