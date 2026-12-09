# WP6: the findings API, triage, finding history, and asset components

WP6 makes the findings that WP5-B stores readable and triageable through the
API: a filterable findings catalog, finding detail with evidence, triage with a
history, the findings of one assessment, the technologies detected on an asset,
and current open-risk counts. It adds no table, no worker, and no change to the
scanner or to the storage model.

**Status: implemented on 2026-12-08, reviewed, and corrected (M1, L1–L5).
Awaiting approval. No commit, push, or pull request has been made.** The plan
and every decision D1–D6 and P1–P3 were approved on 2026-12-08; the review
fixes were approved on the same day. What the implementation decided and what
the tests measured is recorded in "Implementation record" at the end of this
document.

## Mapping to the roadmap

The roadmap in `01-architecture-review-and-phase-1-plan.md` (Section 5.1) calls
this package WP7. Its WP6 ("Celery integration, assessment orchestration, scan
history, progress, cancellation") was implemented and closed as WP5-B
(`03-wp5b-worker-and-scans.md`). The project keeps its own running numbering,
so the next package is called WP6.

| Roadmap (`docs/01`, Section 5.1) | Project package | State |
| --- | --- | --- |
| WP6 — Celery integration, assessment orchestration, scan history, progress, cancellation | WP5-B | complete (`docs/03`) |
| WP7 — Findings API, triage, history, components | **WP6 (this document)** | planned |
| WP8 — Dashboard analytics endpoints | the package after WP6 | planned in `05-wp8-dashboard.md`; not started; depends on WP6 |
| WP9 — PDF reports | a later package | not started; depends on WP6 |

## Objectives

1. A member of an organization can read its findings, their evidence, their
   triage history, the findings of an assessment, and the components detected
   on an asset, and nothing of another organization. The historical findings
   of an asset that was soft-deleted stay readable to the same roles.
2. An analyst or higher can triage a finding with a note. Every change is
   recorded in `finding_events` and in the audit log, in one transaction.
3. `GET /findings/summary` reports organization-scoped counts by severity and
   triage status, the current open-risk counts, and a current provisional
   posture score that respect triage. The per-scan score stored at assessment
   time is never recalculated.
4. A soft-deleted asset stays unusable as an assessment target, and no WP6
   route starts or cancels an assessment.
5. Nothing in the scanner, the worker, the storage model, the role matrix, or
   the existing endpoints changes.

## What must not be rebuilt

| Area | Where | Rule for WP6 |
| --- | --- | --- |
| Finding rows, fingerprint, evidence hash, `detected_in_latest` | `app/modules/scans/persistence.py`, `app/modules/findings/models.py` | read-only use |
| Reopen of a false positive whose evidence changed (`evidence_changed` event) | `app/modules/scans/persistence.py` | unchanged; WP6 writes `triage_changed` events only |
| Component persistence and retirement | `app/modules/scans/persistence.py` | unchanged |
| Role matrix | `app/core/permissions.py` | `finding.read`, `finding.triage`, `component.read` already exist; no new action |
| Route protection, CSRF, minimum role in OpenAPI | `protected()` in `app/core/permissions.py` | reuse |
| Tenant context and row-level security | `app/db/session.py`, migration `0001` | reuse; `findings`, `finding_events`, `asset_components` already carry the `tenant_isolation` policy |
| Audit entries | `app/modules/audit/service.py` | reuse `record()` |
| Pagination | `app/core/pagination.py` | reuse `PageParams` and `Page[T]` |
| Rate limiting | `app/core/rate_limit.py`, `get_limiter` | reuse `enforce()` |
| Error envelope | `app/core/errors.py` | reuse |
| Text bounds | `app/core/constants.py` | `MAX_TEXT_LENGTH` for the note; the scanner's `truncate` is not used (criterion 12) |
| Test fixtures and services | `tests/conftest.py`, `tests/support/` | reuse |

## Endpoints

| Method | Path | Action | CSRF | Response |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/findings` | `finding.read` | — | `Page[FindingSummaryOut]` |
| `GET` | `/api/v1/findings/summary` | `finding.read` | — | `FindingCountsOut` |
| `GET` | `/api/v1/findings/{finding_id}` | `finding.read` | — | `FindingOut` |
| `GET` | `/api/v1/findings/{finding_id}/events` | `finding.read` | — | `Page[FindingEventOut]` |
| `PATCH` | `/api/v1/findings/{finding_id}` | `finding.triage` | required | `FindingOut` |
| `GET` | `/api/v1/scans/{scan_id}/findings` | `scan.read` | — | `Page[FindingSummaryOut]` |
| `GET` | `/api/v1/assets/{asset_id}/components` | `component.read` | — | `Page[AssetComponentOut]` |

- New files: `app/modules/findings/schemas.py`, `service.py`, `router.py`. The
  scan-findings route is mounted under `/api/v1/scans` and the components route
  under `/api/v1/assets`. The routers are included in `app/main.py`.
- `/findings/summary` is declared before `/findings/{finding_id}`, so the fixed
  path is not read as an identifier.
- `GET /findings/summary` declares `finding.read` and applies the same
  organization scoping, row-level security, and read rate-limit bucket as the
  other findings routes.
- The scan-findings route returns the summary schema, like `GET /findings`.
  The evidence and the long texts are read through `GET /findings/{finding_id}`
  (review fix L1).
- The findings routes, the events route, and the scan-findings route keep
  returning the findings of a soft-deleted asset of the caller's organization.
  `GET /assets/{id}/components` is `404` for a soft-deleted asset, like the
  other asset routes.
- No route takes an organization id, and no WP6 route creates or cancels an
  assessment.

### Filters, pagination, and order

| Endpoint | Parameters | Order |
| --- | --- | --- |
| `GET /findings` | `severity`, `triage_status`, `asset_id`, `detected_in_latest`, `rule_id`; `limit` 1–100 (default 20), `offset` ≥ 0 | `last_seen_at` descending, then `id` |
| `GET /findings/{id}/events` | `limit`, `offset` | `created_at` descending, then `id` |
| `GET /scans/{id}/findings` | `limit`, `offset` | severity rank (critical first), then `last_seen_at` descending, then `id` |
| `GET /assets/{id}/components` | `current` (optional boolean); `limit`, `offset` | `category`, then `name` in byte order (`collate("C")`), then `id` |
| `GET /findings/summary` | `asset_id` (optional; narrows the counts to one asset of the caller's organization) | — |

A filter that names an asset of another organization returns an empty page or
zero counts with `200`; it never reveals whether that asset exists. A filter
that names a soft-deleted asset of the caller's own organization is answered
like any other asset.

### Response schemas

- `FindingSummaryOut`: `id`, `asset_id`, `asset_hostname`, `asset_deleted`,
  `rule_id`, `rule_version`, `severity`, `evidence_status`, `triage_status`,
  `title`, `detected_in_latest`, `first_seen_at`, `last_seen_at`, `triaged_at`.
- `FindingOut`: the summary fields plus `description`, `evidence`,
  `remediation`, `verification_steps`, `references`, `triage_note`,
  `triaged_by_user_id`, `first_scan_id`, `last_scan_id`, `created_at`,
  `updated_at`. It is returned by the finding detail and by the triage request;
  the two list routes return `FindingSummaryOut` only.
- `FindingEventOut`: `id`, `finding_id`, `event_type`, `previous_status`,
  `new_status`, `note`, `actor_user_id`, `created_at`.
- `AssetComponentOut`: `id`, `asset_id`, `scan_id`, `category`, `name`,
  `version`, `detection_source`, `evidence`, `first_seen_at`, `last_seen_at`,
  `current`.
- `FindingCountsOut`: the counts by severity and triage status and the current
  score described below.

`asset_deleted` is `true` when the finding's asset was soft-deleted, so that the
interface does not link to an asset that is no longer in the product.

Both list responses omit `evidence`, the triage note, and the long texts, so a
page of 100 findings stays small: 44,046 bytes for 100 findings with 16 KB of
evidence and 2,000-character texts (review fix L1; before it the scan-findings
page was 2,284,346 bytes). Evidence is returned exactly as stored. It is
already truncated (16 KB per finding, 2,000 characters per text value) and
stripped of control characters by the scanner; the API neither renders nor
enriches it.

### Current counts and current posture

`GET /findings/summary` returns the counts of the caller's organization, by
severity and by triage status, optionally narrowed to one of its assets:

| Field | Meaning |
| --- | --- |
| `by_triage_status` | for each of `open`, `in_progress`, `accepted`, `false_positive`, `resolved`: counts by severity (`critical`, `high`, `medium`, `low`, `info`) over the findings with `detected_in_latest = true`; every status and every severity is present, zero-filled |
| `open_risk` | counts by severity for `open` and `in_progress` together, with `detected_in_latest = true`; the sum of those two rows |
| `not_detected_in_latest` | counts by severity for the findings with `detected_in_latest = false` |
| `from_deleted_assets` | number of findings whose asset is soft-deleted; they are included in the counts above and are reported here so that the interface can show them |
| `posture_score` | `posture_score(open_risk)` from `app/scanner/posture.py` |
| `provisional` | `true` |
| `formula` | the published formula from `app/scanner/posture.py` |

`accepted`, `false_positive`, and `resolved` stay visible in `by_triage_status`;
only `open` and `in_progress` form open risk, and `accepted` is never reported
as a false positive. The route declares `finding.read`, scopes every query to
the caller's organization under row-level security, and uses the read
rate-limit bucket. An `asset_id` of another organization returns zero counts
with `200`.

The per-scan `summary.posture_score` written by WP5-B is the result at scan
time. It is immutable and is not recalculated when a finding is triaged.

## Triage

Request body: `{"triage_status": "...", "triage_note": "..." | null}`. The model
is strict and accepts no other field.

- `triage_status` is one of `open`, `in_progress`, `accepted`,
  `false_positive`, `resolved` (`TRIAGE_STATUSES`).
- A note is required when the new status is `false_positive` or `accepted`
  (`422` otherwise).
- The note is plain text. `sanitize_note()` in the findings module removes
  every character of the Unicode categories `Cc` (controls, the C1 controls
  included), `Cf` (format characters: bidirectional overrides, zero-width
  characters, the byte-order mark, the soft hyphen), `Cs` (surrogates), `Co`
  (private use), `Cn` (unassigned), `Zl` and `Zp` (line and paragraph
  separators), turns the tab and every other `Zs` space into one ordinary
  space, cuts the result to 2,000 characters, and trims it. A note that is
  empty after that is no note and does not satisfy the rule above.
- A note longer than 2,000 characters (`MAX_TEXT_LENGTH`) is refused with `422`
  instead of being cut, so a note sent through the API is never shortened
  behind the caller's back. A caller of the service function that passes a
  longer note gets it cut to exactly 2,000 characters, without a marker.
- Both fields are always sent: `triage_note` is a required key that may be
  `null`, and `null` clears the note.
- If the status and the normalized note are both unchanged, the response is
  `200` with the unchanged finding, and no event and no audit row are written.
- Triage applies to every finding the caller can read, including a finding of a
  soft-deleted asset; the rules do not change.
- Otherwise one transaction does all of the following:
  1. locks the finding row (`SELECT … FOR UPDATE`) by organization and id; an
     unknown finding is `404`;
  2. updates `triage_status`, `triage_note`, `triaged_by_user_id`,
     `triaged_at`;
  3. inserts exactly one `finding_events` row: `event_type = 'triage_changed'`,
     `previous_status`, `new_status`, `note`, `actor_user_id`;
  4. appends exactly one audit row with `audit.record()`: action
     `finding.triaged`, `resource_type = 'finding'`, the actor and role, the
     request address and user agent, and metadata with the previous and the new
     status;
  5. commits.

The note is not copied into the audit metadata and is never logged. A later
assessment that sees the same finding with unchanged evidence keeps the triage;
changed evidence reopens a false positive and writes an `evidence_changed`
event (WP5-B).

## Security requirements

- **Tenant isolation.** Every query filters on the caller's organization.
  Row-level security stays enabled and the application role stays
  non-superuser. A finding, scan, or asset of another organization is `404` for
  every role. This holds for soft-deleted assets as well: the findings of
  another organization's deleted asset are `404`, and `GET /findings/summary`
  scopes its counts exactly like the findings list.
- **Authorization.** Every route declares exactly one action through
  `protected(action, …)`. `finding.triage` is analyst or higher; the mutating
  route requires the CSRF header; the OpenAPI description states the minimum
  role.
- **Validation.** Strict Pydantic models; enumerations from
  `app/core/constants.py`; UUID path parameters; pagination capped at 100; the
  note sanitized and capped; no mass assignment.
- **Rate limiting.** The existing limiter is reused through
  `enforce(limiter, bucket=…, identifier=…, limit=settings.…, window_seconds=3600)`.
  Each kind of operation has two limits, and the limits are settings that are
  never written as constants in a route:

  | Setting | Default | Bucket | Key |
  | --- | --- | --- | --- |
  | `FINDINGS_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR` | 600 | `findings.read.member` | `<organization id>:<user id>` |
  | `FINDINGS_READ_RATE_LIMIT_PER_HOUR` | 6,000 | `findings.read` | `<organization id>` |
  | `FINDINGS_TRIAGE_RATE_LIMIT_PER_MEMBER_PER_HOUR` | 120 | `findings.triage.member` | `<organization id>:<user id>` |
  | `FINDINGS_TRIAGE_RATE_LIMIT_PER_HOUR` | 1,200 | `findings.triage` | `<organization id>` |

  The member allowance is checked first and the organization ceiling second.
  One member cannot use up another member's allowance, and the members of an
  organization together cannot exceed its ceiling. `Settings` refuses a member
  limit that is above the organization's limit. The read buckets cover every
  read route of this package, including `GET /findings/summary`, the
  scan-findings route, and the components route; the triage buckets cover the
  `PATCH`. Every request that passes authentication and authorization counts
  once against its member bucket and once against its organization bucket.
  Exceeding a limit is `429` with `Retry-After`, and the error details name the
  bucket that refused. No new dependency.
- **Soft-deleted assets.** The historical findings of a soft-deleted asset stay
  readable to the roles that may read findings, inside the owning organization
  only. A soft-deleted asset cannot become an assessment target: scan creation
  answers `404` for it and the worker re-verifies every asset of the scope
  before any request, as today. WP6 adds no route that starts or cancels an
  assessment.
- **Data exposure.** Evidence is returned as stored and never rendered as
  markup by the API. The triage note is returned in the finding detail, in the
  response to the triage request itself, and in the event history; neither
  list returns it.
- **Audit.** `finding.triaged` is written in the same transaction as the change.
- **Unchanged controls.** No change to the egress policy, the SSRF protections,
  `HttpsFileFetcher`, the worker role, or the scanner.

## Test strategy

| File | What it covers |
| --- | --- |
| `tests/findings/test_finding_api.py` | list filters, pagination, order, detail, events, `404`s, validation errors, read rate limit taken from the settings, member allowance and organization ceiling |
| `tests/findings/test_summary_api.py` | counts by severity and triage status, zero-filled rows, `asset_id` narrowing, the same permission and tenant isolation as the list, `from_deleted_assets`, read rate limit with the member allowance and the organization ceiling |
| `tests/findings/test_triage.py` | every status, required note, sanitizing (a lone surrogate included) and the cap at the API and in the service, unchanged request writes nothing, one event and one audit row in one transaction, rollback writes neither, concurrency, CSRF, `401`/`403`, triage rate limit taken from the settings, member allowance and organization ceiling, an unauthorized request is not counted |
| `tests/findings/test_finding_permissions.py` | every new route against every role, generated from `app.core.permissions` |
| `tests/findings/test_cross_tenant.py` | `404` equivalence, listing isolation, summary counts of another organization, a finding of another organization's soft-deleted asset, row-level security with the application role, no route takes an organization id |
| `tests/findings/test_scan_findings.py` | `last_scan_id` semantics, findings of an older scan, not detected in latest, the summary schema without evidence or note, the evidence through the detail route |
| `tests/findings/test_components_api.py` | list, `current` filter, order, `404` for another organization and for a soft-deleted asset, read rate limit with the member allowance and the organization ceiling |
| `tests/findings/test_current_posture.py` | false positives and resolved excluded from open risk, accepted reported separately, stored per-scan score unchanged |
| `tests/findings/test_deleted_assets.py` | findings, events, summary, and scan findings of a soft-deleted asset stay readable for the same roles; triage still applies; `asset_deleted` is set; the asset cannot start an assessment |

The existing `tests/security/test_route_inventory.py` checks the new routes
without change. Two existing tests list the route paths under `/scans` and
`/assets` exactly; each gained one line naming the new route. The gate
commands stay as in `docs/03`: `ruff format --check`, `ruff check`, `mypy`,
`pytest -q --cov=app` (baseline 1,418 tests, 97 % coverage), `alembic check`,
and `pip-audit` on both requirement files. The roadmap's tenant-authorization
gate (Section 5.8) and criteria 3, 4, and 9 of Section 5.9 apply.

## Acceptance criteria

1. A viewer or higher can list and read the findings, events, scan findings,
   and components of their own organization, including the findings of its
   soft-deleted assets. Another organization's finding, scan, or asset, active
   or soft-deleted, is `404` for every role, and a filter naming another
   organization's asset returns an empty page or zero counts.
2. `GET /findings` filters by severity, triage status, asset, detected in
   latest, and rule id. Pagination is bounded and the order is deterministic.
3. An analyst or higher can triage, including a finding of a soft-deleted
   asset. A viewer gets `403`, a request without the CSRF header gets `403`, an
   unauthenticated request gets `401`, and an invalid status, a missing
   required note, or an oversized note gets `422`.
4. A triage change writes the finding update, exactly one `finding_events` row,
   and exactly one `audit_logs` row in one transaction. A rolled-back change
   writes none, and an unchanged request writes none and returns `200`.
5. `false_positive` and `accepted` require a note, and the note is stored
   sanitized and capped.
6. A false positive stays a false positive across later assessments unless its
   evidence changes (existing WP5-B behaviour, covered by a regression test).
7. `GET /findings/summary` returns organization-scoped counts by severity and
   triage status under `finding.read`, with the same tenant isolation as the
   findings list. It excludes `false_positive` and `resolved` from open risk,
   reports `accepted` separately, counts only findings detected in the latest
   assessment, reports the findings of soft-deleted assets in
   `from_deleted_assets`, and leaves every stored per-scan `posture_score`
   unchanged.
8. `GET /scans/{id}/findings` returns exactly the findings whose `last_scan_id`
   is the scan, and the limitation is documented.
9. By default a member may make 600 read requests and 120 triage updates per
   hour, and an organization 6,000 and 1,200. The limits are read from the
   settings, a request over a limit gets `429` with `Retry-After`, one member
   cannot use up another member's allowance, the members together cannot exceed
   the organization's ceiling, and a test that changes a setting observes the
   new limit.
10. A soft-deleted asset cannot become an assessment target: no WP6 route
    starts or cancels an assessment, scan creation for a deleted asset is
    `404`, and the worker's re-verification still refuses it.
11. The matrix-generated permission tests, the cross-tenant suite, and the
    route-inventory test pass for every new route. The full suite passes,
    coverage does not fall below 97 %, and format, lint, types, `alembic check`,
    and `pip-audit` are clean.
12. No change to the scanner, the worker, the storage model, the role matrix,
    the existing endpoints, the dependencies, or the frontend.

## Out of scope

- Dashboard analytics endpoints (roadmap WP8), PDF reports and the `reports`
  queue (roadmap WP9), frontend pages and API clients (roadmap WP10).
- The notifications API and the notification bell; the audit-log read API and
  its Settings view.
- A per-scan findings snapshot table and historical comparison.
- Any change to asset deletion, the scanner, the worker, or the role matrix.
- Every item in the backlog below.

## Known limitations

- **Scan findings are not a snapshot.** `GET /scans/{id}/findings` returns the
  findings whose `last_scan_id` is the scan. For an older scan the evidence
  shown is the latest observation of the finding, not the observation at that
  time, and a finding seen again in a later scan is listed under the later scan
  only.
- **The stored per-scan posture score does not follow triage.** It is the
  result at scan time. The current score comes from `GET /findings/summary`.
- **Current counts are for the latest assessment.** A finding that is no
  longer detected is counted under `not_detected_in_latest`, not under open
  risk.
- **Accepted findings are not open risk.** They are reported separately and do
  not reduce the current score.
- **Findings of a soft-deleted asset stay until retention.** They remain
  readable, can be triaged, and are included in the summary counts, where
  `from_deleted_assets` reports them. The retention command that removes old
  scans and evidence is a backlog item.
- **No full-text search.** Triage notes and evidence are plain text.

## Decisions

| # | Decision | Status |
| --- | --- | --- |
| D1 | The package keeps the project name WP6 and covers the roadmap's WP7 scope; the mapping above is recorded | approved |
| D2 | The per-scan `posture_score` stays immutable. Current counts exclude `false_positive` and `resolved` from open risk; `accepted` is reported separately | approved |
| D3 | Scan findings use `last_scan_id`; no snapshot table in this package; the limitation is documented | approved |
| D4 | The five schema statuses are supported; a note is required for `false_positive` and `accepted`; an unchanged request writes no event and no audit row; a valid change writes the finding, one event, and one audit row atomically | approved |
| D5 | A modest per-organization rate limit for findings API operations, on the existing limiter, with no new dependency | approved; refined by review fix M1 |
| D6 | The notifications API, the audit-log API, and their frontend views stay outside WP6. An index on `findings.last_scan_id` is added only if query analysis or testing shows a need | approved |
| P1 | `GET /findings/summary` is part of WP6 and returns organization-scoped counts by severity and triage status, with the same permission (`finding.read`), tenant isolation, and read rate-limit bucket as the findings API; the dashboard package reuses the same service function | approved |
| P2 | The rate limits are 600 read requests and 120 triage updates per organization per hour, on the existing limiter, read from settings so that they stay configurable | approved; refined by review fix M1 |
| P3 | The historical findings of a soft-deleted asset stay readable to the same roles inside the organization; a soft-deleted asset cannot become an assessment target; no data of another organization is exposed | approved |

P1 to P3 keep the labels of the reviewed plan. D5 and P2 keep the approved
allowance of 600 reads and 120 triage updates per hour, now for one member.
The review of the implementation found that a single organization key let one
member use up the allowance of every other member for up to an hour (M1). The
approved fix keeps the per-organization structure and adds a per-member
allowance underneath it; the organization ceiling is ten times the member
allowance, so that a team of ten is not refused while each member is still
inside the allowance. The fix is recorded under "Review fixes" in the
implementation record.

The following consequences were recorded with P1 to P3 and can be changed
before implementation:

- Triage still applies to a finding of a soft-deleted asset, under the same
  rules.
- `GET /assets/{id}/components` stays `404` for a soft-deleted asset, like the
  other asset routes; the decision covers findings.
- The summary counts include the findings of soft-deleted assets and report
  their number in `from_deleted_assets`.
- The finding responses carry `asset_deleted`, so that the interface does not
  link to an asset that is no longer in the product.

## Backlog

These items are unchanged and are not addressed by WP6.

- **Ownership verification by HTTP file cannot be exercised end to end in the
  sandbox.** `HttpsFileFetcher` builds its client with
  `EgressPolicy(allowed_ports=frozenset({443}))` and `allow_loopback=False`;
  `EGRESS_ALLOW_LOOPBACK_FOR_TESTS` is read only by the assessment worker, and
  the policy also denies private, documentation, benchmarking, and reserved
  ranges. Unit tests cover the probe with an injected resolver and connect
  function. A separate decision is required.
- **No `/verify-email` page in the frontend**, while the backend builds the
  link as `{APP_BASE_URL}/verify-email?token=…` and `authApi.verifyEmail` is
  unused.
- **Notifications API and bell; audit-log read API and its Settings view** are
  missing (plan decisions 4 and 10).
- **No `retention run` operator command.** The purge function, the roles, and
  the tests exist; the CLI has `db bootstrap`, `outbox latest`, `members`,
  `users create`, and `organizations purge` only.
- **Documentation gaps.** `docs/01` Section 8 still says WP3 to WP12 are not
  started. `README.md` is one line. `docs/architecture.md`, `docs/security.md`,
  `docs/rules.md`, `docs/api.md`, `docs/runbook.md`, and the completion report
  do not exist.
- **Frontend gaps.** No scan, findings, or reports pages; no dashboard
  analytics; Recharts and Vitest are not installed; CI runs lint, types, build,
  and audit only.
- **Carried over from WP5-B.** The stale-scan sweep waits for a running
  assessment on a single worker; cancellation is noticed only between check
  groups; assessment of a public domain was not demonstrated.
- **Optional demo seed command** (plan decision 5) is not implemented.

## Implementation order

1. Read schemas, service, and router for findings, events, and the summary;
   tests. Done.
2. Triage; tests. Done.
3. Scan findings and components; tests. Done.
4. Rate-limit settings and `.env.example`; tests. Done.
5. Update this document with the real test results and the final decisions.
   Done.
6. Review fixes M1 and L1–L5; tests; this document. Done.

No commit, push, or pull request is made before the implementation is approved
and reviewed.

## Implementation record

Recorded on 2026-12-08 after the five steps above, and updated after the
review fixes. The implementation is in the working tree; nothing has been
committed or pushed.

### Files

| File | Change |
| --- | --- |
| `backend/app/modules/findings/schemas.py` | new: request and response models, `sanitize_note()`, note normalization |
| `backend/app/modules/findings/service.py` | new: list, detail, history, counts, scan findings, components, triage |
| `backend/app/modules/findings/router.py` | new: the findings router, the two routes mounted under `/scans` and `/assets`, the four rate-limit buckets |
| `backend/app/main.py` | includes the three routers |
| `backend/app/core/config.py` | the four findings rate-limit settings and the validator that keeps a member limit at or below the organization limit |
| `.env.example` | documents the four settings |
| `backend/tests/findings/` | new: `conftest.py` and the nine test files of the test strategy |
| `backend/tests/scans/test_cross_tenant.py`, `backend/tests/assets/test_cross_tenant.py` | one line each: the two lists of route paths now name the new route |

No other tracked file changed. No migration, no dependency, no scanner or
worker file, and no frontend file was touched.

### Measured results

| Gate | Result |
| --- | --- |
| `ruff format --check app tools migrations tests` | clean |
| `ruff check app tools migrations tests` | clean |
| `mypy` | clean (106 source files) |
| `pytest -q --cov=app` | 1,519 passed, 0 failed (baseline 1,418; 101 tests in `tests/findings/`), coverage 97 % |
| `alembic check` | `No new upgrade operations detected.` |
| `pip-audit -r requirements.txt --strict` | no known vulnerabilities |
| `pip-audit -r requirements-dev.txt --strict` | no known vulnerabilities |

These are the results of the run after the review fixes.
`app/modules/findings/models.py`, `schemas.py`, and `router.py` are fully
covered; `service.py` is at 99 % (two branch arcs of the defensive checks that
the database constraints make unreachable).

### Decisions the implementation took

These follow from the approved plan; none changes a decision D1–D6 or P1–P3.

- **Triage body.** `triage_note` is always present in the body and may be
  `null`, which clears the note. A body without the key is `422`. This is the
  literal reading of the body in the Triage section and it makes clearing a
  note an explicit act.
- **Note length.** A note longer than `MAX_TEXT_LENGTH` (2,000 characters) is
  refused with `422`; it is not cut. The stored note therefore never exceeds
  the cap. A direct caller of the service gets a longer note cut to exactly
  2,000 characters, without a marker. A note that is empty after sanitizing
  counts as no note, so it does not satisfy the note rule of `false_positive`
  and `accepted`.
- **No-op.** "Unchanged" compares the requested status and the normalized note
  with what is stored. Sending the stored note again with different
  whitespace or control characters is the same request.
- **Order.** Where the plan says "then `id`", the identifier is ascending.
  Components are ordered by `category` and then `name`, both in byte order
  (`collate("C")`), then `id`.
- **`by_triage_status`.** It is a JSON object keyed by triage status, in the
  order of `TRIAGE_STATUSES`; every status and every severity is present.
- **Rate limits.** The buckets are `findings.read.member` and
  `findings.triage.member` for the member allowance, and `findings.read` and
  `findings.triage` for the organization ceiling. The check is a dependency, so
  it runs after the route's action check (and its CSRF check) and before the
  request's own parameters are validated: every request that passes
  authentication and authorization counts once, whatever its parameters and
  whatever it finds. A `401` or a `403` does not use the allowance; a `404` and
  a `422` do.
- **Service function for the dashboard.** `findings.service.finding_counts()`
  returns the counts for the caller's organization, optionally for one asset;
  the dashboard package (roadmap WP8) calls it directly (P1).
- **Triage lock.** Triage locks the finding row with `SELECT … FOR UPDATE OF
  findings` before it reads the current state, so two requests for the same
  finding are applied one after the other.

### Review fixes

An independent review of the whole WP6 diff on 2026-12-08 reported no high
finding, one medium (M1), five low (L1–L5), and three informational items. The
fixes were approved and applied on the same day.

| # | Finding | Fix | Test |
| --- | --- | --- | --- |
| M1 | One `findings.read` key per organization let one member use up the allowance of every other member for up to an hour | A per-member allowance (`<organization id>:<user id>`) under the organization ceiling, four settings, a member limit above the organization limit is refused | `test_reads_are_limited_per_member_by_the_setting`, `test_one_member_cannot_use_up_another_members_allowance`, `test_the_organization_ceiling_is_shared_by_every_member`; the three triage tests with the same names for analysts |
| L1 | `GET /scans/{id}/findings` returned the full finding detail: 2,284,346 bytes for 100 findings against 44,046 bytes for `GET /findings` | The route returns `Page[FindingSummaryOut]`; the evidence and the long texts are read through the detail route | `test_the_findings_of_a_scan_are_the_ones_last_seen_in_it` checks the summary fields, the absence of the evidence and of the note in the list, and the evidence through `GET /findings/{id}` |
| L2 | The document said that the triage note is returned only in the detail and in the event history, while the `PATCH` response carries it | The sentence was corrected | — |
| L3 | The sanitizer kept the tab, the bidirectional override U+202E, the line separator U+2028, and the zero-width space U+200B | `sanitize_note()` in the findings module; the scanner's `truncate` is untouched (criterion 12) | `test_the_note_cannot_carry_invisible_or_reordering_characters` |
| L4 | A direct call of the service with 2,500 characters stored 2,012, because the shared `truncate` appends a marker | The service stores exactly 2,000 characters, without a marker; the API still refuses a longer note with `422` | `test_the_service_bounds_a_note_that_is_longer_than_the_cap` |
| L5 | The rate-limit tests did not cover two members or an unauthorized request | Tests for the member allowance, the shared ceiling, and a triage request without the CSRF header, which is not counted | the tests named under M1 and `test_only_an_authorized_triage_request_counts` |

The three informational items are unchanged. The scan without scope rows
belongs to WP5-B. The `FindingEventOut` status validation without a database
check constraint stays as it is, because WP6 adds no migration. The counting of
`404` and `422` reads, the fixed window, `Retry-After` as the remaining window,
and the unbounded `offset` are by design.

A lone surrogate cannot be encoded as UTF-8 in a JSON request body. The request
model refuses it with `422` and nothing is written; `sanitize_note()` removes
it as well, and a test calls the function directly.

### Query analysis for D6 (`findings.last_scan_id`)

Measured on a throwaway database with 50,000 findings in one organization and
2,000 findings per scan, using the statement of `GET /scans/{id}/findings`:

| Plan | Execution time | Buffers |
| --- | --- | --- |
| as implemented (no index on `last_scan_id`) | 8.1 ms (sequential scan of the organization's findings, 48,000 rows filtered out) | 2,175 |
| with an index on `(organization_id, last_scan_id)` | 2.0 ms (bitmap index scan) | 92 |

At this scale both are far below an interactive threshold, and at Phase 1
scale (tens of findings per asset) the difference is not measurable. The
index was therefore **not** added, as D6 provides. It would matter for a very
large organization and for the retention purge, which deletes scans and so
must find the findings that reference them; that purge is a backlog item.
Adding it is a migration and a storage change, so it is left for a separate
decision.

### Observation outside WP6

`GET /scans/{id}` (WP5-B) raises a database syntax error for a scan that has
no `scan_scope` row: the job ordering builds an empty `CASE` expression. The
API always writes the primary asset's scope row, so no scan created through
the API is affected, and WP6 changed nothing in that endpoint. It is recorded
here only so that it is not lost.

### Not done

No commit, push, or pull request. The roadmap's WP8 (dashboard) and WP9 (PDF
reports) were not started. Every backlog item above is unchanged.
