# WP8: Dashboard analytics

WP8 makes the organization's real assessment data readable as a dashboard: the
three analytics endpoints of the roadmap and the overview page that shows them.
Every number comes from the rows the organization already has; nothing is
estimated, and an organization without an assessment gets an empty state
instead of a number.

**Status: implemented on 2026-12-09.** Decisions D1 to D14 are approved and
recorded below; D15 (an index on `finding_events`) is a proposal and is not
implemented. The three endpoints, their tests, and the overview page are
written and pass every gate listed under "Results". WP6 is committed as
`9bcec6d`. Nothing has been pushed, merged, or deployed.

## Mapping to the roadmap

| Roadmap (`docs/01`, Section 5.1) | Project package | State |
| --- | --- | --- |
| WP8 — Dashboard analytics endpoints | **WP8 (this document)** | implemented on 2026-12-09; WP6 is committed as `9bcec6d` |
| WP9 — PDF reports | a later package | not started |
| WP10 — Design system, application shell, and all pages | a later package | shell, assets, and settings pages exist; the other pages are labeled "soon" |

The roadmap's WP8 is backend only and WP10 owns every page. The request for
this plan includes the UI integration, so this document covers both and marks
the boundary: WP8 delivers the three endpoints and the minimum overview page
(`/`) that shows them. WP10 keeps the design system, the findings catalog with
triage, the scan pages, and every other page.

## Objectives

1. A viewer or higher can read three organization-scoped endpoints,
   `GET /dashboard/summary`, `GET /dashboard/trends`, and
   `GET /dashboard/severity-distribution`, that are composed from the existing
   findings, scans, and assets services. Nothing of another organization is
   exposed.
2. The overview page shows the four cards, the risk distribution, the latest
   findings, the posture trend, the assessment history, and the recent
   activity from those endpoints, with skeleton, error, and empty states. The
   charts are small and lazy-loaded (D10), and the page refreshes itself every
   15 seconds only while an assessment is running (D14).
3. Every value is real and comes from an API response; the page never shows a
   fabricated statistic (D12). The current score is the provisional score of
   `finding_counts()`; the trend is the stored per-scan score, which is never
   recalculated. Both are labeled provisional.
4. No new table, no migration at the start (D7), no change to the scanner, the
   worker, the role matrix, or an existing endpoint, and no new backend
   dependency.

## What must not be rebuilt

| Area | Where | Rule for WP8 |
| --- | --- | --- |
| Current counts, open risk, current score | `findings.service.finding_counts()` | call it; do not recompute (WP6 decision P1) |
| Findings list and summary schema | `GET /findings`, `FindingSummaryOut` | the dashboard table reads the existing list route |
| Assessment rows and the per-scan score | `scans` table, `scans.summary["posture_score"]` | read-only; the score is immutable (WP6 decision D2) |
| Asset rows and verification status | `assets` table, `assets.service` | read-only |
| Finding history | `finding_events` | read-only |
| Role matrix | `app/core/permissions.py` | `Action.DASHBOARD_READ` already exists with the minimum role `viewer`; no new action |
| Route protection and OpenAPI role note | `protected()` | reuse |
| Tenant context and row-level security | `app/db/session.py`, migration `0001` | reuse; every query filters on the caller's organization |
| Rate limiting | `app/core/rate_limit.py`, `enforce()` | reuse, with the member-then-organization pattern of WP6 review fix M1 |
| Error envelope, pagination | `app/core/errors.py`, `app/core/pagination.py` | reuse |
| Frontend data layer | `src/lib/api/client.ts`, `src/hooks/use-async.ts` | reuse `apiRequest` and `useAsync` |
| Frontend components | `src/components/ui/` | reuse `Card`, `StatCard`, `Badge`, `Skeleton`, `EmptyState`, `ErrorState`, `PageHeader`, `ButtonLink` |

## Scope

### Backend

- `backend/app/modules/dashboard/schemas.py`, `service.py`, `router.py` in
  the package directory that was empty before WP8, included in `app/main.py`.
- The three `GET` routes under `/api/v1/dashboard`, each declaring
  `dashboard.read`.
- Two settings for the rate limits and their entry in `.env.example`.
- One read-only helper for the "confirmed findings" count (D4). It lives in
  the dashboard service, because `app/modules/findings/` is not modified;
  `finding_counts()` itself is not changed.
- `backend/tests/dashboard/` with the test files listed under "Test strategy".

### UI integration

- API types, clients, and hooks for the dashboard and for the findings list.
- Dashboard components under `src/components/dashboard/` and the wiring of
  `src/app/(dashboard)/page.tsx`.
- The Recharts dependency (D10, approved), pinned to an exact version.
- The refresh of D14: a 15-second poll while an assessment is running, and a
  manual refresh.

### Out of scope

- PDF reports (WP9), notifications, the audit-log read API, and their pages.
- The findings catalog with triage, the scan pages, the asset detail page, and
  every other page (WP10). The dashboard does not link to pages that do not
  exist yet (D13).
- The design system: tokens, the sidebar and top bar, and the shared component
  library stay as they are, apart from one optional, backward-compatible prop
  on `StatCard` (U5).
- A per-asset dashboard, custom date ranges, exports, real-time updates
  (websockets or server-sent events), server-side caching, and a risk model
  (Phase 3). The only background request is the 15-second poll of D14.
- A database migration. An index is added later only if the measurement of
  step 4 shows that it is needed, and then as a separate decision (D7).
- Any change to the scanner, the worker, the storage model, the role matrix,
  or an existing endpoint.
- Vitest and frontend unit tests (D11).

## Decisions

| # | Decision | Status |
| --- | --- | --- |
| D1 | Three read-only endpoints under `/api/v1/dashboard`, exactly as the roadmap names them. Each returns one purpose-built object; none is a generic query endpoint | approved 2026-12-09 |
| D2 | Time range: a `range` query parameter with the values `7d`, `30d` (default), `90d`, `all`, and UTC boundaries. It applies to the assessment count, the posture trend, and the assessment history. The current-state numbers (assets, findings, severity distribution, recent activity) are "now" and ignore it | approved 2026-12-09 |
| D3 | Posture trend: one point per completed assessment in the range, with the stored per-scan score, the finish time, and the asset hostname. The current score from `finding_counts()` is returned beside it. No asset filter; the dashboard is organization-level | approved 2026-12-09 |
| D4 | "Confirmed findings" counts only the findings detected in the latest assessment with `evidence_status = evidence_confirmed` and triage status `open` or `in_progress`. No other variant is returned | approved 2026-12-08 |
| D5 | Severity distribution: the open-risk counts of `finding_counts()` (open and in progress, detected in the latest assessment), five rows always present, each with its share of the total. `GET /findings/summary` stays the full counts endpoint of the findings page | approved 2026-12-09 |
| D6 | Recent activity: the latest ten items of two kinds — assessments (one row per assessment, at its latest state: requested, started, completed, failed, cancelled) and finding events (`triage_changed`, `evidence_changed`) — merged newest first. It excludes the notes and the actor names; no actor id and no audit-log content is returned either | approved 2026-12-08 |
| D7 | Storage: no database migration at the start. The two new query shapes (finding events by organization and time, completed assessments by finish time) are measured with `EXPLAIN` on a large throwaway dataset; an index is added only when the measurement justifies it, and then as a separate decision | approved 2026-12-08 |
| D8 | Rate limits: buckets `dashboard.read.member` (key `<organization id>:<user id>`) and `dashboard.read` (key `<organization id>`), checked in that order, defaults 1,200 per member and 12,000 per organization per hour, settings `DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR` and `DASHBOARD_READ_RATE_LIMIT_PER_HOUR`, and the validator that refuses a member limit above the organization limit. The calculation is under "Rate limits (D8)"; the WP6 findings limits stay as they are | approved 2026-12-09 |
| D9 | No server-side cache. Every request reads the database; the queries are aggregates over indexed columns | approved 2026-12-09 |
| D10 | Charts: Recharts, the roadmap's frontend runtime dependency (Section 5.6), pinned to an exact version. The charts stay lightweight: small wrapper components, a text alternative, no animation under reduced motion, and lazy loading so that the charting library is a separate chunk | approved 2026-12-08 |
| D11 | Frontend tests: none in WP8. Vitest is not installed and the CI frontend job runs lint, type check, build, and audit | approved 2026-12-09 |
| D12 | The page never displays a fabricated statistic. Every number it shows is a field of an API response for the caller's organization; there is no placeholder, sample, or estimated value. An organization without an assessment sees the designed empty state on every card and chart | approved 2026-12-08 |
| D13 | The page never links to a frontend page that does not exist: no link to the findings catalog, a finding, or a scan, because those pages are WP10 work. A severity row filters the dashboard's own findings table through `GET /findings` | approved 2026-12-08 |
| D14 | Refresh: the page polls `GET /dashboard/summary` every 15 seconds while an assessment is running and stops when no assessment is running. A manual refresh reloads everything | approved 2026-12-08 |
| D15 | Index `ix_finding_events_organization_created` on `finding_events (organization_id, created_at DESC)`. The measurement of step 4 justifies it: the activity query of the summary falls from 112 to 182 ms to 0.2 ms with 200,000 events. It is a separate decision (D7): not implemented, and WP8 has no migration until it is approved | proposed 2026-12-09 |

A proposed decision is this plan's recommendation; it is not approved.

### Approved decisions and their consequences

Recorded on 2026-12-08.

- **D4, confirmed findings.** The count is one number: `detected_in_latest`,
  `evidence_status = evidence_confirmed`, and triage status `open` or
  `in_progress`. The earlier draft also returned the count without the triage
  filter (`confirmed_total`); that field is removed from the contract and from
  the page, so the card has a single definition. The helper returns one
  count, `confirmed_finding_count()`; it lives in the dashboard service, so
  `app/modules/findings/` is not modified.
- **D6, recent activity.** Two sources, assessments and finding events, merged
  newest first and cut to ten. An activity item has no note field and no actor
  field, so neither a note nor an actor name or id can reach the page.
- **D7, storage.** WP8 starts with no migration. Step 4 measures the two new
  query shapes; an index is a later, separate decision that needs the measured
  numbers. `alembic check` stays clean at every step of WP8.
- **D10, charts.** Recharts is added as a runtime dependency, pinned to an
  exact version like every other dependency. Only two charts use it, the
  posture line and the assessment history bars; the risk distribution stays
  plain HTML bars. Both Recharts charts are loaded lazily, so the library is
  not in the first bundle of `/`. The wrappers stay small: one shared frame
  component, no chart-wide theming layer, no global chart context.
- **D12, no fabricated statistics.** The page formats and arranges what the
  API returns; it computes no count, sum, average, or percentage of its own.
  Percentages come from the API as `share`. A value that the API does not
  return is not shown; a card or chart without data shows its empty state.
  Loading shows a skeleton, never a number.
- **D13, no links to pages that do not exist.** The dashboard links only to
  pages that exist in the frontend at the time of implementation: `/assets`
  today. There is no "See all" link and no row link until WP10 builds the
  target page.
- **D14, refresh.** The poll calls `GET /dashboard/summary` every 15 seconds
  while `assessments.by_status.running` is greater than zero; an assessment
  that is queued but not running does not start it. The other three requests
  (trends, severity distribution, findings table) are reloaded when the polled
  summary differs from the previous one in a value other than `generated_at`,
  `from`, and `to`, and on a manual refresh. Polling stops when `running` is
  zero, when a request fails or answers `401` or `429`, and when the page is
  left. The manual refresh reloads all four requests at once and is always
  available.

  The poll costs 240 summary requests per hour per member while an assessment
  runs. Polling all three dashboard endpoints would cost 720 per hour, so only
  the summary is polled, and the allowance of D8 is sized for it.

### Rate limits (D8)

Approved on 2026-12-09.

| Setting | Default | Bucket | Key |
| --- | --- | --- | --- |
| `DASHBOARD_READ_RATE_LIMIT_PER_MEMBER_PER_HOUR` | 1,200 | `dashboard.read.member` | `<organization id>:<user id>` |
| `DASHBOARD_READ_RATE_LIMIT_PER_HOUR` | 12,000 | `dashboard.read` | `<organization id>` |

The member allowance is checked first and the organization ceiling second, as
in WP6 review fix M1, and `Settings` refuses a member limit above the
organization limit.

What one member sends in an hour with the dashboard open the whole time and
assessments running throughout:

| Use | Dashboard requests per hour |
| --- | --- |
| Poll of `GET /dashboard/summary`, one every 15 seconds | 240 |
| Reload of trends and severity distribution when the summary changes | 60 in a busy hour (one assessment finishing every two minutes); 480 at the bound of a change on every tick |
| Ten page loads | 30 |
| Ten manual refreshes | 30 |
| Ten range changes | 20 |
| Total | 380 in a busy hour; 800 at the bound |

1,200 per member is five times the poll, three times a busy hour, and one and
a half times the bound. The ceiling of 12,000 is ten times the member limit,
as in WP6; it covers fifteen members at the bound and about thirty in a busy
hour.

**The WP6 findings limits are not changed.** The dashboard's table reads
`GET /findings`, the only dashboard request that counts against
`findings.read.member` (600 per hour) and `findings.read` (6,000 per hour):
one request per page load, per manual refresh, per severity filter change,
and per reload triggered by a polled change. That is 60 per hour in a busy
hour and 270 at the bound, which leaves 330 of the 600 for the findings
pages. The dashboard calls none of the other five findings read routes.

## Architecture

### Backend

```
backend/app/modules/dashboard/
  __init__.py     exists, empty
  schemas.py      new: the response models and the range enum
  service.py      new: summary(), trends(), severity_distribution()
  router.py       new: APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])
```

- `app/main.py` includes the router. No model, no migration at the start
  (D7), no new dependency.
- The service functions take the session, the organization id, and the
  resolved range. They call `findings.service.finding_counts()` for the
  current counts and the current score, their own read-only
  `confirmed_finding_count()` for D4, and their own aggregates on `scans`,
  `assets`, and `finding_events`. The findings module is not modified.
- The range is resolved once per request in the router with
  `datetime.now(UTC)`, so the service is deterministic in tests.
- The three routes share the rate-limit dependency of D8, which runs after the
  action check and before the parameters are validated, like the findings
  routes.

### Endpoint contracts

`GET /api/v1/dashboard/summary?range=30d`

```json
{
  "range": "30d",
  "from": "2026-11-08T12:00:00Z",
  "to": "2026-12-08T12:00:00Z",
  "generated_at": "2026-12-08T12:00:00Z",
  "has_assessments": true,
  "assets": {"total": 12, "verified": 9, "pending_verification": 2, "revoked": 1},
  "assessments": {
    "total": 34,
    "in_range": 7,
    "by_status": {"queued": 0, "running": 1, "completed": 30, "failed": 2, "cancelled": 1}
  },
  "findings": {
    "confirmed": 18,
    "critical_risks": 3,
    "open_risk_total": 41,
    "posture_score": 62,
    "provisional": true,
    "formula": "100 − 25 × critical (cap 50) − 10 × high (cap 30) − 4 × medium (cap 16) − 1 × low (cap 4); informational findings and false positives are excluded"
  },
  "recent_activity": [
    {
      "kind": "assessment_completed",
      "at": "2026-12-08T09:41:00Z",
      "scan_id": "6f1c...",
      "asset_id": "0b7e...",
      "asset_hostname": "example.com",
      "asset_deleted": false,
      "finding_id": null,
      "finding_title": null,
      "severity": null,
      "previous_status": null,
      "new_status": null
    }
  ]
}
```

`GET /api/v1/dashboard/trends?range=30d`

```json
{
  "range": "30d",
  "from": "2026-11-08T12:00:00Z",
  "to": "2026-12-08T12:00:00Z",
  "posture": {
    "current": {"score": 62, "provisional": true, "formula": "..."},
    "points": [
      {
        "scan_id": "6f1c...",
        "finished_at": "2026-12-08T09:41:00Z",
        "asset_id": "0b7e...",
        "asset_hostname": "example.com",
        "asset_deleted": false,
        "score": 71
      }
    ],
    "truncated": false
  },
  "assessments": {
    "bucket": "week",
    "buckets": [
      {"start": "2026-11-23", "end": "2026-11-30", "queued": 0, "running": 0, "completed": 3, "failed": 1, "cancelled": 0}
    ],
    "truncated": false
  }
}
```

`GET /api/v1/dashboard/severity-distribution`

```json
{
  "total": 41,
  "rows": [
    {"severity": "critical", "count": 3, "share": 7.3},
    {"severity": "high", "count": 12, "share": 29.3},
    {"severity": "medium", "count": 18, "share": 43.9},
    {"severity": "low", "count": 8, "share": 19.5},
    {"severity": "info", "count": 0, "share": 0.0}
  ],
  "provisional": true
}
```

Rules that hold for all three:

- The responses use strict Pydantic models. The only query parameter is
  `range`; a value outside the enum is `422`. The severity distribution has
  no parameter.
- `has_assessments` is `true` when the organization has at least one
  assessment of any status.
- `from` and `to` are UTC. For `all`, `from` is the creation time of the
  organization's oldest assessment, or `to` minus 30 days when there is none.
- `formula` is the published string of `app/scanner/posture.py`, unchanged.
- `findings.confirmed` is the count of D4 and nothing else.
- `assessments.by_status.running` is the signal the page uses to poll (D14).
  It is always present and zero-filled, like the other statuses.
- The posture points are at most 500 and the buckets at most 260, both the most
  recent; `truncated` is `true` when more exist. The points are ordered
  oldest first, the buckets by `start`.
- The buckets are `day` for `7d` and `week` (Monday to Sunday, UTC) for the
  other ranges. Every bucket of the range is present, zero-filled.
- A bucket counts assessments by `created_at` and by the assessment's current
  status. A point is a completed assessment with a `summary.posture_score`,
  placed at `finished_at`.
- The shares are percentages rounded to one decimal and are `0.0` when the
  total is `0`. The rows are in the order of `SEVERITIES`.
- The activity kinds are `assessment_requested`, `assessment_started`,
  `assessment_completed`, `assessment_failed`, `assessment_cancelled`,
  `finding_triaged`, and `finding_evidence_changed`. An assessment that has
  finished appears once, at `finished_at`, with its final status; otherwise it
  appears at `started_at` or, when it has not started, at `created_at`.
- No response contains evidence, a triage note, an actor name or id, or
  audit content. An activity item has no note field and no actor field at all
  (D6).
- Every number a card or chart shows is a field of these responses. The API
  computes the percentages (`share`); the page computes no statistic (D12).

### Queries

| Data | Source | Shape |
| --- | --- | --- |
| Asset counts | `assets` | count by `verification_status` where `deleted_at is null` |
| Assessment counts | `scans` | count by `status`, all time and with `created_at >= from` |
| Confirmed findings (D4) | `findings` | count where `detected_in_latest`, `evidence_status = 'evidence_confirmed'`, and `triage_status` in `open`, `in_progress` |
| Current counts and score | `finding_counts()` | `open_risk`, `posture_score`, `provisional`, `formula` |
| Posture points | `scans` join `assets` | `status = 'completed'`, `finished_at` in range, `summary->>'posture_score'`, ordered by `finished_at` |
| History buckets | `scans` | `date_trunc('week', created_at, 'UTC')` (or `'day'`), count by `status` |
| Activity: assessments | `scans` | the ten with the latest `coalesce(finished_at, started_at, created_at)` |
| Activity: finding events | `finding_events` join `findings` join `assets` | the ten with the latest `created_at` |

The two activity queries are merged in Python and cut to ten. The buckets are
zero-filled in Python, so the chart has a continuous axis.

### Security

- **Authorization.** Each route declares `Action.DASHBOARD_READ` through
  `protected(action, summary=…, description=…)`. The minimum role is `viewer`.
  The routes are `GET` and need no CSRF header.
- **Tenant isolation.** Every query filters on the caller's organization under
  row-level security. No route takes an organization id, and no route takes a
  resource id, so there is no `404` to distinguish.
- **Rate limiting.** D8. A `401` or a `403` is not counted; a `422` is. A
  refusal is `429` with `Retry-After` and names the bucket that refused. The
  15-second poll of D14 sends 240 summary requests per hour per member while
  an assessment runs, inside the allowance of D8.
- **Data exposure.** No evidence, note, actor name or id, or audit content
  (D6). Finding titles are the same texts the findings list already returns to
  a viewer.
- **Soft-deleted assets.** The asset counts exclude them. Their findings stay
  in the finding counts, as WP6 decision P3 provides. Their assessments stay in
  the trend and the history with `asset_deleted: true`.
- **Audit.** Reads write no audit row.
- **Unchanged controls.** No change to the egress policy, the SSRF
  protections, the worker, the scanner, the session handling, or the security
  headers.

### Frontend

- The page stays a client component, like every existing page. It calls the
  API through `apiRequest`, so the request is same-origin and the session
  cookie is sent; `next.config.ts` already rewrites `/api/*`.
- One page hook runs the three dashboard requests in parallel and exposes
  `reload`. The findings table has its own hook, so a severity filter reloads
  only the table.
- Each chart is a small component that receives plain arrays and is wrapped in
  a frame with the title, the legend, the skeleton, the error state with
  retry, the empty state, and a visually hidden data table as the text
  alternative.
- The two Recharts charts are loaded lazily (D10), so the charting library
  is a separate chunk that is fetched when the chart renders. The risk
  distribution uses plain HTML bars and no chart library.
- Charts do not animate when `prefers-reduced-motion` is set. No
  `dangerouslySetInnerHTML`; every text from the API is rendered as text.
- The posture chart shows the current score with a "Provisional" badge and the
  formula, and the per-assessment points with the asset hostname and the date
  in the tooltip. There is no letter grade.
- The page shows no number that the API did not return, and no link to a page
  that does not exist (D12, D13).

#### Refresh (D14)

- One timer. While the latest summary says
  `assessments.by_status.running > 0`, it calls `GET /dashboard/summary`
  every 15 seconds. A tick is skipped while a request is in flight, so the
  requests never overlap.
- When the polled summary differs from the previous one in a value other than
  `generated_at`, `from`, and `to`, the page reloads the trends, the severity
  distribution, and the findings table. A running assessment that finishes
  always changes `by_status`, and a triage changes the `findings` block. A
  change that leaves the summary identical, such as renaming an asset, is
  picked up by the manual refresh.
- Polling stops when `running` is `0`, when a request fails or answers `401`
  or `429`, and when the page is left. A failed poll shows the error state
  with the manual refresh; it does not retry on its own.
- The manual refresh is a button in the page header. It reloads all four
  requests at once, whatever the state, and the page shows the time of the
  last successful summary (`generated_at`).
- Nothing is polled while no assessment is running.

## Query measurement (D7)

Measured on 2026-12-09, after stage 3, on the throwaway database of the test
harness (the PostgreSQL server the tests use). Nothing outside that database
was touched, and no migration was created.

**Dataset.** One organization: 2,000 assets, 50,000 assessments spread over
three years (90 % completed, 4 % failed, 2 % cancelled, 2 % running, 2 %
queued), 50,000 findings, and 200,000 finding events. `ANALYZE` was run on
the four tables.

**Method.** The three service functions were called in one session of the
application role, with row-level security on. Every `SELECT` they issue was
captured from that session, so the statements are the ones the service really
sends, and each was then run three times under `EXPLAIN (ANALYZE, BUFFERS)`.
The third, warm run is reported. Three independent builds of the dataset were
measured. The script is a scratch file and is not part of the repository.

**Result as implemented.** Execution time in milliseconds for the three
builds, and shared buffers (identical in the three builds).

| Endpoint | Statement | ms | Buffers |
| --- | --- | --- | --- |
| summary | `finding_counts()`: findings by triage status and severity | 17.2 / 18.2 / 18.0 | 1,852 |
| summary | `finding_counts()`: findings not in the latest assessment | 9.7 / 8.6 / 9.4 | 1,852 |
| summary | `finding_counts()`: findings of deleted assets | 0.2 / 0.1 / 0.1 | 36 |
| summary | assessments by status | 13.6 / 16.8 / 17.7 | 1,334 |
| summary | assessments created in the range | 0.3 / 0.4 / 0.4 | 52 |
| summary | assets by verification status | 0.6 / 0.6 / 0.7 | 36 |
| summary | confirmed findings (D4) | 4.4 / 5.8 / 5.2 | 1,870 |
| summary | activity: the ten latest assessments | 25.5 / 29.1 / 33.0 | 1,370 |
| summary | activity: the ten latest finding events | 182.2 / 113.6 / 111.7 | 5,555 |
| trends `30d` | `finding_counts()` (three statements, as above) | 23.0 / 25.2 / 24.8 | 3,740 |
| trends `30d` | posture points | 6.0 / 7.1 / 5.8 | 5,021 |
| trends `30d` | history buckets | 1.1 / 0.9 / 0.9 | 52 |
| trends `all` | oldest assessment | 0.03 / 0.03 / 0.03 | 4 |
| trends `all` | `finding_counts()` (three statements, as above) | 23.8 / 30.4 / 25.2 | 3,740 |
| trends `all` | posture points | 43.7 / 41.1 / 44.8 | 1,370 |
| trends `all` | history buckets | 29.5 / 30.8 / 32.8 | 1,334 |
| severity distribution | `finding_counts()` (three statements, as above) | 23.4 / 26.1 / 24.5 | 3,740 |

Sum of the statements of one request: summary 254 / 193 / 196 ms, trends
`30d` 30.1 / 33.2 / 31.5 ms, trends `all` 97 / 102 / 103 ms, severity
distribution 23 / 26 / 25 ms.

**Result with hypothetical indexes.** The same statements, after three
indexes were created in the throwaway database only:

| Index | Statement | ms | Buffers |
| --- | --- | --- | --- |
| `finding_events (organization_id, created_at DESC)` | activity: the ten latest finding events | 0.22 / 0.16 / 0.20 | 70 |
| `scans (organization_id, (coalesce(finished_at, started_at, created_at)) DESC)` | activity: the ten latest assessments | 0.05 / 0.04 / 0.05 | 37 |
| `scans (organization_id, finished_at DESC) WHERE status = 'completed'` | posture points, `30d` | 2.3 / 2.1 / 2.4 | 3,733 |

No other statement's plan changed; their times vary by a few milliseconds
from run to run. The summary request falls to 48 / 47 / 45 ms. The other
three requests do not change beyond that variation (up to 8 ms), because the
two `finding_counts()` scans dominate them.

**Reading of the numbers.**

- One query is expensive at this scale: the finding events of the activity.
  Without an index on the organization and the time, the database joins and
  sorts all 200,000 events to take the ten newest (112 to 182 ms). The
  index turns it into an index scan of eleven rows (0.2 ms).
- The assessments of the activity are the second cost (25 to 33 ms): the
  sort key is the `coalesce` expression, which no existing index covers.
- The posture points and the history buckets of `all` (41 to 45 ms and
  30 to 33 ms) read 45,000 and 50,000 rows whatever the index, because the
  range is the whole history; the caps of 500 points and 260 buckets bound
  the response, not the rows read.
- Every other statement is at most 1.1 ms, and the two `finding_counts()`
  scans (about 26 ms together) are the existing WP6 queries, which WP8
  does not change.
- An organization with a few hundred assessments and a few thousand events
  is far below these numbers: every statement is a scan of a small table.

**Proposal.** The measurement justifies one index, on `finding_events
(organization_id, created_at DESC)`, and it is put as a separate decision
(D15). It is not implemented: WP8 has no migration, and `alembic check`
reports `No new upgrade operations detected.`

## API dependencies

| Dependency | State | Used for |
| --- | --- | --- |
| `findings.service.finding_counts()` | WP6 | current counts, open risk, current score, formula |
| `dashboard.service.confirmed_finding_count()` | new in WP8 (read-only helper) | the "confirmed findings" card (D4) |
| `GET /findings` | WP6 | the dashboard's findings table, with `severity`, `detected_in_latest`, `limit`, `offset` |
| `FindingSummaryOut` | WP6 | the shape of the table rows; no evidence and no note |
| `scans` rows and `summary.posture_score` | WP5-B | assessment counts, history buckets, posture points |
| `assets` rows | WP4 | asset counts and hostnames |
| `finding_events` rows | WP5-B, WP6 | the finding part of the recent activity |
| `Action.DASHBOARD_READ` | WP2 | the action of the three routes |
| `enforce()`, `protected()`, the error envelope, `Settings` | WP0 to WP6 | rate limiting, authorization, errors, configuration |
| `apiRequest`, `useAsync`, the UI components | frontend | data layer and presentation |
| Recharts | new in WP8 (D10) | the posture trend and the assessment history charts, lazy-loaded |

The dashboard does not use `GET /scans/{id}` or `GET /assets/{id}`, so the
WP5-B defect of a scan without scope rows cannot be reached from it.

## UI integration tasks

| # | Task | Files |
| --- | --- | --- |
| U1 | Types for the three responses, the activity item, the range, the severity, and the finding summary | `src/lib/api/types.ts` |
| U2 | API clients: `dashboardApi.summary`, `dashboardApi.trends`, `dashboardApi.severityDistribution`, and `findingsApi.list` | `src/lib/api/dashboard.ts` (new), `src/lib/api/findings.ts` (new) |
| U3 | Hooks: `useDashboard(range, enabled)` and `useFindings(filters, enabled)` | `src/hooks/use-dashboard.ts` (new), `src/hooks/use-findings.ts` (new) |
| U4 | Time-range selector (`7d`, `30d`, `90d`, `all`) with the label of the active range | `src/components/dashboard/range-select.tsx` (new) |
| U5 | Four overview cards (Total assets, Total assessments, Confirmed findings, Critical risks), the first as the orange hero card; an optional `tone` prop on `StatCard` | `src/components/dashboard/overview-cards.tsx` (new), `src/components/ui/stat-card.tsx` |
| U6 | Risk distribution: one row per severity with the count, the proportional bar, and the filter action; a severity badge | `src/components/dashboard/risk-distribution.tsx`, `src/components/dashboard/severity-badge.tsx` (new) |
| U7 | Posture trend chart with the current score, the "Provisional" badge, and the formula; lazy-loaded (D10) | `src/components/dashboard/posture-trend-chart.tsx` (new) |
| U8 | Assessment history chart: stacked bars per bucket with the status colors; lazy-loaded (D10) | `src/components/dashboard/assessment-history-chart.tsx` (new) |
| U9 | Latest findings table: asset, title, severity, evidence status, triage status, last seen; pagination; the empty state | `src/components/dashboard/latest-findings.tsx` (new) |
| U10 | Recent activity list with the kind, the asset, the time, and the status change | `src/components/dashboard/recent-activity.tsx` (new) |
| U11 | Page wiring: replace the placeholders, keep the page header, add the range selector, the manual refresh, and the 15-second poll of D14; keep "Recent assets" with one request instead of four | `src/app/(dashboard)/page.tsx`, `src/hooks/use-assets.ts` |
| U12 | Recharts, pinned to an exact version (D10) | `package.json`, `package-lock.json` |
| U13 | The shared chart frame: title, legend, skeleton, error with retry, empty state, hidden data table | `src/components/dashboard/chart-frame.tsx` (new) |

Before any frontend code is written, the Next.js guides in
`frontend/node_modules/next/dist/docs/` are read, as `frontend/AGENTS.md`
requires.

## Test strategy

| File | What it covers |
| --- | --- |
| `backend/tests/dashboard/conftest.py` | the builders: an organization, assets, assessments with a chosen status, finish time, and summary, findings with a chosen evidence status and triage status, finding events |
| `backend/tests/dashboard/test_summary_api.py` | the cards against real rows; `confirmed` counts only open and in-progress confirmed findings (D4); `by_status` is always present and zero-filled, so the page can decide whether to poll (D14); an organization without data; `range`; the activity order, kinds, and limit; soft-deleted assets; no note and no actor name or id in the response (D6) |
| `backend/tests/dashboard/test_trends_api.py` | one point per completed assessment; the stored score is returned unchanged; the current score comes from `finding_counts`; bucket size per range; zero-filled buckets; the caps and `truncated`; UTC boundaries |
| `backend/tests/dashboard/test_severity_distribution_api.py` | the rows equal `finding_counts().open_risk`; zero-filled rows; the shares; the total of zero |
| `backend/tests/dashboard/test_dashboard_permissions.py` | every dashboard route against every role, generated from `app.core.permissions` |
| `backend/tests/dashboard/test_cross_tenant.py` | another organization's rows never appear; row-level security with the application role; no route takes an organization id |
| `backend/tests/dashboard/test_rate_limits.py` | the member allowance, the organization ceiling, the limit read from the settings, an unauthenticated request is not counted; a member who polls the summary every 15 seconds for an hour stays inside the member allowance (D8, D14) |

`tests/security/test_route_inventory.py` checks the new routes without change.
The route lists of `tests/scans/test_cross_tenant.py` and
`tests/assets/test_cross_tenant.py` are not affected, because the dashboard has
its own prefix.

The frontend has no test tool in WP8 (D11), so the page is verified by the
gates and by this checklist, run in a headless browser against a throwaway
API (see "Results"):

| Check | Expected |
| --- | --- |
| No assessment running | no background request after the first load |
| An assessment running | one `GET /dashboard/summary` every 15 seconds, never overlapping |
| The assessment finishes | the poll stops; the other three requests reload once |
| Manual refresh | all four requests reload, whatever the state |
| A failed or refused poll | polling stops; the error state offers the manual refresh |
| Leaving the page | the timer is cleared |
| A number on the page | every number traces to a field of a response; none appears while loading or without data (D12) |
| Links | only to pages that exist; no "See all" and no row link (D13) |
| Charts | the charting library is a separate chunk in the build output; the hidden data table is present (D10) |

## Quality gates

| Gate | Command |
| --- | --- |
| Format | `ruff format --check app tools migrations tests` |
| Lint | `ruff check app tools migrations tests` |
| Types | `mypy` |
| Tests | `pytest -q --cov=app` (baseline after WP6: 1,519 tests, 97 %) |
| Migrations | `alembic check` |
| Backend supply chain | `pip-audit -r requirements.txt --strict` and `requirements-dev.txt` (only if a dependency changes) |
| Frontend | `npm run lint`, `npm run typecheck`, `npm run build`, `npm audit --omit=dev --audit-level=high` |
| Frontend bundle (D10) | the `next build` output for `/` shows the charting library in a separate chunk, not in the first load of the route |

The UI is checked in a browser against a throwaway API. For that check
`backend/.env.development`, `backend/.dev-data/`, and the running preview
processes stayed untouched, and `tools/dev_services.py up` was not run. The
preview was restarted later, after the gates, with the user's approval (see
"The running preview").

## Acceptance criteria

1. A viewer or higher can read the three endpoints for their own organization.
   An unauthenticated request gets `401`. Nothing of another organization is
   returned, and row-level security holds with the application role.
2. Every value comes from real rows: the cards equal the counts of the
   organization's assets, assessments, and findings; the severity rows equal
   `finding_counts().open_risk`; the buckets sum to the number of assessments
   in the range.
3. `findings.confirmed` counts only the findings detected in the latest
   assessment with `evidence_confirmed` and triage status `open` or
   `in_progress` (D4).
4. The page shows no fabricated statistic: every number it displays is a
   field of an API response for the caller's organization, it computes no
   statistic of its own, and an organization without an assessment sees the
   designed empty state with no number (D12). The API answers that
   organization with zeros and empty arrays.
5. The posture points are the stored per-scan scores of the completed
   assessments in the range, ordered by `finished_at`; a per-scan score is
   never recalculated. The current score comes from `finding_counts()` and is
   labeled provisional, with the formula, in the API and in the page.
6. `range` accepts only `7d`, `30d`, `90d`, and `all`, defaults to `30d`, and
   uses UTC boundaries; another value is `422`.
7. The caps hold: ten activity items, 500 points, 260 buckets, and `truncated`
   is set when more exist.
8. The recent activity contains assessments and finding events only, and no
   response contains evidence, a triage note, an actor name or id, or audit
   content (D6).
9. Soft-deleted assets are excluded from the asset counts; their findings stay
   in the finding counts; their assessments stay in the trend and the history
   with `asset_deleted: true`.
10. The read routes are limited per member (1,200 per hour) and per
    organization (12,000 per hour) by default, both read from the settings; one
    member cannot use up another member's allowance; a refusal is `429` with
    `Retry-After`; a member who polls the summary every 15 seconds for an hour
    stays inside the allowance (D8, D14).
11. No migration is added in WP8 and `alembic check` is clean. The query
    analysis of step 4 is recorded in this document with the measured numbers;
    an index, if any is justified, is a separate decision (D7).
12. The matrix-generated permission tests, the cross-tenant suite, and the
    route-inventory test pass for the three routes. The full suite passes,
    coverage does not fall below 97 %, and format, lint, types, and
    `alembic check` are clean.
13. The page shows the four cards, the risk distribution, the latest findings,
    the posture trend, the assessment history, and the recent activity from
    the API, with skeleton, error with retry, and empty states; a severity row
    filters the table; there is no dead control.
14. The page has no link to a frontend page that does not exist (D13).
15. The two Recharts charts are lazy-loaded, the charting library is not in
    the first load of `/`, the charts have a text alternative, and they do not
    animate under reduced motion (D10).
16. While an assessment is running the page requests `GET /dashboard/summary`
    every 15 seconds without overlapping requests; when no assessment is
    running it makes no background request; the poll stops on an error, on
    `401` or `429`, and when the page is left; the manual refresh reloads
    everything (D14).
17. The frontend lint, type check, build, and audit are clean.
18. No change to the scanner, the worker, the storage model, the role matrix,
    an existing endpoint, or a backend dependency.

## Implementation order

1. Schemas, service, and router for `summary`; tests.
2. `trends` and `severity-distribution`; tests.
3. Rate-limit settings, `.env.example`; tests (D8, once approved).
4. Query analysis for D7 on a throwaway dataset; this document updated with
   the measurements. An index is proposed only if the numbers justify it.
5. UI integration U1 to U13; the frontend gates and the checklist of the test
   strategy.
6. This document updated with the real results.

All six steps were carried out on 2026-12-09, after D1 to D14 were approved
and WP6 was committed as `9bcec6d`.

## Results (2026-12-09)

WP8 is implemented. The gates and the checks below were run on the final
source.

### Backend gates

| Gate | Result |
| --- | --- |
| `ruff format --check app tools migrations tests` | 221 files already formatted |
| `ruff check app tools migrations tests` | All checks passed |
| `mypy` | no issues in 109 source files |
| `pytest -q --cov=app` | 1,597 passed in 4 min 46 s; 97 % total coverage (after WP6: 1,519 tests, 97 %) |
| Dashboard coverage | `router.py` 100 %, `schemas.py` 100 %, `service.py` 97 % |
| `alembic check` on a throwaway database | `No new upgrade operations detected.` |
| Backend supply chain | no backend dependency changed, so `pip-audit` was not run again |

The 78 new tests are the six test files of `backend/tests/dashboard/`. The
tracked backend diff is 18 added lines in three files (`.env.example`,
`app/core/config.py`, `app/main.py`); no line was changed or removed, and no
file of the scanner, the worker, the storage model, the role matrix, or an
existing endpoint was touched.

### Frontend gates

| Gate | Result |
| --- | --- |
| `npm run lint` | clean: 0 errors, 0 warnings |
| `npm run typecheck` | clean |
| `npm run build` | clean; the route table lists 14 static routes and `/reset-password` as dynamic |
| `npm audit --omit=dev --audit-level=high` | found 0 vulnerabilities |
| Bundle (D10) | the 12 scripts of `/` in the HTML hold no charting code; the library is in three chunks (`1lncl58-aaz59.js`, `3nnlykag4k2mt.js`, `350o3ar7b9-0i.js`, 477,063 bytes together) that are requested after the document scripts have loaded |

### The page in a browser

The checklist of the test strategy was run in a headless Chromium at
1440 x 900, and at 390 x 844 for the width, against a throwaway API: the
real application on a temporary PostgreSQL and Redis, with fixture rows
arranged by the test builders. No preview or development database was
written to. The script and the fixtures are outside the repository
(`/tmp/wp8-scratch/`), and the frontend gained no test tool (D11). All 76
checks pass. The phases ran one at a time. One run of the leave phase failed
while another phase was using the same API; it passed on the two runs that
followed.

| Check | Result |
| --- | --- |
| No assessment running | no request in the 20 s after a change only the server knows about (a triage) |
| An assessment running | three summary requests in 33 s, 15.2 s and 15.0 s apart, never two in flight |
| The assessment finishes | the poll stops; trends, severity distribution, and findings reload once each; no request in the 20 s after |
| Manual refresh | the four requests reload, with and without a running assessment |
| A failed or refused poll | a 500 and a 429 each stop the poll; "Try again" reloads the summary and arms the poll again |
| Leaving the page | no dashboard request in the 20 s after the navigation to `/assets`; coming back loads the four requests again |
| A number on the page | the cards equal the summary fields (3, 16, 5, 2); the five distribution rows and their bars equal the API's counts and shares; an organization without an assessment sees a dash and "No assessment yet" in every card |
| Links | the only link in the page content is `/assets`; a findings row has no link |
| Charts | two charts are drawn, each with a hidden data table (12 and 5 rows); the library chunks load after the document scripts |
| Findings table | the six columns fit the card: 1,062 px of content in 1,062 px, no sideways scroll |
| Severity filter and pagination | a row filters (two critical findings), selecting it again clears, the second page shows the eleventh finding, a new filter starts on the first page |
| Range | Enter and Space on a range button reload the summary and the trends, and nothing else |
| Session | a 401 during a poll ends the session view; an anonymous visitor sees the sign-in state and makes no dashboard request |
| Motion | both charts animate with motion allowed; neither animates under `prefers-reduced-motion` |
| Width | no sideways scrolling at 1440 px or at 390 px |
| Console | no console error and no page error in the load run; no console error in the poll, range, empty, and narrow-width runs |

The browser check and the screenshot of the page found four things, which
are fixed:

1. The hidden data table was the `sr-only` element itself. A table is never
   narrower than its content, so a wide table widened the page. The clipping
   element is now a `div` around the table.
2. The grid items could not shrink below their content, so the findings table
   made the page scroll sideways on a narrow screen. Every grid item of the
   page now has `min-w-0`: four cards, the posture chart frame, and the
   column wrapper.
3. The pulsing "running" indicator animated under reduced motion. It now
   carries `motion-reduce:animate-none`.
4. In the first layout the findings table shared its column with the history
   chart, so its last two columns were cut off, and the other column ended
   with a short card and a large empty area. Recent assets now sits under the
   assessment history, and Latest findings spans the full width of the page.

One thing to know: the distribution counts open findings, the table shows
every finding of the latest assessment whatever its triage status. Selecting
"High" (2 open) therefore lists 3 findings. Both numbers are API fields; the
two cards describe different sets.

### The running preview

The gates above ran while the preview's processes stayed untouched. Later on
2026-12-09 the user approved restarting them, and both were restarted with
the commands they had been started with:

- The API (port 8000) runs the final code and mounts the dashboard router.
- The frontend (port 3000) serves a production build of this source. The
  build has to be made with `PREVIEW_FRAME_ANCESTORS` set, because the
  `frame-ancestors` header is written into the build; a build without it
  answers `frame-ancestors 'self'`, and the preview pane cannot embed the
  page.

The page was then checked in the preview itself, in a headless browser, with
two existing accounts of the preview database. All 28 checks pass.

| Check | Result |
| --- | --- |
| Page and assets | `/` answers 200 and is the dashboard; the 12 scripts and the stylesheet answer 200; no 500 and no missing chunk |
| The three endpoints through the preview | `401` without a session and `200` with one; `range` 7d, 90d, all, and the default answer 200, another value 422 |
| Console and network | no console error, no page error, no failed request, and no 4xx or 5xx in the signed-in runs; the only console error of an anonymous visit is the 401 of the session check |
| Real data | the "Last updated" and "Window" texts equal `generated_at`, `from`, and `to` of the summary response; the account's asset is listed; a manual refresh shows the newer summary; the 7-day range reloads the summary and the trends only |
| Loading state | with the summary held back for three seconds the four cards show a skeleton and no number; they are replaced by the states of the data |
| Empty state | both accounts have no assessment, so the cards show a dash and "No assessment yet"; the account without any row shows all six empty states and no chart |
| Idle | no background request in 17 s while no assessment runs |

The preview database has no assessment (0 scans, 0 findings, 0 finding
events; 7 assets in 12 organizations), so the populated page cannot be shown
there. No asset, assessment, or finding was written to it. That state is
covered by the 76 checks against the throwaway API above.

### Acceptance criteria

| # | State | Evidence |
| --- | --- | --- |
| 1 | met | `test_dashboard_permissions.py` (8 tests), `test_cross_tenant.py` (6) |
| 2 | met | the summary, trends, and severity-distribution tests |
| 3 | met | the summary tests for D4 |
| 4 | met | the tests for an organization without data; the "empty" run of the browser check |
| 5 | met | the trends tests; the page labels the current score provisional and shows the formula |
| 6 | met | the range tests of the summary and the trends, including `422` |
| 7 | met | the cap tests of the trends and the ten-item limit of the activity |
| 8 | met | the activity tests; the load check finds no note text on the page |
| 9 | met | the soft-deleted asset tests of the summary, the trends, and the distribution |
| 10 | met | `test_rate_limits.py` (9) |
| 11 | met | "Query measurement (D7)" and `alembic check` |
| 12 | met | 1,597 tests, 97 %, format, lint, types, and `alembic check` clean |
| 13 | met | the load, filter, missing, and empty runs; the skeleton state is what `/` renders before the session is known |
| 14 | met | the links check |
| 15 | met | the bundle check, the hidden tables, and the motion check |
| 16 | met | the poll, finish, refresh, fail, leave, and session runs |
| 17 | met | the frontend gates |
| 18 | met | `git status`: the only tracked backend files changed are `.env.example`, `app/core/config.py`, and `app/main.py` (18 added lines, none removed); no dependency file changed |

## Risks and remaining questions

- **The trend mixes assets.** One point per assessment means the line moves
  when a different asset is assessed. The tooltip names the asset. A per-asset
  series is a WP10 question for the asset page.
- **The per-scan score does not follow triage.** A finding triaged as a false
  positive changes the current score, not the stored point of an earlier
  assessment. The page says so next to the chart.
- **"Confirmed" is an evidence status, not proof of exploitability.** The page
  keeps the severity legend's wording from the roadmap.
- **Query cost at scale.** The events query has no index on
  `(organization_id, created_at)` and the points query sorts completed
  assessments by `finished_at`. Both are measured in step 4 (D7).
- **The poll and the rate limit.** The 15-second poll is safe only because it
  sends one request per tick, 240 per hour. If it ever sends more than one
  request, the member allowance of D8 has to be recalculated (D14).
- **A queued assessment does not start the poll.** Confirmed on 2026-12-08:
  the poll is limited to running assessments, and an assessment that is queued
  but has not started is seen through the manual refresh.
- **Decisions still open.** D15, the index on `finding_events`, is a
  proposal. It is not approved and not implemented; WP8 has no migration.

## Not done

No push, no pull request, no merge, and no deployment. D15 is not
implemented.
