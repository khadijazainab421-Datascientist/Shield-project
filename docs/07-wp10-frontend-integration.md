# WP10: Frontend integration

WP10 connects the pages of the console to the APIs that already exist. The
backend is not changed: every page reads and writes the routes of WP2 to WP9
as they are. The package adds the scan pages, the findings catalog with
triage, the asset detail and create pages, the email-verification page, the
design-system components those pages need, and the frontend test suite the
roadmap asks for (Vitest).

**Status: complete on 2026-12-11.**

## WP9 gate

WP10 started only after the WP9 commit passed continuous integration.

| Item | Value |
| --- | --- |
| Commit | `69a5083ff06be94dacea332d7db00b9a79dd2ce9` |
| Run | `48852594667`, `workflow_dispatch`, branch `arena/92f5b127-shield-project` |
| Backend (format, lint, types, tests, audit) | success |
| Frontend (lint, types, build, audit) | success |

## Mapping to the roadmap

| Roadmap (`docs/01`, Section 5.1) | Project package | State |
| --- | --- | --- |
| WP10 — Design system, application shell, and all pages | **WP10 (this document)** | complete |
| WP11 — Security hardening, security test suite, supply-chain checks | a later package | not started |
| WP12 — Documentation, runbook, acceptance run, completion report | a later package | not started |

The roadmap's routes are in Section 5.2 of `docs/01`. The project's own
numbering differs from the roadmap's (WP5-B is the roadmap's WP6, WP6 the
roadmap's WP7); the frontend work of the roadmap's WP8 and WP9 was done in
those packages, and this document covers what is left of WP10.

## What the console already integrates

| Page | API |
| --- | --- |
| `/login`, `/register`, `/forgot-password`, `/reset-password` | `POST /auth/login`, `/auth/register`, `/auth/forgot-password`, `/auth/reset-password` |
| `/` (overview) | `GET /dashboard/summary`, `/dashboard/trends`, `/dashboard/severity-distribution`, `GET /findings`, `GET /assets` |
| `/assets` | `GET /assets`, `POST /assets`, `POST /assets/{id}/verify/challenge`, `POST /assets/{id}/verify`, `DELETE /assets/{id}` |
| `/reports`, `/reports/[id]` | `GET /reports`, `POST /reports`, `GET /reports/{id}`, `GET /reports/{id}/download`, `GET /scans?status=completed` |
| `/settings` | `GET /auth/me`, `PATCH /auth/me`, `POST /auth/change-password`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, `GET /organizations/current`, `PATCH /organizations/current`, `GET /organizations/current/members`, `POST /auth/resend-verification` |
| Shell | `GET /auth/me`, `POST /auth/logout`, `GET /health/ready` |

## Incomplete integrations found

Every route below exists in the API and had no page or no workflow in the
console.

| API route | What was missing |
| --- | --- |
| `GET /scans`, `POST /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel` | The Website Scans page was a placeholder. No assessment could be started, followed, or cancelled from the console. |
| `GET /scans/{id}/findings`, `GET /assets/{id}/scans` | The findings of an assessment and the assessments of an asset were not shown anywhere. |
| `GET /findings` with `triage_status`, `asset_id`, `rule_id`, `detected_in_latest` | The Vulnerabilities page was a placeholder. Only the dashboard's table used the list, with two of its five filters. |
| `GET /findings/summary` | The current counts by severity and triage status, and the current provisional score, were not shown. |
| `GET /findings/{id}`, `GET /findings/{id}/events`, `PATCH /findings/{id}` | No finding detail, no evidence, no remediation, no triage, and no history. |
| `GET /assets/{id}`, `PATCH /assets/{id}`, `GET /assets/{id}/components`, `GET /assets/{id}/verifications` | No asset detail page: an asset could not be read, edited, or inspected. |
| `POST /auth/verify-email` | The page the verification email links to (`/verify-email`) did not exist, so the link in the email led to a 404. The client function existed and was never called. |
| Navigation | Website Scans and Vulnerabilities were labeled "Soon". |
| Dashboard | WP8 decision D13 kept every link to a page that did not exist yet. |

## Scope

### Pages

| Route | Content |
| --- | --- |
| `/website-scans` | Assessment history: status and asset filters, pagination, sortable table, start an assessment, cancel, live refresh while an assessment is queued or running. |
| `/website-scans/[id]` | One assessment: scope, progress per check group, the stored summary, the findings of the assessment, observations and not-assessed records, cancel, request a report. |
| `/vulnerabilities` | Findings catalog: current counts, filters (severity, triage status, asset, detected in latest, rule id), pagination, sortable table. |
| `/vulnerabilities/[id]` | One finding: description, evidence, remediation, verification steps, references, triage for analysts and above, history. |
| `/assets/[id]` | One asset: facts and edit, assessments, findings, detected technologies, verification history, start an assessment, verify, delete. |
| `/assets/new` | Create an asset with the authorization attestation; the same form as the dialog on `/assets`. |
| `/verify-email` | Confirms the address from the link in the verification email. |

### Design system

The components the new pages share, in the existing navy and orange tokens:
`DataTable` (sortable, optional sticky header, horizontal scroll), `Pagination`,
`Progress`, `Tabs`, `Breadcrumb`, `DescriptionList`, and the severity, evidence,
triage, and scan-status badges with their labels in one module.

### Tests

Vitest with Testing Library in jsdom: the design-system components, the empty,
loading, and error states, the API client, the data hooks, and the new pages
against mocked API modules.

### Other changes

- Navigation: Website Scans and Vulnerabilities become live; the later-phase
  items show their phase.
- Dashboard: the findings table and the activity list link to the pages that
  now exist (WP8 decision D13).
- CI: the frontend job runs the Vitest suite.
- `frontend/README.md`: the new routes and the test command.

## Out of scope

| Item | Why |
| --- | --- |
| Notifications and the notification bell | There is no notifications API. The bell is not shown. |
| Audit log in Settings | `audit.read` exists in the role matrix, but there is no route that reads the audit log. |
| Member and role management | No API route changes membership or roles; the operator command does. The members list stays read-only. |
| CVE, NVD, and CVSS enrichment | Phase 2. The catalog says so on the page. |
| Infrastructure, AI Security Analyst, Monitoring | Phase 2, 3, and 4. The pages stay "Coming soon" with their phase. |
| A sort parameter on the list APIs | The APIs define a deterministic order. Sorting is done in the page on the rows it holds. |
| Any backend change | No endpoint needed a change. |

## Decisions

| # | Decision | Status |
| --- | --- | --- |
| D1 | No backend change. Every page uses the existing routes and contracts | approved 2026-12-11 |
| D2 | Routes: `/website-scans` and `/website-scans/[id]` (the roadmap's `/scans`), `/vulnerabilities` and `/vulnerabilities/[id]`, `/assets/[id]`, `/assets/new`, `/verify-email`. The existing `/website-scans` path is kept, so no link changes | approved 2026-12-11 |
| D3 | Sorting: the list APIs take no sort parameter, so a column header sorts the rows the page holds and the table says so. The API's order (newest first) is the default | approved 2026-12-11 |
| D4 | Live refresh: a list or detail page with a queued or running assessment polls every 5 seconds, as the reports pages do. It stops when nothing is active, when a request fails, and when the page is left | approved 2026-12-11 |
| D5 | Permissions: controls are shown or hidden from the session's permission list; the API stays the enforcement. A refused request is shown as the API's message | approved 2026-12-11 |
| D6 | Evidence, observations, notes, and rule texts are rendered as text. No HTML from the API is ever interpreted | approved 2026-12-11 |
| D7 | No computed statistics: every number on a page is a field of an API response (WP8 decision D12 continues on the new pages) | approved 2026-12-11 |
| D8 | Vitest 5.1.2 with jsdom and Testing Library, pinned to exact versions; `npm test` runs the suite once; the CI frontend job runs it after the type check | approved 2026-12-11 |
| D9 | The severity, evidence, and triage badges and their labels move from `components/dashboard/` into the design system, so the dashboard, the findings pages, and the scan pages use one definition. The dashboard's behavior does not change | approved 2026-12-11 |
| D10 | The dashboard links to the findings catalog, a finding, and an assessment now that those pages exist (WP8 decision D13) | approved 2026-12-11 |
| D11 | The findings filters and the asset tabs are in the URL, so a filtered catalog or a tab can be linked | approved 2026-12-11 |
| D12 | `/verify-email` confirms the token from the link on a click, not on load: the token is single-use, and a page that posts it twice would fail the second time | approved 2026-12-11 |
| D13 | The start-assessment dialog offers the verified assets the register returns (at most 100 per request) and at most three additional assets of the same type, as the API requires | approved 2026-12-11 |

## Implementation order

| # | Step | Files |
| --- | --- | --- |
| 1 | API types and clients for scans, findings, and asset components | `src/lib/api/types.ts`, `scans.ts`, `findings.ts`, `assets.ts` |
| 2 | Shared labels, badges, and the design-system components | `src/lib/labels.ts`, `src/components/ui/*`, `src/hooks/use-table-sort.ts` |
| 3 | Hooks for scans, findings, and asset detail | `src/hooks/use-scans.ts`, `use-findings.ts`, `use-assets.ts` |
| 4 | Scan pages | `src/components/scans/*`, `src/app/(dashboard)/website-scans/*` |
| 5 | Findings pages | `src/components/findings/*`, `src/app/(dashboard)/vulnerabilities/*` |
| 6 | Asset detail and create pages | `src/components/assets/*`, `src/app/(dashboard)/assets/*` |
| 7 | Email verification page | `src/app/(auth)/verify-email/*`, `src/components/auth/verify-email-form.tsx` |
| 8 | Navigation and dashboard links | `src/lib/navigation.ts`, `src/components/layout/*`, `src/components/dashboard/*` |
| 9 | Vitest configuration and tests | `vitest.config.mts`, `src/test/**`, `package.json`, `.github/workflows/ci.yml` |
| 10 | Gates, browser check, and this document's results | — |

Before any Next.js code is written, the guides in
`frontend/node_modules/next/dist/docs/` are read, as `frontend/AGENTS.md`
requires: dynamic segments, page props, `useSearchParams`, `Link`, and the
Vitest guide.

## Test strategy

| Area | What the tests cover |
| --- | --- |
| API client | The error envelope, field errors, query building, the CSRF header, the 401 handler |
| Hooks | `useAsync` loading, success, error, reload, and abort; `useTableSort` order, nulls, and direction |
| Helpers | Date, size, and label formatting; evidence lines; the stored scan summary reader |
| Design system | Button, badges, `Pagination`, `Progress`, `Tabs`, `Breadcrumb`, `DataTable` sorting and states, empty, error, and auth-required states |
| Scan pages | The list renders API rows, filters call the API with the filter, an empty list shows the empty state, an error shows the error state, cancel is hidden without `scan.cancel`, the start dialog sends the chosen assets |
| Findings pages | Filters and paging call the API, the counts come from the summary, the detail renders evidence as text, triage requires a note for `false_positive` and `accepted` and sends both fields, a viewer sees no triage form, history renders events |
| Asset pages | The detail renders the asset, tabs switch, edit is hidden without `asset.update`, the create form posts the attestation |
| Shell | The active navigation item; the phase badge of a later-phase item |

The five-second refresh is tested at the hook (`use-poll.test.tsx`) and, with
the hook replaced by a spy, at the three pages that use it
(`scan-polling.test.tsx`).

The API is mocked at the module boundary (`src/lib/api/*`), so no test needs a
server. The full flow is checked separately in a browser against the running
preview.

## Quality gates

| Gate | Command |
| --- | --- |
| Lint | `npm run lint` |
| Types | `npm run typecheck` |
| Tests | `npm test` |
| Build | `npm run build` |
| Supply chain | `npm audit --omit=dev --audit-level=high` |
| Backend | unchanged; not run unless a backend file changes |

## Acceptance criteria

1. Every route listed under "Incomplete integrations found" is used by a page,
   and the verification link in the email leads to a page.
2. No page shows a value the API did not return; there is no placeholder,
   sample, or estimated record.
3. Every data view has a loading state, an error state with retry, and an
   empty state with a real action.
4. Filters, pagination, and sorting work on every list, and a detail view
   exists for every row that names one.
5. Controls that need a permission are not shown without it, and the API's
   refusal is displayed when a request is refused.
6. A finding of another organization, an assessment of another organization,
   and an asset of another organization are "not found" on their pages.
7. Evidence and notes are rendered as text.
8. The pages work at desktop, tablet, and mobile widths: filters stack, tables
   scroll horizontally, and detail grids collapse to one column.
9. The Vitest suite passes, and lint, type check, build, and audit are clean.
10. WP6, WP8, and WP9 behavior is unchanged, apart from the dashboard links of
    D10 and the badge relocation of D9.

## Results (2026-12-11)

### Gates

| Gate | Result |
| --- | --- |
| `npm run lint` | clean, no warning |
| `npm run typecheck` | clean |
| `npm test` | 270 tests in 34 files passed, in 59 s |
| `npm run build`, made with `PREVIEW_FRAME_ANCESTORS=https://arena.ai` | clean; 18 static pages; this is the build the preview serves |
| `npm audit` | 0 vulnerabilities; also 0 with `--omit=dev --audit-level=high` |
| Backend | not run: no backend file changed |

The tests by area:

| Area | Files | Tests |
| --- | --- | --- |
| `src/lib`: API client, table, evidence, labels, formats, filters, navigation | 8 | 65 |
| `src/hooks` | 4 | 24 |
| `src/components/ui` | 8 | 34 |
| `src/components/scans` | 4 | 44 |
| `src/components/findings` | 2 | 31 |
| `src/components/assets` | 4 | 39 |
| `src/components/layout` | 1 | 10 |
| `src/components/auth` | 1 | 10 |
| `src/app/(dashboard)/assets` | 1 | 12 |
| `src/test` | 1 | 1 |

### Defects found and fixed

| Found by | Defect | Fix |
| --- | --- | --- |
| `findings-view.test.tsx` | Leaving the rule filter applied the typed value, and the 300 ms debounce still pending then wrote the older value back | `findings-view.tsx` owns the timer and clears it when the value is applied and when the page is left |
| The browser check | The assessment page read the asset record on every visit, also when the asset had been deleted, and the API answered 404 | The asset is read only when the report dialog is opened. A test in `scan-detail-view.test.tsx` fails without this |
| A screenshot at 390 px | The asset tabs scrolled sideways, so a link that opened the last tab showed it cut off | The tab list wraps. Check A22 |
| A screenshot of the verification page | After a confirmation the page offered "Open the console", "Back to sign in" and "Back to the console" together | The way back fits the session, and is not shown after a confirmation. Checks B8 and B9 |
| A review of criterion 4 | The technologies and the ownership history of an asset could not be sorted | Both tables sort by a column header, within the rows of the page. Two tests in `asset-detail-view.test.tsx` |

### The pages in a browser

The 36 checks of `/tmp/preview-check/wp10-check.mjs` were run against the
preview (`http://127.0.0.1:3000`, the website's own origin and its `/api`
rewrite) in headless Chromium 158, at 1440 x 900 and at 390 x 844 for the
width. Two browser contexts were used: the owner of the preview organization,
whose data is the synthetic assessment of WP9 (two findings, one of them on an
asset that was deleted), and an organization that the check registers. All 36
pass. No console error or warning, no failed request, and no 4xx or 5xx
response was seen, apart from the two the check expects: the 401 of the session
check of a visitor, and the refusal to start an assessment.

| Area | Result |
| --- | --- |
| The assessments list | signs in; the list shows the rows of the API; no sideways scrolling |
| The assessment page | scope, check groups, the stored result, the findings and the hosts are shown; a finding of a deleted asset is named so; nothing from stored text is interpreted as markup |
| The findings catalog | the rows and the counts of the API (posture score, open risk); the severity filter is in the URL and narrows the list; a filtered list with no result offers to clear the filters |
| The finding page | the facts, the rule texts, the evidence as text lines, the triage form and the history; a saved triage is in the history with the actor's name; the check puts the finding back to open |
| The asset page | the details and the counts of the API; the five tabs are read from the API; the edit dialog starts from the stored values and has nothing to save; the API refuses to start an assessment, and its message is shown unchanged in the dialog |
| The width | no sideways scrolling at 390 px on the assessments list, the findings catalog and the asset page; the five asset tabs are all in view on a phone, and the tab named by the URL is selected |
| A new organization | registration signs in; the empty pages of assets, assessments and findings say what to do; an asset is created with the attestation and opens its own page, pending verification |
| The verification email | the message in the development outbox carries a link to `/verify-email` with a 43-character token; opening the link sends no request; the button confirms the address, the member stays signed in, and one next step is offered; without a token the page offers a new email |
| The end | the asset is deleted after a confirmation, and the member signs out |

What the check cannot show:

| Not shown | Why | Covered by |
| --- | --- | --- |
| The five-second refresh of a queued or running assessment | No assessment could be started in the preview: the email of the preview account is not verified, and the asset of the new organization is not verified either | `use-poll.test.tsx` for the timer, `scan-polling.test.tsx` for what each page follows |
| Cancelling an assessment, and the report dialog of the assessment page | The same; the dialog was not opened | `scan-detail-view.test.tsx` |
| Sorting by a column header | The check does not click a header, and the preview asset has no technology and no ownership challenge to sort | `data-table.test.tsx`, `use-table-sort.test.tsx`, `asset-detail-view.test.tsx` |
| The second page of a pager | The preview holds four findings and two assessments | the tests of the lists |
| A record of another organization | Only the preview organization has data | the three "not found" tests |
| Controls hidden from a role | Both sessions are owners | the tests of the pages and of the shell |

### Acceptance criteria

| # | State | Evidence |
| --- | --- | --- |
| 1 | met | the pages of "Scope"; checks B6 to B8 for the link in the email |
| 2 | met | every number is a field of an API response; the tests assert the API's values |
| 3 | met | the tests of the states and of the pages; checks B2 to B4 |
| 4 | met | the tests of the lists and of the tables; every row that names a record links to its page |
| 5 | met | the tests of the roles; check A18 |
| 6 | met | the three "not found" tests |
| 7 | met | checks A5 and A10; `evidence.test.ts` |
| 8 | met | checks A3, A15 and A19 to A22 |
| 9 | met | the gates |
| 10 | met | the whole suite passes, the tests of the earlier pages among them |

### The running preview

- The website serves the build of the final code, made with
  `PREVIEW_FRAME_ANCESTORS=https://arena.ai`.
- The API was not restarted for WP10; no backend file changed.
- The development database holds what the checks wrote: seven organizations
  registered by the runs of the check, and the triage history of the preview
  finding, two events per run.
- Two development rate-limit counters were cleared once, after the earlier
  runs of the check had used them up: the `email-verification` bucket (10 an
  hour per address) and the `scan` bucket of the preview organization (5 an
  hour). No other configuration of the API was changed.

## Not done

- No pull request, no merge into `main`, no deployment.
- No component tests for the pages that WP10 did not write:
  `verify-asset-dialog.tsx`, the sign-in, registration, forgot-password and
  reset-password forms, the reports pages and dialog, the settings pages, and
  the dashboard. Their behavior is unchanged.
- No backend change; the backend suite was not run again.
- Not seen in a browser: the five-second refresh, cancelling an assessment,
  the report dialog of the assessment page, sorting by a column header, the
  second page of a pager, the pages of another organization's records, and
  the controls hidden from a role.
- Out of scope stays out of scope: notifications, the audit log, member
  management, CVE enrichment, and the pages of later phases.
