# WP9: PDF reports

WP9 turns a completed assessment into a PDF report. The API creates a report
row and publishes a task; a worker builds the PDF in memory, stores it in a
private directory, and records its size and SHA-256 on the row; the API serves
the stored file to the caller's organization and to nobody else. The API never
builds a PDF.

**Status: implemented on 2026-12-10; deletion with the asset added on
2026-12-11.** Every gate listed under "Results" was run on the final source,
and every item of the plan's report-storage gate is met. The work is
uncommitted: nothing has been committed, pushed, merged, or deployed.

## Mapping to the roadmap

| Roadmap (`docs/01`, Section 5.1) | Project package | State |
| --- | --- | --- |
| WP8 — Dashboard analytics | `docs/05-wp8-dashboard.md` | merged into `main` as `8325ca4` |
| WP9 — PDF reports | **WP9 (this document)** | implemented on 2026-12-10; not committed |
| WP10 — Design system, application shell, and all pages | a later package | the two report pages exist; the other pages are labeled "soon" |

## Objectives

1. `POST /api/v1/reports` queues a report for a completed assessment of the
   caller's organization and answers `202` with the queued row. A worker on the
   `reports` queue generates the PDF.
2. The PDF holds the executive summary, the asset information, the assessment
   date, and the findings with their severity, evidence, risk explanation, and
   remediation. It states that the assessment is not a penetration test and
   that the posture score is provisional.
3. The file is stored outside every web root, under a key built from two
   UUIDs, with mode `0600` in a `0700` directory. No response carries the
   storage key and no public address exists.
4. A report is listed, read, and downloaded by a viewer or higher, and
   requested by an analyst or higher. A report or an assessment of another
   organization is not found, whatever the caller's role.
5. The two report pages of the web application (`/reports` and
   `/reports/[id]`) list, request, and download reports.
6. Deleting an organization removes the report files before the rows that name
   them, and leaves every audit row in place.
7. Deleting an asset deletes that asset's report rows and the files stored for
   them, and nothing else.

## Decisions

Approved by the user on 2026-12-10, and on 2026-12-11 for the last row:

| Decision | What it means here |
| --- | --- |
| `grant_reports` | Migration `0004_report_worker_grants` grants `SELECT, UPDATE` on `reports` to `cybershield_worker`, and nothing else. The API still creates every row, so the worker has no `INSERT`; the worker never removes a report, so it has no `DELETE`. Row-level security is unchanged. |
| `add_pypdf` | `pypdf==7.3.1` is a development dependency (`backend/requirements-dev.txt`). The PDF tests read the generated file's text back instead of asserting on the builder's internals. |
| `with_page` | The package is not API-only. It ships the two report pages of the web application, `/reports` and `/reports/[id]`, and every page of the PDF carries a footer with the report id, the confidentiality line, and the page number. |
| `delete_with_asset` | Deleting an asset deletes its report rows and the files stored for them, as the plan requires (Section 5.3, "Report storage, download authorization, and retention"). The user directed this on 2026-12-11; it replaces the `keep_until_retention` decision taken on 2026-12-10. It is not a retention policy: a report still has no expiry of its own, `retention_until` is still the assessment's `finished_at` plus `SCAN_RETENTION_MONTHS` (12 by default), and nothing removes a report when that date passes. |

## Architecture

### The four routes

All routes are under `/api/v1/reports`, take no organization id, and read the
caller's own organization.

| Route | Action (minimum role) | Answers |
| --- | --- | --- |
| `POST ""` | `report.create` (analyst) | `202` with the queued report. Body `{"scan_id"}` and no other field; a CSRF header is required. `404` for an assessment of another organization or one that does not exist. `409 scan_not_completed` with `details.status`. `409 report_in_progress` with `details.report_id` while a report of the same assessment is queued or generating. `429` with `Retry-After` above 20 requests per organization per hour. `503` when the broker cannot be reached. |
| `GET ""` | `report.read` (viewer) | A page of reports, newest first: `limit` 1 to 100 (20 by default), `offset`, optional `scan_id` and `status`. |
| `GET /{report_id}` | `report.read` (viewer) | One report. `404` for another organization. |
| `GET /{report_id}/download` | `report.download` (viewer) | The stored bytes. `409 report_not_ready` unless the status is `ready`. |

`ReportOut` carries `id`, `organization_id`, `scan_id`, `asset_id`,
`requested_by_user_id`, `type` (`assessment`), `status`, `size_bytes`,
`sha256`, `generator` (`reportlab`), `error`, `retention_until`,
`generated_at`, `created_at`, and `updated_at`. It has no storage key.

The download answers with `Content-Type: application/pdf`,
`Content-Disposition: attachment; filename="cybershield-report-<id>.pdf"`,
`Cache-Control: private, no-store`, and `X-Content-Type-Options: nosniff`.

A file that is gone, or whose size or SHA-256 no longer matches the row, marks
the report `missing` (`file_missing` or `integrity_check_failed`), writes
`report.missing`, and answers `409 report_file_missing` or
`409 report_integrity_failed`. The bytes that did not match are never
returned.

Audit rows: `report.requested`, `report.downloaded` and `report.missing`
(source `api`), `report.generated` (source `worker`), and `report.failed`
(source `api` when the report could not be queued, `worker` otherwise).

### Storage

`ReportStorage` is the interface (`put`, `get`, `delete`, `exists`);
`LocalReportStorage` is the development implementation (decision 12).

- The root is `REPORT_STORAGE_DIR`, `backend/var/reports` by default. A
  relative path is resolved against `backend/`, so the API and the worker never
  resolve it to different directories.
- A key is `{organization_id}/{report_id}.pdf`, built from two canonical
  UUIDs. A key that is not of that shape, or whose resolved path leaves the
  root, is refused.
- A write goes to a temporary file, is flushed and fsynced, gets mode `0600`,
  and is renamed over the key. The organization directory is created with mode
  `0700` and its mode is enforced on every write. A failed write removes its
  temporary file and leaves the earlier file.
- `delete` removes the file and, when it was the last one, the organization
  directory.

### The worker

`reports.generate` runs on the `reports` queue with `acks_late`,
`reject_on_worker_lost`, a soft time limit of 60 s, and a hard limit of 90 s.
It runs in four steps:

1. **Claim.** One conditional update moves the report from `queued` to
   `generating` and makes the row name the file it is about to write. A
   redelivered message, a duplicate publication, or a report that ended
   meanwhile changes no row, and the task returns `skipped` without building
   anything. A `generating` row older than 300 s (longer than the hard limit)
   has lost its worker and may be taken over.
2. **Read.** Everything the report prints is read inside the claim's
   transaction, as the worker role and inside the organization's tenant
   context, and turned into a plain `ReportDocument`.
3. **Build.** The PDF is built in memory. A file above `REPORT_MAX_BYTES`
   (10 MB) is refused: the report is failed and nothing is stored.
4. **Store.** One transaction locks the row, writes the file, sets the row to
   `ready` with the size, the SHA-256, and the generation time, and appends the
   audit row and the `report_ready` notification. A row that is gone or is no
   longer `generating` is left as it is and nothing is written, so a worker
   that lost its claim can neither replace nor remove the file of the worker
   that holds the report.

A failure after the claim records a machine-readable reason on the row, writes
`report.failed`, and notifies the requester (`report_failed`):
`scan_not_completed`, `report_too_large`, `storage_error`,
`time_limit_exceeded`, or `internal_error`. A file written for a transaction
that did not commit is removed.

A transient database failure before the claim is retried with exponential
backoff and jitter (5 s, 10 s, 20 s, plus up to one base delay), three times.
After that the queued report is failed with `worker_unavailable`, so that it
does not wait for a worker forever. A database error that is not transient is
not retried.

The task never probes a target and never changes a scan. Scan reconciliation
and Beat are unchanged. The worker is started with the reports queue added:

```
celery -A app.worker.celery_app:celery_app worker -Q scans,maintenance,reports --concurrency 1
```

### Deletion

The organization purge removes the report files of a batch before its rows, so
a row is never deleted while its file is stored. A file that cannot be removed
stops the purge before any row of that batch is deleted; the command is
resumable. `audit_logs` is not touched.

Deleting an asset (`DELETE /api/v1/assets/{id}`, `asset.delete`, admin or
higher) is a soft delete of the asset row, and a hard delete of its reports:
the files stored for them are removed and their rows are deleted in the same
transaction. The assessments, findings and audit rows of the asset stay.

`app.modules.reports.deletion.delete_reports_for_asset` does it, inside the
asset deletion's transaction:

- it selects the rows of the caller's organization with the asset's id, in id
  order, `FOR UPDATE`;
- it removes the file of every row that names one, and counts the files that
  were there (a file that is already gone is not an error);
- it deletes the rows.

The row lock is what makes the file removal safe. A worker stores a file while
it holds the row's lock, so the deletion either waits for the worker and then
removes the file it wrote, or goes first and the worker finds no row and writes
nothing. Files are removed before rows, so a row is never deleted while its
file is stored.

A file that cannot be removed raises: the transaction is rolled back, the asset
is not deleted, no `asset.deleted` row is written, and the API answers `503`.
The files removed before the failure are gone; their rows remain and are
marked `missing` on the next download. The `asset.deleted` audit row records
`reports_deleted` and `report_files_deleted` next to the existing fields. The
audit rows of the deleted reports are kept, as the plan requires for asset
deletion.

Reports of an asset that was soft deleted before this behavior existed are not
swept: they stay until the organization is purged.

### The PDF

`build_report_pdf` is a pure function: no database, no clock, no filesystem,
no network. The file is A4, light and print-friendly, with the brand orange as
the only accent (decision 9). The text is set in ReportLab's bundled Bitstream
Vera faces, registered under project names and embedded as subsets, so the
file does not depend on fonts installed on the reader's machine.

- A cover with the organization, the report id, the assessment id, and the
  generation time.
- The notice "What this report is, and what it is not": not a penetration
  test, what "evidence-confirmed" means, and the provisional posture score.
- Six sections: executive summary, asset information, assessment scope and
  coverage, findings, severity legend, and detected technologies.
- The findings are the rows whose most recent observation is this assessment,
  most severe first. Each prints its rule id and title, severity, asset,
  evidence status, triage status, rule version, first and last seen,
  description ("Why this matters"), evidence, remediation, verification steps,
  and references. When the number of listed findings differs from the number
  the assessment recorded, the report says so in words.
- Evidence is text. The builder uses no markup-parsing flowable, so a value
  that looks like markup is drawn as the characters it is. Control and
  formatting characters, and characters the fonts cannot draw, are printed as
  a visible escape.
- Every page carries the footer: the report id, the confidentiality line, and
  the page number.

### Security

| Control | Where |
| --- | --- |
| Every route requires a session and declares an action; the minimum role comes from the matrix | `app.core.permissions`, `router.py` |
| A report or an assessment of another organization is not found, whatever the role; row-level security applies to the application role and to the worker role | `service.py`, `collector.py`, `tests/reports/test_report_cross_tenant.py` |
| The storage key comes from the row, never from the request; a key is two UUIDs, and a path that leaves the root is refused | `service.read_report_file`, `storage.py` |
| The file is private (`0600` in a `0700` directory), outside every web root; no response carries the key or a public address | `storage.py`, `schemas.py` |
| A download is an attachment with `private, no-store` and `nosniff`, and the bytes are returned only if their size and SHA-256 match the row | `router.py`, `service.py` |
| Creating a report is CSRF-protected and limited to 20 per organization per hour | `app.core.rate_limit` |
| Evidence is drawn as text; control, formatting and unsupported characters are escaped | `pdf.py` |
| Every request, generation, failure, download and missing file is audited, and audit rows are never deleted with the tenant | `service.py`, `report_tasks.py`, `purge.py` |
| The organization purge removes files before rows, and stops before deleting any row of a batch whose file cannot be removed | `purge.py` |
| Deleting an asset deletes only the reports of that asset and of the caller's organization, under the rows' locks, files before rows; a file that cannot be removed leaves the asset in place | `reports/deletion.py`, `assets/service.py` |

### The API server's keep-alive timeout

The report pages poll every five seconds, which is uvicorn's default keep-alive
timeout. A proxy that reuses an idle connection to the API (the Next.js
rewrite of the preview, for one) then writes the next poll into a socket the
server is closing at that moment, gets `ECONNRESET`, and answers 500 for a
request the API never saw. The page shows that as a failed poll.

The API is therefore started with `--timeout-keep-alive 65`. The flag is in
the command `app/main.py` documents and in the command `tools/dev_services.py`
prints. It is a start-up flag, not a setting of the application.

### Frontend

| File | What it holds |
| --- | --- |
| `src/app/(dashboard)/reports/page.tsx` | The list page (server component, title "Reports"). |
| `src/app/(dashboard)/reports/[id]/page.tsx` | The detail page (server component, title "Report"). |
| `src/components/reports/reports-view.tsx` | Status filter, pagination, the poll, the request dialog, the table. |
| `src/components/reports/report-detail-view.tsx` | The report's details, the poll, the download. |
| `src/components/reports/request-report-dialog.tsx` | The completed assessments to choose from, and the request. |
| `src/components/reports/report-table.tsx`, `download-button.tsx`, `report-status-badge.tsx`, `report-labels.ts` | The table, the download, the status badge, and the wording of the failure reasons. |
| `src/lib/api/reports.ts`, `src/lib/api/scans.ts` | The four report endpoints and the assessment list the dialog reads. |
| `src/hooks/use-reports.ts` | The list, one report, the completed assessments, and the 5-second poll. |
| `src/lib/api/client.ts` | `apiBlob`, which fetches a file and turns an error answer into the usual `ApiError`. |

The poll is armed only while a report on screen is queued or generating. A
tick is skipped while a request is in flight, and a failed poll clears the
timer and shows the error with a way to try again.

The download is fetched, not opened in a tab, so a refused download is
reported on the page. The identifier from the address bar is encoded before it
becomes part of a path. Reports is `live` in the navigation.

One existing component changed with the deletion behavior: the description of
`src/components/assets/delete-asset-dialog.tsx` now says that the asset's PDF
reports are removed too.

## Test strategy

| File | Tests | What it covers |
| --- | --- | --- |
| `backend/tests/reports/test_report_storage.py` | 48 | Keys, file and directory modes, atomic replace, traversal, the configured directory, deletion with the purge, and deletion with the asset: the rows, the files, the other assets, the other organizations, the row lock, a file that cannot be removed, and the permission. |
| `backend/tests/reports/test_report_pdf.py` | 31 | The sections, the wording, evidence as text, escapes, the footer, the size cap, read back with `pypdf`. |
| `backend/tests/reports/test_report_collector.py` | 21 | What the document holds, the stored summary, the scope, and one organization only, read as the worker role. |
| `backend/tests/reports/test_reports_api.py` | 43 | Request, list, read, download, the rate limit, the refusal codes, the audit rows, and the absence of the storage key. |
| `backend/tests/reports/test_report_permissions.py` | 9 | Every route against every role, generated from the matrix. |
| `backend/tests/reports/test_report_cross_tenant.py` | 7 | Another organization's reports and assessments, for every role, with row-level security for the application and the worker role. |
| `backend/tests/reports/test_report_worker.py` | 40 | The task end to end, redelivery, the claim, a lost claim, every failure, the retries, and the publication. |

Three existing files gained tests: `tests/core/test_config.py` (the report
settings), `tests/db/test_migrations.py` (migration `0004`), and
`tests/worker/test_redelivery.py` (the task's queue and delivery settings). One
existing assertion changed with the deletion behavior:
`tests/assets/test_asset_api.py` expects the two new fields in the
`asset.deleted` audit row.

The two pages were also exercised in a headless Chromium against the running
preview. The script, its screenshots and its results are outside the repository
(`/tmp/wp9-scratch/browser_check.mjs`, `results/browser-check.json`,
`shots/`). The frontend gained no test tool, as in WP8 (D11).

## Quality gates

| Gate | Command |
| --- | --- |
| Format | `ruff format --check app tools migrations tests` |
| Lint | `ruff check app tools migrations tests` |
| Types | `mypy` |
| Tests | `pytest -q --cov=app` (baseline after WP8: 1,597 tests, 97 %) |
| Migrations | `alembic check` |
| Backend supply chain | `pip-audit -r requirements.txt --strict` |
| Frontend | `npm run lint`, `npm run typecheck`, `npm run build`, `npm audit` |

## Results (2026-12-10, and 2026-12-11 for the asset deletion)

### Backend gates

| Gate | Result |
| --- | --- |
| `ruff format --check app tools migrations tests` | 239 files already formatted |
| `ruff check app tools migrations tests` | All checks passed |
| `mypy` | no issues in 119 source files |
| `pytest -q --cov=app` | 1,803 passed, 3 warnings, in 5 min 29 s (328.96 s); 97 % total coverage (after WP8: 1,597 tests, 97 %) |
| Reports coverage | `collector.py`, `deletion.py`, `dependencies.py`, `models.py`, `pdf.py`, `router.py`, `schemas.py`, `service.py`, `storage.py`, and `worker/report_tasks.py` at 100 % of statements and branches |
| `alembic check` on the development database at `0004_report_worker_grants` | `No new upgrade operations detected.` |
| `pip-audit -r requirements.txt --strict` | `No known vulnerabilities found` |

The 199 new tests are the seven files of `backend/tests/reports/`: 190 on
2026-12-10, then ten for the asset deletion and one test of the earlier
behavior replaced. Seven more were added to the three existing files.
`reportlab==5.1.3` was already a runtime dependency; `pypdf==7.3.1` is the only
dependency added, and it is a development one.

### Frontend gates

| Gate | Result |
| --- | --- |
| `npm run lint` | clean |
| `npm run typecheck` | clean |
| `npm run build` | clean; `/reports` is static and `/reports/[id]` is dynamic. Made again on 2026-12-11, after the asset dialog's text changed, and that is the build the preview serves |
| `npm audit` | found 0 vulnerabilities |

### Asset deletion (2026-12-11)

Ten tests in `backend/tests/reports/test_report_storage.py` cover the deletion
of an asset's reports. The file passes 48 of 48.

| Test | What it shows |
| --- | --- |
| `test_deleting_an_asset_removes_its_report_rows_and_their_files` | `DELETE /api/v1/assets/{id}` answers `200`. The asset's six rows (two ready with files, one failed, one whose file is gone, one claimed by a worker, one requested through the API) are deleted, the two files are removed, the organization's directory goes with its last file, the asset row and its assessment stay, the `asset.deleted` row records `reports_deleted: 6` and `report_files_deleted: 2`, and the audit rows of a deleted report are kept |
| `test_deleting_an_asset_leaves_the_reports_of_the_organizations_other_assets_alone` | Another asset of the same organization keeps its rows and files, and its reports still download |
| `test_deleting_an_asset_leaves_another_organization_alone` | Another organization cannot delete the asset (`404`) and nothing changes. After the deletion, its report row, file and download are untouched |
| `test_the_deletion_names_the_organization_as_well_as_the_asset` | With a superuser session, which row-level security does not restrict, naming another organization's asset deletes nothing; naming the caller's own deletes one row and one file |
| `test_row_level_security_hides_another_organizations_reports_from_the_deletion` | As the application role bound to one organization, the deletion removes that organization's report and cannot see the other organization's |
| `test_a_report_whose_generation_has_not_ended_is_deleted_and_its_worker_writes_nothing` | A queued report and a stale `generating` report are deleted; the worker then returns `skipped` for both and writes no file |
| `test_the_deletion_waits_for_a_worker_that_is_storing_the_file` | A worker holds the row's lock and writes the file while the deletion runs in another thread. The deletion waits, then removes the file the worker wrote and the row |
| `test_the_asset_is_kept_when_a_report_file_cannot_be_removed` | A storage that refuses to remove a file answers `503 service_unavailable`. The asset stays visible, the rows and files stay, and no `asset.deleted` row is written. With a working storage the deletion goes through |
| `test_deleting_an_asset_needs_the_permission_and_keeps_the_reports` | An analyst gets `403`; the rows and files stay |
| `test_the_purge_still_removes_what_is_left_after_an_asset_was_deleted` | After the deletion, the purge removes the other asset's report and both asset rows, and keeps the `asset.deleted` audit row |

Two of the tests were checked against the implementation: without the row lock
the seventh fails (the row is deleted and the worker's file is left behind),
and without the organization filter the fourth fails (the other organization's
report is deleted).

### The pages in a browser

The 63 checks of `/tmp/wp9-scratch/browser_check.mjs` were run against the
preview at 1440 x 900, and at 390 x 844 for the width, signed in as the owner
of the preview organization. The report worker was paused (`SIGSTOP`) while a
queued report was on screen and resumed afterwards, so the queued state is
real: the API held a queued report, and the worker generated it later. All 63
pass.

| Area | Result |
| --- | --- |
| Anonymous | `/reports` and `/reports/<id>` ask to sign in, make no report request, and log only the 401 of the session check |
| The list | one row per report of the API, newest first; the asset, assessment, status, size and time of a row equal the API's fields; Refresh, Request report, six filter choices and a disabled pager; Reports is a live navigation item and the current page; three API requests, each once, all 200; no console error, failed request or 4xx/5xx; nothing requested in the 12 s while no report is pending |
| The filter | "Ready" asks for `status=ready` and lists only ready reports; "Failed" and "File missing" show the empty state without a pager; "Show every report" clears the filter |
| The request | the dialog is modal, lists the completed assessment with its finish time, closes on Escape, and keeps the submit disabled until an assessment is chosen; the API answers 202 with a queued report that carries no storage key; a toast confirms; the new row is first, queued, without a size or a download |
| The poll | the list is read every 5.00 s while the report is queued, never two requests at once; when the worker resumes, the row becomes Ready with its size and a download, the polling line goes, and nothing is requested in the 12 s after |
| The download | the button fetches the PDF and names the file as the API's `Content-Disposition` does; the saved file is the stored report byte for byte (size and SHA-256); no error toast; the object address is released ten seconds later |
| The detail page | status, asset, assessment, requested ("· you"), generated, size, SHA-256, retention and generator equal the API's fields; All reports, Refresh and Download; the file is not shown on the page; the download saves the same file; "All reports" returns to the list |
| The detail page while queued | Queued, with no size, checksum or download, and the polling line; read every 5.00 s; becomes Ready with its size and checksum when the worker resumes; nothing requested afterwards |
| A failed poll | a 500 on the list poll and a network failure on the detail poll each show the error with "Try again" and stop the timer: nothing is requested in the 12 s after; "Try again" reloads and arms the poll again |
| Identifiers | `not-a-uuid` is refused by the API (422) and shown as a load error; an unknown id is "Report not found" (404) without a way to try again; `..%2F..%2Fetc%2Fpasswd` reaches no file |
| Roles | without `report.create` the request button is disabled and says why, and the download stays (the session payload was replaced for this check) |
| Loading | skeleton rows and no report while the list is read; replaced by the rows of the API |
| Width | no sideways scrolling at 390 px on either page |
| A simulated list | with the API's answer replaced by 25 reports: "Showing 1–20 of 25" with Previous disabled and Next enabled; Next asks for `offset=20` and shows 21–25; Previous returns; a generating row shows "Generating" and arms the poll; a failed row shows its reason in words; a missing file shows "File missing" and its reason |
| The preview afterwards | every report requested in the run is ready |

The check was not run again on 2026-12-11. The only frontend change was the
asset dialog's text, and after the rebuild `/reports` and `/reports/<id>`
answered `200` with their titles and the `frame-ancestors` header.

The browser check found one defect, which is fixed: the keep-alive race
described above. Before the API was restarted with `--timeout-keep-alive 65`,
the website's proxy answered one poll in six with 500, and the page showed
"The API reported an error." while the report was still queued. In the run
after the restart every poll was answered 200.

Two things the check cannot show with real data in the preview: the
"Generating" state, because the worker generates a report in about a tenth of
a second, and the second page of the pager, because the limit of 20 requests
an hour does not allow 21 real reports. Both were checked with the simulated
list, which writes nothing.

### The running preview

The preview runs the final code. Four things changed in it, each with a
reason:

- **The API was restarted three times.** It had been started before the reports
  router existed and answered `404` for `/api/v1/reports`. Later it was
  restarted with `--timeout-keep-alive 65`, after the browser check found the
  keep-alive race. On 2026-12-11 it was restarted again, so that it runs the
  asset-deletion code.
- **A report worker was started** with
  `celery -A app.worker.celery_app:celery_app worker -Q reports --concurrency 1`.
  The scan worker of the preview consumes `scans` and `maintenance` only, and
  was not touched. The report worker is left running.
- **The website was rebuilt and restarted.** It serves a production build, and
  the `frame-ancestors` header is written into the build: the build has to be
  made with `PREVIEW_FRAME_ANCESTORS` set, or the preview pane cannot embed
  the page. It was built again on 2026-12-11, after the asset dialog's text
  changed.
- **Reports were requested** by the checks: the preview database now holds 13
  reports of the one synthetic assessment, and one soft-deleted second asset
  whose report was deleted with it.

The development database had no assessment, so one synthetic assessment was
created for the check: the hostname `preview-check.example` (a reserved TLD),
two findings taken verbatim from the rule catalog, and the summary an
assessment stores. Nothing was scanned.

The whole path was then run through the website's own origin
(`http://127.0.0.1:3000`, the frontend's `/api` rewrite):

| Step | Result |
| --- | --- |
| Sign in | `200`; the account is the owner of its organization |
| Request | `202`, status `queued`, `retention_until` 2027-12-10, no storage key in the body |
| Worker | `reports.generate` succeeded in 0.14 s with the result `ready` |
| Report | status `ready`, 50,873 bytes, SHA-256 recorded |
| Download | `200`, `application/pdf`, `attachment`, `private, no-store`, `nosniff`; the bytes start with `%PDF` and their SHA-256 equals the row's |
| File on disk | `backend/var/reports/<organization>/<report>.pdf`, mode `0600` in a `0700` directory, byte for byte the download |
| Without a session | `401` |
| The storage directory through the website | `404` |
| The two pages | `/reports` and `/reports/<id>` answer `200` with the titles "Reports" and "Report" |

The PDF has four pages and holds the organization, the hostname, both findings
with their titles, the notice, the provisional posture score with its formula,
the technology, and the remediation sections.

Its fonts were read back from the stored file: all 189 text runs are drawn
with the two embedded Vera subsets (`BitstreamVeraSans-Roman` and
`BitstreamVeraSans-Bold`, each carrying a `FontFile2`). The standard Helvetica
is named as the canvas's initial font and no text is drawn with it, so the
file does not depend on a font installed on the reader's machine.

The asset deletion was then run in the preview through the website's own
origin (`/tmp/wp9-scratch/asset_deletion_flow.py`). A second synthetic asset,
`preview-check-two.example`, was created through the API and given a completed
assessment the way the first one was.

| Step | Result |
| --- | --- |
| Request a report for each asset | `202` twice; both reports became `ready` (50,887 and 50,889 bytes) |
| Download both | `200` twice; the SHA-256 of each download equals its row; both files are on disk with mode `0600` |
| Delete the second asset | `200`, `{"message": "The asset was deleted."}` |
| The deleted asset | `404`; the first asset `200` |
| The deleted asset's report | `404`; its download `404` |
| The list | 13 reports, all of the first asset; the deleted asset's report is not among them |
| The first asset's report | `200`; the download returns the same bytes; its file is still on disk and equals the download |
| The deleted asset's assessment | `200`: the asset is only soft deleted |
| Delete it again | `404` |
| The file of the deleted report | gone from `backend/var/reports/<organization>/` |
| The `asset.deleted` audit row | `reports_deleted: 1`, `report_files_deleted: 1`, `challenges_cancelled: 0` |
| The audit rows of the deleted report | `report.requested`, `report.generated`, `report.downloaded`: kept |

### Acceptance criteria

| `docs/01` | State | Evidence |
| --- | --- | --- |
| Section 5.8, gate "PDF report storage": private storage with `0600` files, key built from UUIDs only, no path traversal, deletion with the asset | met | `test_report_storage.py` (48 tests): the first three items, and deletion with the asset in the ten tests listed under "Results" |
| Section 5.8, gate "Tenant authorization" | met | `test_report_cross_tenant.py` (7) and `test_report_permissions.py` (9) |
| Section 5.8, "PDF": required sections, no markup injection from evidence, size limits | met | `test_report_pdf.py` (31) |
| Section 5.8, "Frontend": type check, lint, production build; empty, loading and error states | met for the two report pages, without component tests | the frontend gates and the browser check; the frontend has no component test tool (D11 of WP8) |
| Section 5.9, criterion 5: the report's content | met | `test_report_pdf.py`, `test_report_collector.py` (21), and the downloaded file of the preview |
| Section 5.9, criterion 11: 404 for another organization | met | `test_report_cross_tenant.py` |
| Section 5.9, criterion 14: organization deletion removes the files and keeps the audit rows | met | the three purge tests of `test_report_storage.py`, and `tests/organizations/test_organization_deletion.py` |
| Section 5.9, criterion 15: every acceptance gate has run | met for the two gates of WP9 | the tables above |

## Risks and remaining questions

- **Reports of assets deleted earlier stay.** An asset that was soft deleted
  before this behavior existed keeps its report rows and files until the
  organization is purged. Nothing sweeps them, and no retention rule was added
  for them.
- **A report file that cannot be removed keeps the asset.** The deletion
  answers `503` and leaves the asset and the rows in place, but the files that
  were removed before the failure are gone; their rows are marked `missing` on
  the next download and the reports can be requested again.
- **A report requested while the asset is being deleted.** The deletion and a
  request for a report of the same asset are not serialized: a request that
  commits after the deletion leaves a report of a deleted asset, which stays
  until the organization is purged. This is read from the code, not an executed
  test. Closing it needs a rule for requests on an assessment of a deleted
  asset, which this package does not add.
- **A worker that lost its claim can still fail the report.** It writes nothing
  (tested for both orders), but its failure path only checks the status, so it
  can mark `failed` a report another worker is generating. The report then has
  to be requested again. Telling the two claims apart needs a claim token on
  the row, which this package does not add.
- **A report whose worker died stays `generating`** until the next request for
  the same assessment, which marks it `failed` (`worker_lost`) and queues a new
  report. No sweep looks for it.
- **Nothing expires a report.** `retention_until` is recorded, and the
  scheduled expiry is Phase 4. A report row removed by a cascade outside the
  purge leaves its file behind.
- **The keep-alive timeout is a start-up flag.** A deployment that starts
  uvicorn without `--timeout-keep-alive` will see sporadic 500s on the report
  poll behind a proxy that reuses connections.
- **The browser check covers one organization and one synthetic assessment.**
  The "Generating" state and the second page of the pager were checked with a
  simulated list.
- **The preview database holds the synthetic assessment and 13 reports** of
  it, and the soft-deleted second asset of the deletion check.

## Not done

No commit, no push, no pull request, no merge, and no deployment. No retention
run.
