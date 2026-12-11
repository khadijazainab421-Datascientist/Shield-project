# WP5-B: the assessment worker and the scans API

WP5-B made the WP5-A scanner reachable. It added the Celery worker that runs an
assessment, the scans module (models, persistence, service, router), the
`scan.*` audit events, the scan notifications, and migration `0003`. Reports and
PDF export are WP9 and are not part of this package.

## What is in WP5-B

| Area | Where |
| --- | --- |
| Celery application, queues, publishing | `app/worker/celery_app.py` |
| The assessment task, the stale-scan sweep | `app/worker/tasks.py` |
| The worker's own database engine and role | `app/worker/db.py` |
| Progress and heartbeat writes | `app/worker/progress.py` |
| Scan, job, and scope models | `app/modules/scans/models.py` |
| Findings, components, summary, observations, notifications | `app/modules/scans/persistence.py` |
| Scan creation, listing, cancellation | `app/modules/scans/{schemas,service,router}.py` |
| Worker role, scan lifecycle columns, scope index | `migrations/versions/0003_worker_and_scan_lifecycle.py` |
| The only WP5-A change: a `run.started(host, group)` hook | `app/scanner/runner.py` |

## Running the worker

```
cd backend
celery -A app.worker.celery_app:celery_app worker -Q scans,maintenance --concurrency 1
celery -A app.worker.celery_app:celery_app beat
```

The worker connects as `cybershield_worker` through `WORKER_DATABASE_URL` and
never as the application role. It refuses to start without that setting.

WP9 added a third queue, `reports`: a worker that also generates PDF reports
is started with `-Q scans,maintenance,reports` (see `docs/06-wp9-pdf-reports.md`).

| Setting | Default | Meaning |
| --- | --- | --- |
| `WORKER_DATABASE_URL` | — | The worker role's connection. Required in production. |
| `SCAN_QUEUE`, `MAINTENANCE_QUEUE` | `scans`, `maintenance` | Assessments and the periodic sweep. |
| `SCAN_SOFT_TIME_LIMIT_SECONDS`, `SCAN_HARD_TIME_LIMIT_SECONDS` | 330, 360 | Time limits of one assessment task. |
| `SCAN_VISIBILITY_TIMEOUT_SECONDS` | 480 | Must exceed the hard limit, so a healthy assessment is never redelivered. |
| `SCAN_HEARTBEAT_INTERVAL_SECONDS` | 10 | How often a running scan writes its heartbeat. |
| `SCAN_STALE_AFTER_SECONDS` | 120 | A running scan older than this is failed as `worker_lost`. |
| `SCAN_RECONCILE_INTERVAL_SECONDS` | 60 | How often beat publishes the sweep. |
| `SCAN_TASK_MAX_RETRIES`, `SCAN_TASK_RETRY_DELAY_SECONDS` | 3, 5 | Retries of a database failure before the claim, with jittered backoff. |
| `WORKER_CONCURRENCY` | 1 | One assessment at a time per worker process. |

## The API

| Endpoint | Action | Who |
| --- | --- | --- |
| `POST /api/v1/scans` | `SCAN_CREATE` | analyst, admin, owner |
| `GET /api/v1/scans` | `SCAN_READ` | viewer and above |
| `GET /api/v1/scans/{id}` | `SCAN_READ` | viewer and above |
| `POST /api/v1/scans/{id}/cancel` | `SCAN_CANCEL` | analyst, admin, owner |
| `GET /api/v1/assets/{id}/scans` | `SCAN_READ` | viewer and above |

`POST /scans` takes one `asset_id` and up to `SCAN_MAX_ADDITIONAL_ASSETS` (3)
`additional_asset_ids` of the same asset type. It refuses with `403
email_not_verified`, `404` for an asset of another organization, `409
asset_not_verified`, `409 scan_already_active` when a hostname of the scope is
already queued or running, and `503 service_unavailable` when the broker cannot
be reached. Creation is rate-limited per organization
(`SCAN_RATE_LIMIT_PER_HOUR`, 5 by default).

A scan of another organization is `404` for a role that may read scans and
`403` for a role that may not, the same as an id that does not exist. No route
takes an organization id.

## The lifecycle

1. **Create.** The API writes the scan (`queued`), its scope rows, and one job
   per check group and hostname, audits `scan.created`, commits, and only then
   publishes `scans.run_scan(scan_id, organization_id)`. A publish failure
   fails the scan with `enqueue_failed`, releases the scope, audits
   `scan.failed`, and returns 503 with the scan id.
2. **Claim.** One conditional update moves the scan from `queued` to `running`
   and writes the first heartbeat. A redelivered message, a duplicate
   publication, or a scan cancelled meanwhile changes no row, and the task
   returns without touching the network.
3. **Re-verify.** Every asset of the approved scope must still be verified, not
   deleted, and still carry the approved hostname. Otherwise the scan fails
   without a single request.
4. **Assess.** The WP5-A runner runs with the worker's resolver, egress policy,
   and budgets. Progress is written per check group, the heartbeat on a timer,
   and the cancellation flag is polled between groups.
5. **Store.** One transaction locks the scan row, checks that it is still
   running with no cancellation request, and then writes the findings, the
   components, the summary, the observations, the audit entry, and the
   notification. A cancellation that arrived first wins: the scan is stored as
   `cancelled` and nothing else is written.

**Exclusivity.** A partial unique index, `uq_scan_scope_active_hostname
(organization_id, hostname) WHERE released_at IS NULL`, makes two active scans
of one hostname impossible. The API inserts the scope rows; the worker, the
sweep, cancellation, and organization deletion release them when a scan ends.

**Cancellation.** A queued scan is cancelled at once by the API. A running scan
is asked to stop (`cancel_requested_at`); it keeps its `running` status until
the worker notices, and nothing it observed is stored. Asking twice changes
nothing. A finished scan returns `409 scan_not_cancellable`.

**A lost worker.** A worker that dies after the claim is never re-run against
the target. Its message may be redelivered, but the claim gate refuses it, and
the sweep fails the scan as `worker_lost` once the heartbeat is older than
`SCAN_STALE_AFTER_SECONDS`. The same sweep re-publishes a queued scan whose
message the broker lost. Candidates come from `stale_scan_candidates`, a
SECURITY DEFINER function that returns identifiers only, and every candidate is
re-checked inside its own tenant transaction.

**Retries.** Only a database failure before the claim is retried (at most three
times, jittered exponential backoff). Only the store step is retried on a
transient database failure (three attempts). The target is never probed twice.

## What is stored

| Table | Written by the worker |
| --- | --- |
| `scans` | status, `started_at`, `finished_at`, `heartbeat_at`, `error`, `summary`, `observations` |
| `scan_jobs` | one row per hostname and check group: status, attempt, duration, error |
| `findings` | one row per `(organization, asset, fingerprint)`; `fingerprint` is SHA-256 of `rule_id|hostname|discriminator` |
| `finding_events` | `evidence_changed` when a `false_positive` finding is seen again with different evidence |
| `asset_components` | what the latest assessment saw; a component no longer seen is retired (`current = false`) |
| `audit_logs` | `scan.completed`, `scan.failed`, `scan.cancelled` with `source = worker` |
| `notifications` | one `scan_completed`, `scan_failed`, or `scan_cancelled` for the requester |

A rule that was assessed and did not fire sets `detected_in_latest = false`; a
rule that could not be assessed leaves the row alone. Observations are bounded
by count and size, and a final entry records how many were dropped. Reports and
PDF export are WP9.

## Migration 0003

The migration refuses to run unless the role `cybershield_worker` exists
(`app.cli db bootstrap` and `tools/dev_services.py` create it). It adds
`scans.cancel_requested_at`, `scans.heartbeat_at`, `ix_scans_status_heartbeat`,
`scan_scope.released_at`, the partial unique index, and the
`stale_scan_candidates(p_stale_after_seconds integer)` function. The worker role
may read `organizations` and `assets`; insert `scan_jobs`,
`asset_components`, `findings`, `finding_events`, `notifications`, and
`audit_logs`; update `scans`, `scan_jobs`, `findings`, `asset_components`, and
`scan_scope`. It may not read `users`, delete a row, insert into `scan_scope`
or `scans`, or create anything. A notification is written with the requesting
user's id and the foreign key is checked by the database, so the worker needs
no access to `users`, which carries no row-level security. The downgrade drops
the function, the grants, the indexes, and the columns, and keeps the role.

## Tests

```
cd backend
./.venv/bin/ruff format --check app tools migrations tests
./.venv/bin/ruff check app tools migrations tests
./.venv/bin/mypy
./.venv/bin/pytest -q --cov=app            # 1,418 tests, 97 % coverage
./.venv/bin/alembic check
./.venv/bin/pip-audit -r requirements.txt --strict
./.venv/bin/pip-audit -r requirements-dev.txt --strict
```

| File | Tests | What it covers |
| --- | --- | --- |
| `tests/scans/test_scan_api.py` | 19 | creation, listing, detail, progress, rate limit, broker outage, concurrent creation, overlapping scopes in opposite order |
| `tests/scans/test_scan_scope.py` | 11 | additional assets, scope release and reuse, the partial unique index, no worker access to `users` |
| `tests/scans/test_scan_cancel.py` | 10 | queued and running cancellation, idempotency, refusal, audit and notification |
| `tests/scans/test_scan_permissions.py` | 6 | the role matrix generated from `app.core.permissions` |
| `tests/scans/test_cross_tenant.py` | 8 | 404/403 equivalence, listing isolation, row-level security, the candidate function |
| `tests/scans/test_persistence.py` | 14 | findings, reopen on changed evidence, retirement, components, observations, summary |
| `tests/worker/test_scan_task.py` | 31 | claim, re-verify, assess, store, progress, heartbeat, time limit, retries, store failure, process isolation |
| `tests/worker/test_redelivery.py` | 20 | redelivery after every ending, two concurrent deliveries, lost worker, sweep, broker errors, the cancellation and completion race |

## Controlled local demonstration

The full lifecycle was run once against a target that exists only inside a
private user, network, and mount namespace: a local DNS server for
`*.demo.test`, an HTTP and HTTPS server on ports 80 and 443 with a certificate
from a throwaway authority, a local Redis, a fresh database at migration head,
the API, and the documented Celery worker and beat. No public name was
resolved and no third-party host was contacted.

| Step | Result |
| --- | --- |
| Create a scan of `target.demo.test` | `201 queued`; the worker completed all 7 groups in 0.24 s |
| Stored | 17 findings, 4 components, posture score 70, `scan.created` then `scan.completed` (`source = worker`), one `scan_completed` notification, scope released |
| Second scan of a hostname that is being assessed | `409 scan_already_active` |
| Cancel a running scan | `200`, status stays `running` with `cancel_requested_at`; the worker ended it as `cancelled` after 12 s; no findings, scope released, `scan.cancel_requested` then `scan.cancelled` |
| Cancel a scan that waits in the queue | `200 cancelled` at once, audited by the API alone, scope released |
| SIGKILL to the worker child during a scan | `WorkerLostError`; the redelivered message logged "not queued; nothing to do"; the sweep failed the scan as `worker_lost` 33.6 s later; no findings |
| Publish the message of a completed scan again | "not queued; nothing to do"; no row changed |
| Stop the broker, then create a scan | `503 service_unavailable` with the scan id; the scan is `failed` with `enqueue_failed`, scope released |
| Restart the broker, assess the same target again | completed; 17 findings updated, 0 new |

The demonstration found one defect that the test suite could not see. A worker
process imports only the modules it needs, so the `users` table was missing
from its SQLAlchemy metadata; the first flush of a finding or a scan then failed
with `NoReferencedTableError`, and the sweep failed with it. `app/worker/db.py`
now imports every model, `execute_scan` fails a scan whose result cannot be
stored instead of leaving it `running`, and two tests start a fresh interpreter
that imports only the worker, or only the API, and prove that every foreign key
resolves and that a scan row can be flushed.

## Isolated end-to-end test (closed)

**Status: complete (2026-12-08).** The lifecycle was tested end to end once
more, in a separate isolated environment that shares nothing with the preview
deployment: a private user, network, and mount namespace with loopback only, a
local DNS server for the zone `wp5b-e2e.test`, an HTTP and HTTPS fixture on
ports 80 and 443 with a certificate from a throwaway authority that is trusted
only inside the namespace, a separate Redis, a separate PostgreSQL cluster with
its own roles, and separate API, worker, and beat processes. The preview
services, their database, their Redis, and their configuration were not
changed, and no public name was resolved or contacted. The development
environment file was masked inside the namespace, so every setting came from
the isolated environment file.

| Area | Result |
| --- | --- |
| Account: register, verify through the outbox, sign in | passed |
| Scan of an unverified asset | `409 asset_not_verified` |
| Ownership by DNS TXT | verified; a missing record is refused with `record_not_found` |
| Ownership by HTTP file | refused with `destination_denied` (known limit below) |
| Queued scan to completion | 7 groups, 17 findings, 4 components, posture score 70, `scan.created` then `scan.completed`, one `scan_completed` notification, scope released |
| Scan history, scan detail, asset scans | passed |
| Heartbeat of a running scan; second scan of the same hostname | heartbeat written; `409 scan_already_active` |
| Cancel a running scan; cancel a queued scan | passed; no findings stored; scope released |
| Unauthenticated request; request without the CSRF token | `401 unauthenticated`; `403 csrf_failed` |
| Viewer role | may list scans; `403` for create and cancel |
| Another organization | `404` for the scan, the asset's scans, and scan creation; empty history |
| SIGKILL to the worker child during a scan | failed as `worker_lost` 36.3 s later; no findings |
| Message of a finished scan published again | no row changed |
| Broker stopped, then a scan created | `503 service_unavailable`; the scan is `failed` with `enqueue_failed` |
| Broker restarted, the same target assessed again | completed; 17 findings updated, 0 new |

The first run reported three failed expectations. One was the test's own
mistake: the audit trail of a verified asset is `asset.created` followed by
`asset.verified`. The expectation was corrected, and that test alone was rerun
and passed. The other two are the HTTP file method, which is the known limit
below. The full suite was not rerun after the correction.

The evidence (driver, worker, API, DNS, fixture, and database logs, the
database dump, the scan identifiers, and the before-and-after snapshots of the
preview) was kept outside the repository in `/tmp/wp5b-e2e/` and is not
committed.

## Decisions and known limits

- **The sweep runs between assessments on a single worker.** With
  `--concurrency 1` the `maintenance` message waits for the running assessment.
  An operator who needs recovery during long assessments runs a second worker
  with `-Q maintenance`.
- **A scan that is being assessed cannot be interrupted mid-request.** The
  cancellation is noticed between two check groups.
- **A retry never re-probes.** A database failure after the claim ends the scan
  (`internal_error`, or `worker_lost` if the worker could not reach the
  database to end it).
- **Public-domain assessment was not demonstrated.** The sandbox has no outbound
  HTTPS or DNS, so the demonstration used a local target and a local resolver.
- **A scan that cannot be queued because the broker is down** is failed and
  reported with 503; nothing is retried in the background.
- **Ownership verification by HTTP file cannot be exercised against a loopback
  fixture. This is an open task.** `HttpsFileFetcher` builds its guarded client
  with `EgressPolicy(allowed_ports=frozenset({443}))`; that policy's address
  check denies loopback and has no test switch, and
  `EGRESS_ALLOW_LOOPBACK_FOR_TESTS` applies only to the assessment worker's
  client. In an isolated environment whose only address is loopback the method
  therefore always answers `destination_denied`. The probe was left unchanged,
  and the isolated test used the DNS TXT method. A separate future task is
  required to decide how the HTTP file method is to be exercised.
