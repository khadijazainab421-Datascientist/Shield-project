# Runbook

Operations for the CyberShield platform: the processes, the configuration a
production start requires, the operator commands, backups, and what to do when
something stops working.

**What was and was not executed.** The development stack (PostgreSQL, Redis, the
API, two workers, beat, and the Next.js server) was running in the environment
where this document was written, and the commands marked *run here* were
executed against it. A production start, a backup, a restore, and a purge of
real data were **not** executed; the procedures that depend on them are marked
*written, not executed*. Values the roadmap leaves open are marked *owner to
set*; no number in this document is a policy unless the code sets it.

## 1. Processes

| Process | Command (from `backend/`) | Purpose |
|---|---|---|
| API | `./.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --timeout-keep-alive 65` | Serves the HTTP API. *Run here* |
| Worker, assessments | `./.venv/bin/celery -A app.worker.celery_app:celery_app worker -Q scans,maintenance --concurrency 1` | Runs assessments (`scans`) and the stale-scan sweep (`maintenance`). *Run here* |
| Worker, reports | `./.venv/bin/celery -A app.worker.celery_app:celery_app worker -Q reports --concurrency 1` | Generates PDF reports. *Run here* |
| Beat | `./.venv/bin/celery -A app.worker.celery_app:celery_app beat` | Publishes the sweep every `SCAN_RECONCILE_INTERVAL_SECONDS` (60 seconds). *Run here* |
| Frontend | `npm run build`, then `npm start` (from `frontend/`) | Serves the console on port 3000 and proxies `/api/*` and `/health/*` to `BACKEND_URL`. *Run here* as `next start` |

One worker with `-Q scans,maintenance,reports` serves all three queues. Two
workers, as here, keep report generation and the sweep from waiting behind a
running assessment.

Notes:

- Start the API with `--timeout-keep-alive 65`, as the command above does. The
  report pages poll every five seconds, which is uvicorn's default keep-alive
  timeout: a proxy that reuses an idle connection can send the next poll while
  the server is closing that connection, get `ECONNRESET`, and answer `500` for
  a request the API never saw (`docs/06`, "The API server's keep-alive
  timeout").
- Behind a reverse proxy on the same host, bind the API to the loopback
  interface (`--host 127.0.0.1`) so that it is reachable only through the proxy.
- The worker connects as its own database role and refuses to start without
  `WORKER_DATABASE_URL`.
- A worker at concurrency 1 runs one task at a time, so the sweep waits for a
  running assessment. A second worker with `-Q maintenance` keeps the sweep
  from waiting.
- `next start` serves the rewrites and headers that were resolved when the
  build ran, so `BACKEND_URL` has to be set for `npm run build`, not only for
  `npm start`.
- There is no Dockerfile and no Compose file in the repository. Running the
  processes is manual or depends on the owner's service manager. *Owner to set.*

## 2. Development environment

```bash
cd backend
./.venv/bin/python tools/dev_services.py up      # *run here*
./.venv/bin/python tools/dev_services.py status  # *run here*
./.venv/bin/python tools/dev_services.py down
```

`up` starts a PostgreSQL server (TCP disabled, Unix socket in
`backend/.dev-data/pgdata`) and a Redis server on `127.0.0.1` with a generated
password and append-only persistence, creates the four database roles, migrates
to head, and writes `backend/.env.development` with mode `0600`. The state is
recorded in `backend/.dev-data/state.json`. `down` stops both servers.

The development mail outbox is the git-ignored directory `.dev-outbox/` at the
repository root. No mail is sent in development.

## 3. Production configuration

Settings are read from the environment and from `.env` in the repository root.
`backend/.env.development` is read only when the environment variable `APP_ENV`
is not `production`. `.env.example` documents every setting.

A production start validates the configuration and refuses to start when a
check fails; the error names every problem it found. The checks are in
`app/core/config.py` and are tested by `tests/core/test_config.py`. A
production start was not run in this environment.

**Checked at start-up.** With `APP_ENV=production`:

| Setting | Requirement |
|---|---|
| `DATABASE_URL` | Set (required in every environment) |
| `APP_BASE_URL` | An `https://` URL. Verification and reset links are built from it, never from the request's `Host` header |
| `WORKER_DATABASE_URL` | Set: the worker connects as its own role |
| `REDIS_URL` or `CELERY_BROKER_URL` | At least one is set |
| `RATE_LIMIT_BACKEND` | `redis` |
| `COOKIE_SECURE` | `true` |
| `MAIL_TRANSPORT` | `smtp`, with `SMTP_HOST` and `SMTP_FROM_EMAIL` |
| `API_DOCS_ENABLED` | Not `true` |
| `EGRESS_ALLOW_LOOPBACK_FOR_TESTS`, `DEMO_SEED_ENABLED`, `CELERY_TASK_ALWAYS_EAGER` | `false` |
| `PREVIEW_FRAME_ANCESTORS` | Empty |
| `CORS_ORIGINS` | Never `*` (refused in every environment) |

The timing settings are checked against each other so that a healthy task is
never redelivered or taken over: `SCAN_HARD_TIME_LIMIT_SECONDS` above
`SCAN_SOFT_TIME_LIMIT_SECONDS`, `SCAN_VISIBILITY_TIMEOUT_SECONDS` above both
hard limits, `SCAN_STALE_AFTER_SECONDS` above three heartbeat intervals and
above `SCAN_RECONCILE_INTERVAL_SECONDS`, `REPORT_HARD_TIME_LIMIT_SECONDS` above
`REPORT_SOFT_TIME_LIMIT_SECONDS`, and `REPORT_STALE_AFTER_SECONDS` above the
report hard limit. The defaults satisfy every check.

**Not checked at start-up.** These are requirements for a correct deployment;
the application cannot verify them.

| Setting | Requirement |
|---|---|
| `DATABASE_URL` | The application role (`cybershield_app`), not the table owner |
| `MIGRATION_DATABASE_URL` | The table owner. Used only by `alembic` and `db bootstrap` |
| `RETENTION_DATABASE_URL` | The retention role. No code reads it |
| `DB_APP_PASSWORD`, `DB_WORKER_PASSWORD`, `DB_RETENTION_PASSWORD` | Given to the roles by `db bootstrap` |
| `REPORT_STORAGE_DIR` | An absolute path on the private report volume. A relative path is resolved against `backend/` |
| `TRUSTED_PROXY` | `true` only behind a proxy that overwrites `X-Forwarded-For` |
| `CORS_ORIGINS` | Empty for the normal same-origin deployment |
| `ABUSE_CONTACT_EMAIL`, `LEGAL_AUP_PATH` | Owner-provided. No code reads them |

## 4. Health

| Route | Answer | Meaning |
|---|---|---|
| `GET /health/live` | `200 {"status": "ok"}` | The process answers |
| `GET /health/ready` | `200 {"status": "ok", "checks": {"database": "ok", "redis": "ok"}}` | The API reaches its database and Redis |
| `GET /health/ready` | `503`, with the failed check in `error.details.checks` | One of them is unreachable |

Both are public and reveal no configuration value. `/health/*` is also reachable
through the frontend's proxy.

## 5. Database

```bash
cd backend
./.venv/bin/alembic upgrade head   # apply migrations (uses MIGRATION_DATABASE_URL, else DATABASE_URL)
./.venv/bin/alembic current        # the revision the database is at
./.venv/bin/alembic check          # models against a migrated database: "No new upgrade operations detected."
./.venv/bin/python -m app.cli db bootstrap   # create the four roles if they are missing (idempotent)
```

The database URL never comes from `alembic.ini`. The application never creates
tables itself. `db bootstrap` needs a superuser connection in
`MIGRATION_DATABASE_URL` and warns when a role password is empty, in which case
it does not set that password.

## 6. Operator commands

Every command runs from `backend/` with the same environment as the API. The
command line is a local process with no network listener. The membership and
account commands ask for the operator's email and password, show the planned
change, and require a typed `yes`; shell access alone is not authorization.

| Command | What it does |
|---|---|
| `python -m app.cli db bootstrap` | Creates the application, worker, purge, and retention roles. *Run here (`--help`)* |
| `python -m app.cli outbox latest` | Prints the link from the newest development outbox message. Refuses in production. *Run here (`--help`)* |
| `python -m app.cli users create <email> [--full-name <name>]` | Creates an account that belongs to no organization. The user sets their password with "Forgot password". *Run here (`--help`)* |
| `python -m app.cli members add <email> --org <slug> --role <role>` | Adds an existing user to an organization. *Run here (`--help`)* |
| `python -m app.cli members set-role <email> --org <slug> --role <role>` | Changes a member's role. *Run here (`--help`)* |
| `python -m app.cli members remove <email> --org <slug>` | Removes a member. *Run here (`--help`)* |
| `python -m app.cli organizations purge` | Removes the data of every organization whose owner requested deletion. *Run here (`--help`)* |

Roles are `owner`, `admin`, `analyst`, and `viewer`. Every add, role change, and
removal writes an audit row.

### Organization deletion

1. The owner requests deletion through `DELETE /api/v1/organizations/current`
   with their password and the organization slug. There is no control for this
   in the frontend; today the request is an API call.
2. One transaction revokes every session of every member, cancels assessments
   that have not finished, sets `deletion_requested_at`, and writes the audit
   row `organization.deletion_requested`. From then on sign-in is refused and
   every session of the organization is rejected, so none of its data can be
   read through the API.
3. An operator runs `python -m app.cli organizations purge`. It deletes the
   tenant rows in foreign-key order and the report files, and writes an
   `organization.purged` audit row. Audit rows are kept.

The roadmap sets no schedule for step 3. *Owner to set.* Until the purge runs,
the data stays in the database and on the report volume.

## 7. Backups

The PostgreSQL database and the report volume (`REPORT_STORAGE_DIR`) are backed
up together and restored together. A report row names a file, its size, and its
SHA-256: a file without its row is unreachable, and a row whose file is absent
or different is marked `missing` on the next download.

*Written, not executed.* These are the standard `pg_dump`, `pg_restore`, and
`tar` invocations. The backup and the restore have not been run. `pg_dump` and
`pg_restore` are not on `PATH` in the environment where this runbook was
written, but both ship with the `pgserver` bundle in the backend virtualenv
(version 16.2, the version of the development server). The commands were not
run and were not checked against a tool's `--help`. The owner has to rehearse
the restore before relying on it.

```bash
# BACKUP_DATABASE_URL is a libpq connection string (postgresql://user:password@host:port/database)
# for a role that can read every table, for example the table owner.

# 1. Database first.
pg_dump --format=custom --file="cybershield-$(date -u +%Y%m%dT%H%M%SZ).dump" "$BACKUP_DATABASE_URL"

# 2. Report volume second.
tar --create --gzip --file="reports-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" --directory="$REPORT_STORAGE_DIR" .
```

The database is dumped first so that every `ready` report in the dump had its
file written before the dump was taken. A report that is stored between the two
commands leaves a file that no row names; that is harmless.

Restore:

```bash
# Restore into a cluster where the four roles exist (python -m app.cli db bootstrap),
# so that ownership and grants are restored as they were.
pg_restore --clean --if-exists --dbname="$RESTORE_DATABASE_URL" cybershield-YYYYMMDDTHHMMSSZ.dump
tar --extract --gzip --file=reports-YYYYMMDDTHHMMSSZ.tar.gz --directory="$REPORT_STORAGE_DIR"
```

Then start the API, check `GET /health/ready`, run `alembic current`, and
download a report.

**Owner to set:** the backup schedule and rotation, the recovery point and
recovery time objectives, where backups are stored, who may read them, and
whether they are encrypted. Backups contain tenant data and report files.

The roadmap's deletion dialog tells users that existing backups age out under
the backup rotation in this runbook. This runbook defines no rotation, and the
dialog is not implemented (`docs/09`, G13). Until the owner sets a rotation, the
platform cannot make that statement to users.

## 8. Retention

**The retention command of the roadmap does not exist.**
`python -m app.cli retention run` is not implemented, so the daily cron the
roadmap asks this runbook to document has nothing to run. No procedure is
documented here in its place (WP12 decision D3(d)).

What exists:

- the `retention_policy` table, seeded with an audit retention of 24 months;
- the `audit_retention_purge(batch_limit)` function, which deletes audit rows
  older than the policy cutoff in batches and writes its own audit row in the
  same transaction;
- the `audit_purger` (no login) and `audit_retention` roles, and the tests that
  prove the application role cannot use them
  (`tests/audit/test_audit_retention.py`);
- the settings `RETENTION_DATABASE_URL`, `DB_RETENTION_PASSWORD`,
  `AUDIT_PURGE_BATCH_SIZE`, and `SCAN_RETENTION_MONTHS`.

What does not exist:

- any caller of the purge function;
- the removal of assessments, evidence, and report files older than
  `SCAN_RETENTION_MONTHS` (12 months). The setting only fills
  `reports.retention_until`;
- the marking of expired verification challenges as expired.

Consequence: nothing is deleted on a schedule. Audit rows older than 24 months
remain, and storage grows with every assessment and report. Implementing the
command is a decision for the owner.

## 9. Logs and monitoring

- The API and the workers write one JSON object per line to standard output
  (`LOG_JSON=true`): timestamp, level, logger, message, and, where they apply,
  `request_id`, `method`, `path`, `status_code`, `duration_ms`, `client_ip`, and
  `task`. Every handler passes through a filter that masks tokens, passwords,
  cookies, and authorization values.
- Worth watching: `unhandled error` from `app.request`; any `5xx`;
  `stale-scan reconciliation` from the worker, which reports how many scans it
  examined, failed, and re-published; assessments that end as `worker_lost`;
  reports that end as `failed`.
- There are no metrics and no tracing (deferred by the roadmap). The two health
  probes are the only machine-readable signals.

**Owner to set:** where logs are collected, how long they are kept, and what
raises an alert.

## 10. Incidents

| Symptom | Cause | What to do |
|---|---|---|
| `GET /health/ready` answers `503` | The database or Redis is unreachable | Read `error.details.checks`; check the two services and the URLs in the configuration |
| Sign-in and other limited routes answer `503` "Rate limiting is temporarily unavailable" | Redis is unreachable; the limiter fails closed | Restore Redis. The routes become available again without a restart |
| `POST /scans` or `POST /reports` answers `503` | The broker could not be reached | The scan or report is recorded as `failed` with `enqueue_failed`; nothing is retried in the background. Restore the broker; the user starts the assessment or requests the report again |
| An assessment stays `queued` | No worker is consuming `scans`, or the broker lost the message | Check the worker. The sweep re-publishes a queued scan once its dispatch marker has expired (`SCAN_STALE_AFTER_SECONDS` + 2 × `SCAN_RECONCILE_INTERVAL_SECONDS`, 240 seconds by default), which needs beat and a worker on `maintenance` |
| An assessment stays `running` | The worker died after claiming it | The sweep fails it as `worker_lost` once the heartbeat is older than 120 seconds. With one worker it waits for the running assessment, so run a second worker with `-Q maintenance` |
| An assessment fails with `asset_not_scannable` | An asset was deleted, revoked, or its hostname changed after the assessment was created | The owner verifies the asset again and starts a new assessment |
| A report stays `queued` or `generating` | The worker on `reports` is down, or it died after claiming the row | No sweep looks for it. A new request for the same assessment marks a stale report `failed` (`worker_lost`) after 300 seconds and queues a new one; a redelivered message may also take over a stale `generating` row |
| A report download answers `409` with `report_file_missing` or `report_integrity_failed` | The file is absent or does not match the row: a storage problem or an inconsistent restore | The report is marked `missing`. Request it again; check the report volume and the backup |
| Verification fails with the reason `destination_denied` | The hostname resolves to a denied range (private, loopback, link-local, and so on) | Nothing to fix in the platform. Such targets cannot be verified or assessed |
| An organization was deleted but its data is still there | The purge has not run | Run `python -m app.cli organizations purge` |
| Sporadic `500` answers on the report poll behind a proxy | uvicorn was started without `--timeout-keep-alive` above the proxy's idle timeout | Restart the API with the flag |

## 11. Upgrades

1. Take a backup of the database and the report volume (Section 7).
2. Install the pinned dependencies: `pip install -r requirements.txt` for the
   API and the workers, `npm ci` and `npm run build` for the frontend.
3. Run `./.venv/bin/alembic upgrade head`.
4. Restart the API, the worker or workers, and beat.
5. Check `GET /health/ready`.

The four migrations define `downgrade()` functions. The test suite runs them
on empty databases (`tests/db/test_migrations.py`): upgrade to head, downgrade
to base, and upgrade again; and the steps down from `0004` to `0003` and from
`0002` to `0001`. A downgrade on a database that holds data has not been
rehearsed. The way back from a failed upgrade is the backup taken in step 1.

## 12. Not in this runbook

Deployment automation, TLS certificates, secret management, monitoring and
alerting, on-call, capacity planning, the backup schedule and rotation, and the
retention schedule. Each is *owner to set* or a later phase.
