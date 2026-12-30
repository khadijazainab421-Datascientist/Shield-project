# Runbook

Operations for the CyberShield platform: the processes, the configuration a
production start requires, the operator commands, backups, and what to do when
something stops working.

**What was and was not executed.** The development stack (PostgreSQL, Redis, the
API, two workers, beat, and the Next.js server) was running in the environment
where this document was written, and the commands marked *run here* were
executed against it. A production start, a backup, a restore, and a purge of
real data were **not** executed. The backup, restore, purge, and migration
procedures, and a production-mode start, were later rehearsed on an isolated
database that held one synthetic organization; they are marked *rehearsed*, and
Section 13 records the results. What the rehearsal did not cover is marked *not
verified in production*. Values the roadmap leaves open are marked *owner to
set*; no number in this document is a policy unless the code sets it.

## 1. Processes

| Process | Command (from `backend/`) | Purpose |
|---|---|---|
| API | `./.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --timeout-keep-alive 65` | Serves the HTTP API. *Run here* |
| Worker, assessments | `./.venv/bin/celery -A app.worker.celery_app:celery_app worker -Q scans,maintenance --concurrency 1` | Runs assessments (`scans`) and the stale-scan sweep (`maintenance`). *Run here* |
| Worker, reports | `./.venv/bin/celery -A app.worker.celery_app:celery_app worker -Q reports --concurrency 1` | Generates PDF reports. *Run here* |
| Worker, AI analyst | `./.venv/bin/celery -A app.worker.celery_app:celery_app worker -Q ai --concurrency 1` | Asks the AI service about findings. Needed only when the analyst is set up (Section 16) |
| Beat | `./.venv/bin/celery -A app.worker.celery_app:celery_app beat` | Publishes the stale-scan sweep every `SCAN_RECONCILE_INTERVAL_SECONDS` and the one that starts scheduled assessments every `MONITOR_SWEEP_INTERVAL_SECONDS` (60 seconds each). *Run here* |
| Frontend | `npm run build`, then `npm start` (from `frontend/`) | Serves the console on port 3000 and proxies `/api/*` and `/health/*` to `BACKEND_URL`. *Run here* as `next start` |

One worker with `-Q scans,maintenance,reports,ai` serves all four queues. Two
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
- `deploy/compose.yaml` runs all of these as containers (Section 14).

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
`app/core/config.py` and are tested by `tests/core/test_config.py`. A start in
a production environment was not run. *Rehearsed:* with `APP_ENV=production` and
the development values the API process exited with status 1 and named the three
problems; with a minimal production environment it started against the isolated
database (Section 13).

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
| `RETENTION_DATABASE_URL` | The retention role. Only `retention run` reads it (Section 8) |
| `DB_APP_PASSWORD`, `DB_WORKER_PASSWORD`, `DB_RETENTION_PASSWORD` | Given to the roles by `db bootstrap` |
| `REPORT_STORAGE_DIR` | An absolute path on the private report volume. A relative path is resolved against `backend/` |
| `AI_MODEL`, `ANTHROPIC_API_KEY`, `AI_RATE_LIMIT_PER_DAY` | Empty to leave the AI analyst off (Section 16) |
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

The application role holds `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on
`alembic_version`: migration `0001` grants it those rights on every table in
`public`, and Alembic's version table is one of them. No application code writes
to the table, and no permission was changed for the rehearsal; the observation
is recorded as a security review item in `docs/completion-report.md` (Section 6,
item 26).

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
| `python -m app.cli retention run` | Removes assessments and audit entries past their retention period (Section 8) |
| `python -m app.cli organizations purge` | Removes the data of every organization whose owner requested deletion. *Run here (`--help`); rehearsed on an isolated database (Section 13)* |

Roles are `owner`, `admin`, `analyst`, and `viewer`. Every add, role change, and
removal writes an audit row.

### Organization deletion

1. The owner requests deletion through `DELETE /api/v1/organizations/current`
   with their password and the organization slug, in the console under
   Settings → Organization → Delete organization.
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

*Rehearsed* (Section 13). On the isolated database, the purge of the synthetic
organization removed 16 tenant rows in 12 tables and the organization row,
removed the report file and its directory from the report volume, and left all
five audit rows in place. The application role could not change or delete an
audit row, and neither could the table owner. The user account row and its
e-mail token stayed. The organization was small, so each table was one batch;
batching across several batches and resumption after an interruption are covered
by `tests/organizations/test_organization_deletion.py`, not by the rehearsal.
*Not verified in production:* a purge of real data, a purge on the production
report volume, and a report file that cannot be removed.

## 7. Backups

The PostgreSQL database and the report volume (`REPORT_STORAGE_DIR`) are backed
up together and restored together. A report row names a file, its size, and its
SHA-256: a file without its row is unreachable, and a row whose file is absent
or different is marked `missing` on the next download.

*Rehearsed* (Section 13). These are the standard `pg_dump`, `pg_restore`, and
`tar` invocations. The two backup commands and the two restore commands were run
on 2026-12-12 against an isolated database that held one synthetic organization
and one report file, and their options were checked against each tool's
`--help`. The dump was restored into a second, empty database in the same
cluster, where the four roles already existed. Row counts matched in all 15
tables, the restored report file's SHA-256 equalled the value in its row, the
application role saw no asset row without a tenant context, and
`alembic current` reported the head revision. `pg_dump`, `pg_restore`, and
`psql` 16.2 are not on `PATH` in that environment; they ship with the
`pgserver` bundle in the backend virtualenv and were called by their full path.

*Not verified in production.* The rehearsal used the cluster superuser over a
Unix socket (the development cluster has TCP disabled) and a database of one
organization. A restore over a database that already holds data, a restore into
another cluster, a dump taken with the production backup role over TLS, and the
storage, rotation, and encryption of the dump files have not been rehearsed.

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
download a report. *Not verified in production:* this check was not rehearsed
through the API; the rehearsal compared the row counts, the file checksum, and
`alembic current` directly.

**Owner to set:** the backup schedule and rotation, the recovery point and
recovery time objectives, where backups are stored, who may read them, and
whether they are encrypted. Backups contain tenant data and report files.

The deletion dialog tells users that existing backups are not rewritten and
expire under the operator's backup rotation. This runbook defines no rotation,
so the owner has to set one before that statement is true.

## 8. Retention

`python -m app.cli retention run` removes what is past its retention period. Run
it once a day. Nothing in the application starts it.

| Data | Period | Removed |
|---|---|---|
| Assessments | `SCAN_RETENTION_MONTHS` (12), read at run time, counted from the end of the assessment | The assessment, its jobs, scope, and reports with their files, and the findings and components it was the last to observe. A finding that a newer assessment observed again stays. An assessment that is queued or running is never removed |
| Audit entries | `retention_policy.audit_months` (24), stored by the first migration from `AUDIT_RETENTION_MONTHS` | Every older entry, by `audit_retention_purge` |
| Ownership challenges | Their own expiry | Nothing; an unused one is marked `expired` |

**The removal is final.** Before the first run on an existing database, take a
backup (Section 7), and tell the members which assessments they are about to lose.

With Compose, from the scheduler of the host, for example in root's crontab:

```
37 2 * * * docker compose -f /opt/cybershield/deploy/compose.yaml run --rm -T retention
```

Without Compose, run it from `backend/` as the user of the API, because it removes
report files, with the environment of the API and `RETENTION_DATABASE_URL`. Do
not give that URL to the API or the workers.

- **Result.** It prints what it removed for each organization. The exit status is
  `0`, `1` when a part failed, and `2` when `RETENTION_DATABASE_URL` is missing.
  Have the scheduler report anything but `0`.
- **After a failure, run it again.** Work is committed in batches. A report file
  that cannot be removed keeps its batch in the database and stops that
  organization only.
- **Records.** Each batch writes `retention.assessments_removed` to the audit log
  of the organization, or `audit.retention_purge`, which belongs to no
  organization, in the same transaction as the removal.
- **Changing the audit period** of an existing database takes a migration that
  updates `retention_policy`. The command warns when the setting and the stored
  policy differ, and the stored policy applies.
- **Not removed:** deleted assets, verification records, notifications, and user
  accounts. The plan names no period for the last two. The host name of a
  deleted asset stays until its organization is purged.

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
| Scheduled assessments do not start | Beat is not running, no worker consumes `maintenance`, or the asset is not verified | Check beat and the worker. The Monitoring page says why the last date was skipped |
| An assessment stays `running` | The worker died after claiming it | The sweep fails it as `worker_lost` once the heartbeat is older than 120 seconds. With one worker it waits for the running assessment, so run a second worker with `-Q maintenance` |
| An assessment fails with `asset_not_scannable` | An asset was deleted, revoked, or its hostname changed after the assessment was created | The owner verifies the asset again and starts a new assessment |
| A report stays `queued` or `generating` | The worker on `reports` is down, or it died after claiming the row | No sweep looks for it. A new request for the same assessment marks a stale report `failed` (`worker_lost`) after 300 seconds and queues a new one; a redelivered message may also take over a stale `generating` row |
| An AI analysis stays `queued` | No worker consumes `ai` | Start it (Section 16). A new request marks an analysis older than 420 seconds `failed` (`worker_lost`) and queues another |
| An AI analysis fails with `not_configured`, `provider_rejected`, or `provider_busy` | The key is missing or refused; the model name is wrong or the balance is used up; the usage limit is reached | Check the key, `AI_MODEL`, and the account in the Claude Console. The log line of the worker names the type of the error |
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

The six migrations define `downgrade()` functions. The test suite runs them
on empty databases (`tests/db/test_migrations.py`): upgrade to head, downgrade
to base, and upgrade again; and the steps down from `0004` to `0003` and from
`0002` to `0001`.

*Rehearsed* (Section 13). After a fresh backup, `alembic downgrade base` and
then `alembic upgrade head` were run on the isolated database, which then held
the audit rows of the purged synthetic organization, one user row, and one
e-mail token row. The downgrade left only the `alembic_version` table: no
policy, function, or trigger remained, and the worker's grants were gone; the
four roles stayed. The upgrade restored 18 tables, 16 policies, 5 functions,
the two audit triggers, and the worker's `SELECT` and `UPDATE` on `reports`,
and a schema dump was identical to the one taken before the downgrade.
`downgrade base` deletes all data, including every audit row: after the round
trip every table was empty except `retention_policy` and `alembic_version`. The
way back from a failed upgrade is therefore the backup taken in step 1, not the
downgrade. *Not verified in production:* a downgrade on a production database.

## 12. Not in this runbook

Deployment automation, TLS certificates, secret management, monitoring and
alerting, on-call, capacity planning, and the backup schedule and rotation. Each is *owner to set* or a later phase.

## 13. Rehearsal record

The backup, restore, purge, and migration procedures of Sections 6, 7, and 11,
and a production-mode start (Section 3), were rehearsed on 2026-12-12 (PKG-7).
`docs/completion-report.md` Section 11 records the same rehearsal with the exact
counts.

**The rehearsal environment.** An isolated database, `cybershield_rehearsal`, on
the development cluster, beside the development database, which was not written
to. It was migrated to head and held one synthetic organization: one user, one
verified asset, one completed assessment, one finding, one report with its file,
and three audit rows. Every rehearsal command ran in a process whose environment
named that database only. The two scratch databases, `cybershield_rehearsal` and
`cybershield_rehearsal_restore`, were kept, and the dumps and scratch files are
in `/tmp/pkg7-rehearsal`, outside the repository.

| Procedure | Result |
|---|---|
| Backup (Section 7) | `pg_dump --format=custom` and `tar --create --gzip` exited 0 |
| Restore (Section 7) | `pg_restore --clean --if-exists` into a second, empty database and `tar --extract` exited 0 with no warning; row counts equal in all 15 tables; the restored report file's SHA-256 equalled the value in its row; the application role saw no asset row without a tenant context; `alembic current` reported the head revision |
| Purge (Section 6) | 16 tenant rows in 12 tables and the organization row were removed, the report file and its directory were removed, and all five audit rows stayed; the user account row and its e-mail token stayed |
| Downgrade and upgrade (Section 11) | After a fresh backup, `alembic downgrade base` left only `alembic_version`; `alembic upgrade head` restored the schema, and a schema dump was identical to the one before |
| Production-mode start (Section 3) | The API started against the isolated database; `/health/live` and `/health/ready` answered `200`; the API documentation was off; one worker started against an isolated broker |

**Not verified in production.** A start in a production environment (TLS, real
SMTP, public DNS, beat, and the frontend production build); a backup or restore
in production, including a restore over a database that holds data and a restore
into another cluster; a purge of real data or on the production report volume;
and a downgrade on a production database.

## 14. Container deployment

`deploy/compose.yaml` runs the platform on one host: `frontend`, `api`,
`worker-scans` (assessments and the sweep), `worker-reports`, `worker-ai` (only
when the AI analyst is set up, Section 16), `beat`,
`postgres`, `redis`, and the one-shot `migrate`. It needs Docker with the Compose
plugin: Engine 25 and Compose 2.20.2, or later.

```bash
cp deploy/.env.example deploy/.env && chmod 600 deploy/.env
# replace every CHANGE_ME value; generate each password with: openssl rand -hex 32
docker compose -f deploy/compose.yaml up -d --build --wait
```

`--wait` returns when every service is healthy. `migrate` creates the roles,
applies the role passwords from `deploy/.env`, and upgrades the schema before the
API and the workers start; it runs again, without effect, on every later `up`.

**The reverse proxy is yours to provide.** The console listens on
`127.0.0.1:3000` only. The proxy terminates TLS for the host in `APP_BASE_URL`
and must **overwrite** `X-Forwarded-For`, because rate limits and audit entries
use its first value. For nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;   # not $proxy_add_x_forwarded_for
    proxy_set_header X-Forwarded-Proto https;
}
```

| Task | Command (prefix: `docker compose -f deploy/compose.yaml`) |
|---|---|
| State and logs | `ps`, `logs --follow api worker-scans` |
| Operator commands (Section 6) | `exec api python -m app.cli members add …` |
| Daily retention (Section 8) | `run --rm -T retention` |
| Purge deleted organizations | `exec api python -m app.cli organizations purge` |
| Backup, database first | `exec -T postgres pg_dump -U postgres --format=custom cybershield > cybershield.dump` |
| Backup, reports second | `exec -T api tar -C /var/lib/cybershield/reports -czf - . > reports.tar.gz` |
| Upgrade | take a backup, then `up -d --build --wait` |

Restore, into a stack that is running with an empty database:

```bash
docker compose -f deploy/compose.yaml stop api worker-scans worker-reports beat   # and worker-ai, where it runs
docker compose -f deploy/compose.yaml exec -T postgres \
  pg_restore -U postgres --clean --if-exists --exit-on-error -d cybershield < cybershield.dump
docker compose -f deploy/compose.yaml run --rm -T --no-deps api \
  tar -C /var/lib/cybershield/reports -xzf - < reports.tar.gz
docker compose -f deploy/compose.yaml up -d --wait
```

Notes:

- `docker compose down` keeps the data; `down --volumes` deletes the database
  and every report.
- Changing `POSTGRES_PASSWORD` in `deploy/.env` does not change it in an existing
  database: run `ALTER ROLE postgres PASSWORD …` first. The role passwords
  (`DB_*_PASSWORD`) and `REDIS_PASSWORD` change with the next `up`.
- The workers' health check proves that a worker can reach the broker and the
  database, not that it is making progress: Celery's remote control is disabled.
  The time limits and the sweep cover a stuck task.
- Run one `beat` only.
- To use a managed PostgreSQL or Redis, remove those services and set the URLs in
  the file.

`python3 deploy/smoke_test.py` checks the file on two throwaway Compose projects
with generated passwords and removes them afterwards. CI runs it.

## 15. Rehearsals that need the owner

Everything that could be verified on disposable containers is automated
(Sections 13 and 14 and `docs/completion-report.md` Section 12). What follows
needs a real environment, a real credential, or real data, and none of it has
been run. Do the steps in this order, on a staging host first.

| # | Rehearsal | Needs | Steps | Passes when |
|---|---|---|---|---|
| 1 | Production start | A host, a DNS name, a TLS certificate, the reverse proxy | Section 14 | Every service is healthy; `https://<host>/health/ready` answers `200` with both checks `ok`; the session cookie is `Secure` |
| 2 | Client address | Step 1, two client networks | Sign in from each; send a forged `X-Forwarded-For` from one; read Settings → Audit log | Each entry shows the real address, and the forged value appears nowhere |
| 3 | Mail | SMTP credentials with STARTTLS | Register; request a password reset | Both messages arrive outside the sender's domain, and both links work once |
| 4 | Assessment of a real site | Step 1 and a domain **you own** | Publish the TXT record; verify; run one assessment. Repeat the verification with the HTTP file method | Both methods verify; the assessment completes; the findings agree with `curl -I` and `openssl s_client` |
| 5 | Backup | The backup location and its credential | The two backup commands of Section 14, from the scheduler that will run them | Both files exist at the backup location and are readable by the intended role only |
| 6 | Restore | Step 5 and a **separate** host or Compose project | The restore commands of Section 14. Never on the production project | Row counts are equal, a member signs in, a report downloads, `alembic current` is at head |
| 7 | Purge | Step 6: the **restored copy**, never production first | Delete a test organization in the console; run the purge | Its rows and files are gone, its audit rows stay, and other organizations are unchanged |
| 8 | Retention | Step 6: the **restored copy**, never production first | Run the retention command of Section 8 twice | The first run removes only assessments and audit entries past their period; the second removes nothing; recent reports still download |
| 9 | Loss of a dependency | Staging | Stop `redis` for a minute, then `postgres`; kill `worker-scans` during an assessment | `/health/ready` answers `503` and recovers without a restart; the assessment ends as `worker_lost` |

Stop and restore the last backup if a step changes data it should not have. The
existing rehearsal databases (Section 13) are not used by any of these.

## 16. AI analyst

Off by default. Turning it on means that the text of findings is sent to
Anthropic when a member asks for an explanation, and that Anthropic bills the
operator's account for each request. `docs/security.md` (T15) lists what is sent.

1. Create an account in the Claude Console and an API key. Set a spending limit
   there; `AI_RATE_LIMIT_PER_DAY` limits the requests of one organization, not
   the cost.
2. Choose a model that supports adaptive thinking and structured outputs, and
   check its data retention terms. The model that answered is stored with each
   analysis, because the service may use a substitute.
3. Containers: set `COMPOSE_PROFILES=ai`, `AI_MODEL`, and `ANTHROPIC_API_KEY` in
   `deploy/.env`, then `docker compose -f deploy/compose.yaml up -d --wait`.
   Without containers: set `AI_MODEL` for the API and the worker and
   `ANTHROPIC_API_KEY` for the worker, and run a worker with `-Q ai`. In
   development both go in the git-ignored `.env` in the root of the repository,
   which `tools/dev_services.py up` does not overwrite. On a machine with a
   Claude Console sign-in (`ant auth login`) the key can be left empty.
4. Ask for one explanation on the AI Security Analyst page. This is a paid request.

To turn it off, empty `AI_MODEL` and restart the API and the worker. Earlier
analyses stay readable.
