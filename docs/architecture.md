# Architecture

This document describes the system as it is built at this commit. The reviewed
roadmap is `docs/01-architecture-review-and-phase-1-plan.md`; Section 13 lists
where the two differ.

## 1. What the system does

1. A user registers, which creates their organization with the `owner` role.
2. The user adds an asset (a hostname with scheme `http` or `https`) and
   confirms that they are authorized to assess it.
3. The user proves ownership with a DNS TXT record or an HTTP file. The
   challenge value is shown once and stored only as a hash.
4. The user starts an assessment of the verified asset and, optionally, of up
   to three further verified assets of the same organization.
5. A worker runs a fixed set of safe checks against the approved scope, stores
   findings with their evidence, and writes a summary.
6. The user reads the findings in the console, triages them, and requests a PDF
   report, which the worker generates and stores privately.

## 2. Components

```
   Browser
      │  one origin, cookies are first-party
      ▼
┌───────────────────────────┐        rewrite /api/*, /health/*
│ Next.js 16 (App Router)   │ ──────────────────────────────────────┐
│ React 19, TypeScript      │                                       │
└───────────────────────────┘                                       ▼
                                              ┌──────────────────────────────┐
                                              │ FastAPI (uvicorn)            │
                                              │ SecurityMiddleware, routers  │
                                              └──────┬───────────────┬───────┘
                                                     │               │
                                        ┌────────────▼───┐     ┌─────▼──────┐
                                        │ PostgreSQL 16  │     │ Redis      │
                                        │ 17 tables, RLS │     │ broker,    │
                                        │ audit log      │     │ rate limits│
                                        └────────▲───────┘     └─────▲──────┘
                                                 │                   │
                                        ┌────────┴───────────────────┴──────┐
                                        │ Celery worker(s) + beat           │
                                        │  scans · maintenance · reports    │
                                        │  app/scanner/ (pure package)      │
                                        │  ReportLab                        │
                                        └───────┬──────────────────┬────────┘
                                                │                  │
                                  guarded outbound requests      private report
                                  to the verified targets        storage (files)
```

A reverse proxy in front of the two servers is part of the roadmap's production
topology; it is not in the repository (Section 12).

## 3. Backend structure

`backend/app/main.py` builds the ASGI application. It installs the optional CORS
middleware, then `SecurityMiddleware` as the outermost layer, registers one
exception handler per error family, and includes the routers.

| Package | Responsibility |
|---|---|
| `app/core/` | `config.py` (105 settings and the production validators), `errors.py` (the error envelope), `middleware.py` (request id, body limit, security headers, access log), `logging.py` (JSON logs with redaction), `permissions.py` (roles, actions, the matrix), `rate_limit.py`, `redaction.py`, `security.py` (Argon2id, tokens), `pagination.py`, `schemas.py`, `constants.py` |
| `app/db/` | Engine and session, the transaction-local tenant context, role bootstrap, model registry |
| `app/modules/` | One package per feature: router, schemas, service, models |
| `app/scanner/` | The assessment package. No web-framework or database imports |
| `app/worker/` | Celery application, the assessment task, the report task, the AI analysis task, the sweep that starts scheduled assessments, progress and heartbeat |
| `app/cli.py` | Operator commands; a local process with no network listener |

| Module | Router prefix | Responsibility | Tables |
|---|---|---|---|
| `auth` | `/api/v1/auth` | Registration, sign-in, sessions, profile, password, email verification and reset, development outbox and SMTP | `users`, `sessions`, `email_tokens` |
| `organizations` | `/api/v1/organizations` | The caller's organization, member list, deletion request, membership changes (CLI), the purge (CLI) | `organizations`, `organization_members` |
| `assets` | `/api/v1/assets` | Assets, ownership verification, verification probes | `assets`, `asset_verifications` |
| `scans` | `/api/v1/scans` | Assessment creation, listing, detail, cancellation, persistence of results | `scans`, `scan_jobs`, `scan_scope` |
| `findings` | `/api/v1/findings` | Findings, counts, triage, history; also the findings of an assessment and the components of an asset | `findings`, `finding_events`, `asset_components` |
| `reports` | `/api/v1/reports` | Report requests, listing, download, collection, PDF, private storage, deletion with the asset | `reports` |
| `dashboard` | `/api/v1/dashboard` | Summary, trends, severity distribution | — |
| `monitoring` | `/api/v1/monitors` | Schedules of assessments, and what changed between the two latest | `asset_monitors` |
| `ai` | `/api/v1/ai` | Requests to explain the findings of an assessment, and the answers; the client of the AI service, used by the worker only | `ai_analyses` |
| `infrastructure` | `/api/v1/infrastructure` | The servers behind the assets, read from stored assessments | — |
| `notifications` | `/api/v1/notifications` | The caller's own feed, read by the bell; rows are written by the ownership check and the worker | `notifications` |
| `audit` | — | Append-only audit rows, written in the transaction of the change they record | `audit_logs` |
| `health` | `/`, `/health` | Service index, liveness, readiness | — |

## 4. Request path

1. **Security middleware.** Assigns or accepts a request id, refuses a body
   over `MAX_REQUEST_BODY_BYTES`, and adds the security headers to every
   response, including error responses. An unexpected error is logged with the
   request id and answered with a generic `500`.
2. **Session.** The session cookie is hashed and looked up. The organization and
   the role come from the database, never from the cookie. The tenant context is
   set only after the session row has named the organization.
3. **Authorization.** The route's declared action is checked against the role
   matrix. A state-changing request must carry the session's CSRF token.
4. **Rate limit.** The route's bucket is counted, where it has one.
5. **Service.** The service function applies the business rule and writes the
   audit row in the same transaction as the change.
6. **Response.** Success is JSON (or the PDF for a report download). Every error
   leaves through one envelope: `{"error": {"code", "message", "request_id",
   "details"}}`.

Sessions are synchronous SQLAlchemy 2.x sessions with psycopg 3, one per
request. The application never creates tables itself; only Alembic does.

## 5. Authentication and authorization

- **Sessions** are server-side. The cookie carries an opaque 256-bit token; only
  its SHA-256 is stored. Cookies are `HttpOnly` and `SameSite=Lax`, and
  `Secure` in production. The idle timeout is 12 hours and the absolute timeout
  7 days by default. Sign-in rotates the session; sign-out revokes it; a
  password change revokes every other session of the user.
- **Passwords** use Argon2id (64 MiB, 3 passes, 4 lanes by default). The policy
  requires at least 12 characters, rejects a short list of common passwords and
  the local part of the email address, and locks the account for 15 minutes
  after 5 failed attempts.
- **Email tokens** (verification and reset) are single use, stored as hashes,
  and expire (24 hours and 60 minutes by default).
- **Roles** are cumulative: `viewer` < `analyst` < `admin` < `owner`. Each of
  the 31 actions has a minimum role in one matrix
  (`app/core/permissions.py`), which the API and the parametrized tests both
  use. Every non-public route declares exactly one action.
- **Membership changes** have no API route. They are made with
  `python -m app.cli members …`, which requires an operator to sign in, shows
  the planned change, asks for confirmation, and writes an audit row.

`docs/api.md` has the action-to-route table and the rate limits.

## 6. Data model

Nineteen tables, created by migration `0001_initial_schema` and changed by
`0002` to `0007`; `0005` adds `asset_monitors` and `0006` adds `ai_analyses`.

| Table | Purpose |
|---|---|
| `users` | Account, Argon2id hash, status, lockout fields, email verification |
| `sessions` | SHA-256 of the session token, CSRF token, user, organization, expiry, revocation, address, user agent |
| `email_tokens` | Purpose, SHA-256 of the token, expiry, used-at; the raw token is never stored |
| `organizations` | Name, slug, `deletion_requested_at` |
| `organization_members` | `(organization_id, user_id)` unique and `user_id` unique, so a user belongs to one organization; role |
| `assets` | Organization, type, normalized hostname, scheme, verification state, attestation, soft delete |
| `asset_verifications` | Challenge method, status, SHA-256 of the value, expiry, attempts, redacted evidence |
| `scans` | Status, configuration, summary, observations, heartbeat, cancellation request, error |
| `asset_monitors` | At most one schedule per asset: frequency, next date, last outcome |
| `scan_jobs` | One row per hostname and check group: status, duration, error |
| `scan_scope` | The approved scope: scan, asset, role, hostname as approved, release time |
| `findings` | Rule id and version, severity, evidence status, triage status, evidence, texts, fingerprint, first and last seen |
| `finding_events` | Triage history with actor and note |
| `asset_components` | Detected technology metadata |
| `reports` | Status, storage key, size, SHA-256, generator, retention date |
| `ai_analyses` | One request to the AI analyst: assessment, status, answer, model, token counts |
| `notifications` | User, kind, payload, read state. Read and marked through the API by that user only |
| `audit_logs` | Append-only record: organization id and slug snapshot, actor, action, resource, address, user agent, redacted metadata, source (`api`, `worker`, `cli`, `retention`) |
| `retention_policy` | The retention periods; readable by the application, writable only by migrations |

**Cross-tenant references are impossible at the database level.** Tenant tables
carry `organization_id`, and child tables reference their parents with
composite foreign keys such as `(scan_id, organization_id)`.

**Row-level security is the second layer.** Every tenant table has row-level
security enabled and a `tenant_isolation` policy that compares
`organization_id` with the transaction-local setting `app.current_org_id`. The
tables are owned by the migration role, not by the application role, so the
policies apply to every query the application makes. The setting is applied
when a transaction begins, so a pooled connection cannot carry one
organization's context into another request. Application-level scoping remains
the primary control. Migration `0002` adds one narrow policy that lets a sign-in
transaction read the caller's own membership rows before the organization is
known. Audit rows without an organization (a failed sign-in for an unknown
address, for example) are visible to no tenant.

**Database roles.** `python -m app.cli db bootstrap` creates four roles as
cluster-level objects; the migrations grant privileges and refuse to run when a
role is missing. None is a superuser and none may bypass row-level security.

| Role | Login | Used by | Privileges |
|---|---|---|---|
| `cybershield_app` | yes | API, CLI | Read and write the tenant tables; `SELECT`, `INSERT` on `audit_logs`; no `UPDATE`, `DELETE`, or `TRUNCATE` there; no `EXECUTE` on the purge function; read-only on `retention_policy` |
| `cybershield_worker` | yes | Celery worker | `SELECT` on `organizations`, `assets`; `SELECT`, `INSERT` on `scan_jobs`, `asset_components`, `findings`, `finding_events`, `notifications`, `audit_logs`; `SELECT`, `UPDATE` on `scans`, `scan_scope`, `reports`, `ai_analyses`; `EXECUTE` on `stale_scan_candidates` and `start_due_monitor`; never `DELETE`; no access to `users` or `asset_monitors` |
| `audit_purger` | no | Owns `audit_retention_purge` | `SELECT`, `INSERT`, `DELETE` on `audit_logs`; `SELECT` on `retention_policy` |
| `audit_retention` | yes | `retention run` only | `EXECUTE` on `audit_retention_purge`; no direct table access |

Alembic and `db bootstrap` connect as the migration role
(`MIGRATION_DATABASE_URL`), a superuser in development.

**The audit log is append-only in the database.** A trigger refuses `UPDATE` and
every `DELETE` unless the current role is `audit_purger` and the row is older
than the cutoff computed from `retention_policy`; a second trigger refuses
`TRUNCATE`. Audit rows have no cascading foreign keys, so they survive asset
and organization deletion.

## 7. Asynchronous work

Celery with Redis as broker. Delivery is at-least-once (`task_acks_late`) with
a visibility timeout longer than the hard time limit, so a healthy task is never
redelivered; a killed worker's message returns to the queue.

| Queue | Task | What it does |
|---|---|---|
| `scans` | `scans.run_scan` | One assessment |
| `maintenance` | `scans.reconcile_stale` | Periodic sweep, every 60 seconds by default (beat) |
| `maintenance` | `monitoring.start_due` | Starts the scheduled assessments that are due, every 60 seconds by default (beat) |
| `reports` | `reports.generate` | One PDF report |
| `ai` | `ai.analyze_findings` | One request to the AI service about the findings of an assessment |

**AI analyses.** The analyst is off until `AI_MODEL` names a model. A member asks
for an explanation of an asset's latest assessment; the API stores the request
and the worker claims it with one conditional update, so a redelivered message
is never paid for twice. The worker sends the texts of the matched rules for the
50 most severe open findings, under the references `F1` to `F50`, and no
hostname, evidence, note, or account data. The answer has a fixed structure, and
an answer that adds, repeats, or omits a reference is discarded. The stored
result takes titles, severities, and hostnames from the findings; only the
explanations, the steps, and the order are the model's. An analysis changes no
finding and starts no assessment.

**Scheduled assessments.** The worker role cannot insert a scan or a scope row.
`start_due_monitor` (migration `0005`), a `SECURITY DEFINER` function, does it:
it takes one schedule that is due, writes the queued assessment of that one
verified asset, and sets the next date. Its caller names no asset and no
hostname. An asset that is not verified, or whose hostname is being assessed, is
skipped until the next date, and missed dates are not made up for.

The worker connects as `cybershield_worker` and refuses to start without
`WORKER_DATABASE_URL`. It never uses the application's connection.

**An assessment runs in four steps.**

1. **Claim.** One conditional update moves the scan from `queued` to `running`
   and records the first heartbeat. A redelivered message, a duplicate
   publication, or a scan cancelled meanwhile changes no row, and the task
   returns without touching the network.
2. **Re-verify.** The approved scope is read from `scan_scope`; every asset
   behind it must still be verified, not deleted, and still carry the approved
   hostname. Otherwise the scan fails before a single request.
3. **Assess.** The scanner runs with the worker's resolver, egress policy, and
   budgets. Progress and the heartbeat are written as it goes; cancellation is
   polled between check groups.
4. **Store.** One transaction locks the scan row, checks that it is still
   running with no cancellation request, and writes the findings, components,
   summary, audit row, and notification.

A worker that dies after the claim is never re-run against the target. The
sweep fails a running scan whose heartbeat is older than
`SCAN_STALE_AFTER_SECONDS` (120 seconds) as `worker_lost`, and re-publishes a
queued scan whose message the broker lost. Correctness never depends on the
dispatch marker in Redis: a duplicate delivery is refused by the claim gate.

**A report runs in four steps**: claim the row (`queued` to `generating`), read
everything the report prints inside the claim's transaction, build the PDF in
memory (a file over `REPORT_MAX_BYTES` is refused), and store it under a
temporary name that is renamed into place, with the size and SHA-256 recorded on
the row in the same transaction.

Retries apply only to a database failure before the claim. After the claim, a
failure ends the task with a machine-readable reason on the row.

## 8. The scanner package

`app/scanner/` takes validated targets, an approved scope, and budgets, and
returns structured results. It has no database or web-framework imports, so it
can move into isolated workers in Phase 2 without a rewrite.

**One guarded outbound path.** `SafeHttpClient` is the only way the platform
contacts a target, and the TLS probe is the only other outbound component. For
every hop the client resolves the hostname itself, classifies every address,
and connects to one validated address through a pinned socket, while the URL
keeps the original hostname so that TLS SNI and the `Host` header carry it. It
stores and sends no cookies and no credentials, uses a fixed User-Agent, ignores
proxy environment variables, and caps the response body before and after
decompression.

- **Address policy.** Denied ranges include loopback, private, link-local,
  carrier-grade NAT, multicast, broadcast, reserved, unspecified, documentation,
  benchmarking, IPv6 unique-local, site-local and link-local, IPv4-mapped,
  NAT64, 6to4, Teredo, and discard-only addresses, and the hostnames of
  well-known cloud metadata services. The complete list is in
  `app/scanner/egress/policy.py`. The policy fails closed: if any address of a
  hostname is denied, the whole target is denied. Only ports 80 and 443 and the
  schemes `http` and `https` are allowed.
- **Redirects** are handled by the client, never by the HTTP library, so each
  hop is re-validated. A scheme downgrade is never followed. A cross-host
  redirect is followed only to a hostname in the assessment's approved scope.
  A redirect that is not followed is recorded with its reason; a check that
  needed the redirected response records its rule as not assessed.
- **Budgets.** Per host: at most 4 fetch chains, 5 redirects per chain, 12 TLS
  handshakes, 24 DNS queries, a 256 KiB body, a 64 KiB header block. Per
  assessment: 120 seconds plus 60 seconds for each additional hostname. The
  settings `SCAN_CONNECT_TIMEOUT_SECONDS`, `SCAN_READ_TIMEOUT_SECONDS`,
  `SCAN_MAX_BODY_BYTES`, `SCAN_MAX_REDIRECTS`, `SCAN_BASE_TIMEOUT_SECONDS`, and
  `SCAN_EXTRA_HOST_TIMEOUT_SECONDS` override the matching defaults.

**Check groups.** `https`, `tls`, `headers`, `cookies`, `content`, `metadata`,
and `dns`. A group emits a rule id and evidence; a check that cannot obtain its
evidence records the rule as not assessed and produces no finding. It never
assumes that something is absent.

**Findings and the catalog.** Every text comes from the 40-rule catalog
(`docs/rules.md`), and the rule version is stored on each finding. Evidence is
redacted and bounded before it is stored. The provisional posture score is a
published formula over severity counts (`docs/rules.md`).

**Persistence.** One row per `(organization, asset, fingerprint)`, where the
fingerprint is the SHA-256 of `rule id | hostname | discriminator`. A finding
seen again is updated; a finding no longer seen is marked
`detected_in_latest = false`; a finding marked as a false positive is reopened
when its evidence changed.

## 9. Reports

`app/modules/reports/` collects a plain document from the assessment (executive
summary, asset information, scope and coverage, findings with severity,
evidence, description, remediation, verification steps, and references, the
severity legend, and detected technologies), builds the PDF with ReportLab, and
writes it through the
`ReportStorage` interface. The only implementation is
`LocalReportStorage`, which keeps files under `REPORT_STORAGE_DIR`, outside any
web root.

A key is `{organization_id}/{report_id}.pdf`, built from UUIDs only. The storage
validates every key, writes under a temporary name and renames, with mode `0600`
inside a `0700` directory. Nothing is served over HTTP: the API reads a file
only after the report row has been found for the caller's organization, and only
when the file's size and SHA-256 match the row. A mismatch marks the report
`missing`.

## 10. Frontend

Next.js 16 with the App Router, React 19, TypeScript, and Tailwind CSS 4.
`frontend/README.md` describes the layout and the preview.

- The browser talks to one origin. `next.config.ts` rewrites `/api/*` and
  `/health/*` to `BACKEND_URL` on the server.
- `src/lib/api/` is a typed client with one module per API area.
  `src/hooks/` holds the data-loading hooks. The session provider keeps the
  signed-in user, the role, and the permissions.
- List filters, the asset page's tabs, and the technology filter live in the
  URL. The assessment page and the report page poll while work is in progress.
- Every number comes from the API.
- Tests are Vitest in jsdom with `fetch` replaced by a handler, so the real API
  client runs.

## 11. Configuration, development, and CI

- **Settings.** Every setting is read from the environment. `.env.example`
  documents all of them. A relative `REPORT_STORAGE_DIR` is resolved against
  `backend/` so that the API and the worker never resolve it differently. A
  production start refuses the development mail outbox, test-only settings, a
  missing worker database URL, insecure cookies, a non-HTTPS base URL, the
  in-memory rate limiter, and several timing combinations that would make a
  healthy task redelivered or taken over.
- **Development.** `python tools/dev_services.py up` starts a PostgreSQL server
  (`pgserver`) and a Redis server (`redislite` binary), creates the roles,
  migrates to head, and writes `backend/.env.development` with generated
  credentials. `status` and `down` manage them.
- **Tests.** `backend/tests/support/services.py` gives the suite a real
  PostgreSQL and Redis: the CI service containers when
  `CYBERSHIELD_TEST_ADMIN_URL` and `CYBERSHIELD_TEST_REDIS_URL` are set, and
  local servers in a temporary directory otherwise.
- **CI.** `.github/workflows/ci.yml` runs on pushes to `main`, on pull
  requests, and on demand. The backend job runs format, lint, types, tests with
  coverage, and `pip-audit` on both requirements files. The frontend job runs
  lint, types, tests, build, and `npm audit`. A third job runs the browser suite,
  and a fourth builds the images and runs `deploy/smoke_test.py`.

## 12. Deployment topology

The roadmap's production topology is a reverse proxy (Caddy or Nginx) in front
of the API and the Next.js server, on a Linux VPS with Docker Compose, with the
official `postgres:16` and `redis:7` images. `deploy/compose.yaml` is that
topology without the proxy, which the operator provides.

```
 TLS proxy ──► frontend ──► api ──► postgres, redis ◄── worker-scans ──► targets
 (operator)    127.0.0.1    │ └──► mail, ownership       worker-reports
               :3000        └──── report volume ───────────┘   beat
```

| Network | Members | Reaches the internet |
|---|---|---|
| `web` | frontend | yes; carries the published port |
| `app` (internal) | frontend, api | no |
| `data` (internal) | api, both workers, beat, migrate, postgres, redis | no |
| `egress` | api, worker-scans | yes |

One backend image serves the API, the workers, beat, and the one-shot `migrate`
job that creates the roles and applies the migrations before anything else
starts. Every container runs as a non-root user on a read-only filesystem, with
no capabilities. Each holds only the credentials it uses; only `migrate` has the
owner's. The API and the report worker share one user and the report volume,
both read-write: report files are private to their owner, and the API removes
the files of a deleted asset.

## 13. Differences from the roadmap

| Roadmap | Built |
|---|---|
| WP5 is one package | Split into WP5-A (the scanner package, `docs/02`) and WP5-B (worker and assessments, `docs/03`) |
| WP6 is Celery integration and assessment orchestration; WP7 is the findings API | The roadmap's WP6 was delivered as WP5-B (`docs/03`) and its WP7 as the project's WP6 (`docs/04`). There is no package numbered WP7 |
| Frontend routes `/scans` and `/findings` | `/website-scans` and `/vulnerabilities` (`docs/07`, D2). The API paths are unchanged |
| Gate files `test_redirects.py` and `test_rule_catalog.py` | `test_redirect_validation.py` and `test_rules_catalog.py` (`docs/08`, D1) |
| One verification route | Two: issue a challenge, and attempt a verification (roadmap C7 permits this) |
| Optional demo seed | Not implemented. The setting exists and a production start refuses it |
| Reverse proxy (Caddy or Nginx) in the Compose file | Provided by the operator; the console is published on the loopback interface |
| WP8 decision D15: an index on `finding_events` | Not implemented; WP8 has no migration |
| `@fontsource/inter` | `@fontsource-variable/inter` |

## 14. Known limitations

- No network-level egress rule limits where the assessment worker connects
  (Phase 2). The egress guard in the scanner package decides that.
- A scan cannot be interrupted mid-request; cancellation is noticed between
  check groups.
- A report whose worker died stays `generating` until the next request for the
  same assessment. No sweep looks for it.
- Retention runs when the operator's scheduler runs it (`docs/runbook.md`,
  Section 8). A scheduled job inside the platform is Phase 4.
- Monitoring compares assessments. It does not check uptime, and its alerts are
  in-app notifications to the member who set the schedule, not emails.
- The Infrastructure page shows what an assessment sees on ports 80 and 443. No
  other port is contacted: the ownership check proves control of a hostname, not
  of the server, which a hosting service often shares between customers.
- The AI analyst explains the findings of one assessment. It does not answer
  free questions, and a text it wrote stays as it was when the finding changes.
- The findings of an assessment are not a snapshot: the list shows the findings
  whose most recent observation is that assessment, so a finding that a later
  assessment observed again is no longer listed under the earlier one.
- Metrics and tracing are deferred; the platform has structured logs and two
  health probes.

`docs/completion-report.md` lists the incomplete and unverified items in full.
