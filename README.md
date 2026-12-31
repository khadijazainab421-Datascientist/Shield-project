# CyberShield

CyberShield is a multi-tenant web application that verifies ownership of a
website and then runs a small, fixed set of safe configuration checks against
it: HTTPS and TLS, security headers, cookies, DNS records, and two content
checks. It stores the findings with their evidence, shows them in a dashboard,
and generates PDF reports.

A finding is a configuration observation. Severity says how serious the observed
configuration is if it is misused; it is not proof that a vulnerability is
exploitable, and the platform never attempts exploitation.

## Status

Phase 1 (work packages WP0 to WP12) is implemented and tested, together with the
notification bell, the audit-log view, the organization-deletion dialog, the
container deployment, the browser tests, scheduled assessments (Monitoring),
the AI Security Analyst, and the Infrastructure page that followed it.

The optional demo seed of the roadmap is **not in this repository**. Old
assessments, reports, and audit entries are removed by a command that the
operator schedules (`docs/runbook.md`, Section 8).

The manual acceptance run on a domain the owner controls has not been done.
`docs/completion-report.md` lists every incomplete or unverified item with its
reason.

## Requirements

| Component | Version |
|---|---|
| Python | 3.11 |
| Node.js | 22 |
| npm | 10 |

Development needs no Docker and no system PostgreSQL or Redis: the development
dependencies bring a PostgreSQL server (`pgserver`) and a Redis server
(`redislite`) that `backend/tools/dev_services.py` starts. Continuous
integration uses the `postgres:16` and `redis:7` service containers.

## Quick start

```bash
cd backend
python3.11 -m venv .venv
./.venv/bin/pip install -r requirements-dev.txt

# Start PostgreSQL and Redis, create the database roles, migrate to head, and
# write backend/.env.development (git-ignored, mode 0600).
./.venv/bin/python tools/dev_services.py up
```

Then, from the root of the repository, `./start.sh` starts everything in one
terminal and Ctrl+C stops it. It installs what a `git pull` added, starts
PostgreSQL and Redis, and applies new migrations first.

To run the parts separately instead, start the three processes below, each in its own terminal, from `backend/`:

```bash
./.venv/bin/uvicorn app.main:app --reload --port 8000 --timeout-keep-alive 65
./.venv/bin/celery -A app.worker.celery_app:celery_app worker -Q scans,maintenance,reports,ai --concurrency 1
./.venv/bin/celery -A app.worker.celery_app:celery_app beat
```

Then the frontend, from `frontend/`:

```bash
npm ci
npm run dev        # http://localhost:3000
```

The browser talks to the Next.js server only; it proxies `/api/*` and
`/health/*` to `BACKEND_URL` (default `http://127.0.0.1:8000`), so the session
cookies are first-party and no CORS configuration is needed.

Open <http://localhost:3000>, register, and confirm the email address. In
development no mail is sent: messages are written to the private, git-ignored
directory `.dev-outbox/`, and the newest link is printed with

```bash
cd backend
./.venv/bin/python -m app.cli outbox latest
```

An assessment can only target a public hostname on port 80 or 443. Loopback,
private, link-local, and other non-public address ranges are denied by design,
for assessments and for ownership verification alike, so trying the full flow
needs a domain you control.

To stop the local services:

```bash
cd backend
./.venv/bin/python tools/dev_services.py down
```

## Configuration

Every setting is read from the environment. `.env.example` in the repository
root documents all of them; copy it to `.env` and replace every `CHANGE_ME`
value. `.env` is git-ignored and must never be committed. Outside production the
application also reads `backend/.env.development`, which
`tools/dev_services.py up` writes with generated local credentials.

A production start refuses development and test settings. `docs/runbook.md` has
the production checklist, the process commands, and the operator commands.

## Checks

Backend, from `backend/`:

```bash
./.venv/bin/pytest -q --cov=app --cov-report=term-missing:skip-covered
./.venv/bin/ruff format --check app tools migrations tests
./.venv/bin/ruff check app tools migrations tests
./.venv/bin/mypy
./.venv/bin/alembic check
./.venv/bin/pip-audit -r requirements.txt --strict --ignore-vuln CVE-2026-137940
./.venv/bin/pip-audit -r requirements-dev.txt --strict --ignore-vuln CVE-2026-137940
```

The test suite starts its own PostgreSQL and Redis unless
`CYBERSHIELD_TEST_ADMIN_URL` and `CYBERSHIELD_TEST_REDIS_URL` are set, which is
what CI does. `alembic check` compares the models with a migrated database, so
run it with the development services up.

Frontend, from `frontend/`:

```bash
npm run lint
npm run typecheck
npm test
npm run build
npm audit --omit=dev --audit-level=high
```

The frontend tests run in jsdom with the API mocked at `fetch`; no server is
needed.

Browser tests, from `frontend/`, against the real console, API, worker,
PostgreSQL, and Redis (`frontend/README.md`, "Browser tests"):

```bash
npx playwright install chromium   # once
npm run test:e2e
```

Containers, from the repository root, on throwaway Compose projects:

```bash
docker compose -f deploy/compose.yaml --env-file deploy/.env.example build
python3 deploy/smoke_test.py
```

## Deployment

`deploy/compose.yaml` runs the console, the API, two workers, beat, PostgreSQL,
and Redis on one host, behind a TLS proxy that you provide. `docs/runbook.md`
Section 14 has the procedure.

## Repository layout

```
backend/
  app/
    core/          settings, errors, middleware, logging, permissions, rate
                   limiting, redaction, password and token helpers
    db/            engine and session, tenant context, role bootstrap
    modules/       auth, organizations, assets, scans, findings, reports,
                   dashboard, notifications, audit, health
    scanner/       the assessment package: egress guard, checks, rule catalog,
                   posture formula; no web-framework or database imports
    worker/        Celery application, assessment task, report task
    cli.py         operator commands
    main.py        the ASGI application
  migrations/      Alembic revisions 0001 to 0007
  tests/           the backend suite
  tools/           dev_services.py
frontend/          Next.js application and browser tests (see frontend/README.md)
deploy/            the production Compose file, its settings template, a smoke test
tools/feasibility/ the WP0 feasibility scripts (see its README)
docs/              the roadmap, the package records, and the documents below
.github/workflows/ continuous integration
```

## Documentation

| Document | What it is |
|---|---|
| `docs/01-architecture-review-and-phase-1-plan.md` | The reviewed roadmap for Phase 1 |
| `docs/architecture.md` | The system as built, and where it differs from the roadmap |
| `docs/security.md` | Threat model and controls, in summary |
| `docs/rules.md` | The 40-rule catalog with rationale, remediation, and references |
| `docs/api.md` | The 50 routes, conventions, authorization matrix, rate limits, and models |
| `docs/runbook.md` | Operations, operator commands, backups, and incidents |
| `docs/completion-report.md` | The Phase 1 completion report: what was run, what is incomplete |
| `docs/02` to `docs/08` | Package records for WP5-A, WP5-B, WP6, WP8, WP9, WP10, and WP11 |
| `docs/09-wp12-documentation-runbook-and-acceptance.md` | WP12: findings, decisions, and the record of this package |
