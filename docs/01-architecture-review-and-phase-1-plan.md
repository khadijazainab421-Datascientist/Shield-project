# CyberShield — Architecture Review and Phase 1 Implementation Plan

**Status:** Owner answers to Q1–Q5 recorded on 2026-12-03 (Section 6). Reference screenshot analyzed (Section 5.2). Feasibility test completed and reproducible from `tools/feasibility/` (Section 3.1). Owner-requested clarifications of 2026-12-03 added (Sections 3.1, 5.3, 5.4, 5.6 to 5.9). The owner's three final adjustments of 2026-12-03 are applied (Section 5.3; `tools/feasibility/`). The owner's five corrections of 2026-12-03 (third review) are applied: DNS TXT challenge lifecycle, HSTS rule accuracy, explicit role permission matrix, cross-host redirect scope, and verification and audit lifecycle (Sections 2.3, 2.5, 5.3 to 5.5, 5.7 to 5.9). The owner's three final updates of 2026-12-03 (fourth review) are applied: the redislite broker limitation (Section 3.1, F10), the PostgreSQL spike checks with the suite rerun at 32 of 32, 27 of 27, and 3 of 3 (`tools/feasibility/`), and the acceptance gates (Sections 5.1, 5.8, 5.9). The owner's security clarification of 2026-12-03 is applied: the retention purge is authorized by a dedicated database role instead of a session variable, with a negative test for the application role (Section 3.1, F11; Section 5.3; `tools/feasibility/`). Phase 1 is implemented through WP12 (Section 8); `docs/completion-report.md` is the full record, including what is not implemented and what was not verified.
**Date:** 2026-12-03
**Branch:** `arena/92f5b127-shield-project` (branched from `main` @ `0642b0b`)
**Follows:** Document 3, Step 1 (Requirements) and Step 2 (Implementation Plan)

---

## 0. Basis of this review

| Item | What I found |
|---|---|
| Document 1 — Master Project Brief | Reviewed in full. |
| Document 2 — UI/UX Design System and Negative Prompt | Reviewed in full, together with the **reference screenshot received on 2026-12-03** and analyzed in Section 5.2. The image is used as a visual reference only and is not stored in the repository. |
| Document 3 — Phases and Execution Rules | Reviewed in full. This document stops at Step 2 and waits for approval. |
| Repository | One commit containing only `README.md` (`# Shield-project`). No code, no `.gitignore`, no docs. |
| Remote | `khadijazainab421-Datascientist/Shield-project`; only `main` at the base commit; no issues, no pull requests. |
| Sandbox | Debian 12, Python 3.11.2, Node 22.22.3 / npm 10.9.8, `git`, `gh`, passwordless `sudo`. **No Docker. No PostgreSQL. No Redis.** 2 vCPU, 3.8 GiB RAM. |
| Network | Reachable: GitHub, npm registry, PyPI. **Not reachable:** Debian package mirrors (so `apt install` cannot be used) and Google Fonts (so fonts must be self-hosted). |

---

## 1. Requirements analysis

### 1.1 The product in one paragraph

CyberShield is a multi-tenant, defensive security assessment platform. Authorized users register websites and other assets, prove ownership, run safe and non-destructive assessments, and receive evidence-based findings with understandable risk explanations, remediation guidance, and professional reports. Every screen must show real data or an honest empty state.

### 1.2 Module-to-phase mapping

| Module | Phase 1 coverage | Deferred to |
|---|---|---|
| 1. Authentication and organization management | Registration, login, logout, sessions, role-based access control, profile, one organization per user, audit logging | Invitations and team management UI, MFA, SSO → Phase 4 |
| 2. Asset management | Websites and web applications; ownership verification; strict scope enforcement | Servers, internal infrastructure, cloud resources → Phase 2+ |
| 3. Website security assessment | HTTPS availability, TLS configuration, certificate validity and expiry, HTTP security headers, DNS and domain indicators, public technology metadata, basic configuration checks | Passive OWASP ZAP → Phase 2 |
| 4. Infrastructure assessment | None | Phase 2 |
| 5. Vulnerability intelligence | None. No CVE claims are made. The data model already carries the three-way evidence classification | Phase 2 |
| 6. AI Security Analyst | None. Only the architectural boundary is defined | Phase 3 |
| 7. Risk scoring | Provisional rule-based severity and a transparent posture score (Q4 = A) | Full model → Phase 3 |
| 8. Reports and analytics | Basic PDF reports; dashboard analytics from real data | Executive trends → Phase 3/4 |
| 9. Continuous monitoring | None | Phase 4 |

### 1.3 Cross-cutting requirements that constrain Phase 1

1. Authorization must be verified before any assessment.
2. Assessments must never leave the verified asset scope.
3. All input is validated server-side; outbound requests are protected against SSRF, including DNS and redirect validation.
4. Scanning runs away from the web process, with least privilege and CPU, memory, and time limits.
5. Secrets are never in source code or logs.
6. Organization-level data isolation is enforced everywhere.
7. Security-relevant actions are audit logged.
8. Authentication and session management are secure.
9. Everything is non-destructive and evidence-based.
10. The product never shows fake data, never presents an unverified vulnerability as confirmed, never has dead buttons, and never remediates automatically.

---

## 2. Architecture review

### 2.1 Verdict

**I confirm the proposed technology stack and the modular-monolith approach.** Next.js with React, TypeScript, and Tailwind CSS on the front end; Python with FastAPI on the back end; PostgreSQL with SQLAlchemy; Celery with Redis; ReportLab for PDF; Docker on a Linux VPS for deployment. It fits the product, and the modular monolith is the right call for a Phase 1 MVP.

Three additions are needed so that the mandatory security requirements are met from day one rather than retrofitted later:

1. **A single guarded outbound path.** Every request the platform makes to a customer target goes through one component that resolves DNS, validates every address, pins the connection to a validated IP, and re-validates each redirect.
2. **A scanner package that does not depend on the web framework or the database.** It takes a validated target and returns structured results. This makes the Phase 2 move into Docker-isolated workers a deployment change instead of a rewrite.
3. **One tenant-scoped data-access layer.** Every tenant table carries `organization_id`, and every query goes through a layer that requires the caller's organization. Cross-tenant access is tested for every endpoint.

### 2.2 Target topology

```
                         ┌──────────────────────────────┐
   Browser ── HTTPS ───▶ │ Reverse proxy (Caddy/Nginx)  │   production only
                         └──────────────┬───────────────┘
                    /api/*              │               /*
             ┌──────────────────────┐   │   ┌────────────────────────┐
             │ FastAPI              │◀──┘   │ Next.js (App Router)   │
             │ modular monolith     │       │ TypeScript + Tailwind  │
             └────┬─────────┬───────┘       └────────────────────────┘
                  │         │
        ┌─────────▼──┐   ┌──▼───────────────┐
        │ PostgreSQL │   │ Redis            │
        │ + audit log│   │ broker, limits   │
        └─────────▲──┘   └──▲───────────────┘
                  │         │
             ┌────┴─────────┴───────┐
             │ Celery worker        │
             │  ├─ scanner/ (pure)  │──▶ SafeHttpClient ──▶ verified target
             │  └─ ReportLab        │──▶ report storage
             └──────────────────────┘
```

In development and in the preview environment, the Next.js server proxies `/api/*` to FastAPI with a server-side rewrite, so the browser talks to one origin only. This keeps cookie authentication simple and avoids CORS entirely.

### 2.3 Design decisions

| ID | Decision | Reason |
|---|---|---|
| D1 | The scanner is a standalone package with no database or web-framework imports. Input: a validated target, the assessment's approved scope (hostnames), and budgets. Output: structured results. | Enables Phase 2 isolation without rewriting the checks. Keeps checks unit-testable. |
| D2 | One outbound component (`SafeHttpClient`) is the only way the platform contacts a target. It allows only `http` and `https`, resolves DNS itself, rejects denied address ranges, pins the connection to a validated IP with correct SNI and Host, re-validates every redirect hop, caps redirects, and enforces timeouts and response-size limits. | Prevents SSRF, DNS rebinding, and redirect-based scope escape. |
| D3 | Strict scope: one origin per asset (scheme, hostname, port 80 or 443), per-hostname verification, no wildcards. An assessment's approved scope is the assessed asset's origin plus, only when the requester lists them explicitly, other verified assets of the same organization; the scanner receives that list and never adds to it. Redirects are followed only within the approved scope; a redirect to any other hostname is recorded as an observation and not followed. | "Do not scan beyond verified asset scope." |
| D4 | Server-side opaque sessions in `HttpOnly`, `Secure`, `SameSite=Lax` cookies with a CSRF token, rather than JWTs. Argon2id password hashing. | Immediate revocation, no token leakage surface, and simple role changes. |
| D5 | Synchronous SQLAlchemy 2.x with psycopg 3 for both the API and workers; Alembic migrations; no `create_all` outside tests. | One data-access style shared by API and workers. |
| D6 | Tenant isolation: `organization_id` on every tenant table, composite foreign keys that make cross-tenant references impossible at the database level, and a parametrized cross-tenant test for every endpoint. PostgreSQL Row-Level Security is proposed as defense in depth. | Organization-level isolation is mandatory. |
| D7 | Evidence-first findings. Every finding stores the rule id, structured evidence, and timestamps. `evidence_status` is one of `evidence_confirmed`, `version_indicator`, `informational`. The UI and reports state that "evidence-confirmed" means the observation was directly captured, not that exploitation was demonstrated. | "Never present an unverified vulnerability as confirmed." |
| D8 | Phase 1 severity is rule-based: each check has a fixed severity with a written rationale and references. The posture score is a published formula (approved by Q4). Both are labeled provisional. | Risk scoring is a Phase 3 deliverable. |
| D9 | No fake data. A fresh organization sees empty states. A clearly labeled, development-only demo seed is available only if the owner wants it (Section 7). | Negative prompt rules 5, 6, 7. |
| D10 | Sidebar items for later phases render a "Coming soon — Phase N" page with no interactive controls. | Honest states; no dead buttons. |
| D11 | Inter is self-hosted from an npm package. | Google Fonts is unreachable from this environment. |
| D12 | Consistent API envelope: validation errors, pagination, request ids, and structured logs that never contain secrets or evidence bodies. OpenAPI docs are enabled in development and restricted in production. | Operability and leak prevention. |

### 2.4 Conflicts and tensions inside the documents

| ID | Conflict | Proposed resolution |
|---|---|---|
| C1 | "Isolated scanner workers, least privilege, CPU/memory/time limits" are mandatory, but "isolated scanning workers" are a Phase 2 deliverable. | Phase 1 runs assessments in a separate Celery worker process, non-root, with hard timeouts, a small fixed request budget, and no application secrets. Phase 1 will be described as process-level separation, not container isolation. Phase 2 completes it. |
| C2 | The Phase 1 dashboard must show risk distribution, critical risks, and a posture trend, but the risk-scoring model is Phase 3. | **Resolved (Q4 = A).** Phase 1 uses a provisional rule-based severity and a transparent posture score, labeled provisional in the UI and in reports. Phase 3 replaces it with the full model. |
| C3 | Module 3 lists "passive web vulnerability analysis" and says ZAP must initially be passive, but passive ZAP integration is Phase 2. | Phase 1 has no ZAP and no crawling. Passive analysis in Phase 1 is the fixed set of safe checks in Section 5.3. |
| C4 | Module 5 requires CVE intelligence, which is Phase 2. | Phase 1 makes no CVE claims. Banner versions are stored as informational technology metadata. The `version_indicator` status exists in the schema but is not produced in Phase 1. |
| C5 | "No fake scan results" versus the need to review the interface. | Empty states by default. Optional development-only, clearly labeled demo seed. Production refuses to start with demo seeding enabled. |
| C6 | The stack requires Docker-based deployment, but this environment has no Docker and no reachable package mirrors. | **Resolved (Q2 = A).** Real PostgreSQL and Redis run locally without Docker, using pip-bundled servers that are verified in WP0 before anything depends on them. Docker Compose files will be written for the VPS and clearly marked as not executed here. |
| C7 | The suggested API includes `/api/v1/ai/analyze` (Phase 3) and a single `/api/v1/assets/{id}/verify` route. | The AI route is deferred and documented. Verification is split into "issue challenge" and "attempt verification" routes. The brief permits this with documentation. |
| C8 | The sidebar lists modules from Phases 2 to 4. | They exist as honest "coming soon" pages. |
| C9 | Module 1 includes team management, but Phase 1 lists only authentication. | Phase 1 creates one organization per user at registration and enforces roles in the API. Member listing is read-only. Invitations are deferred. |

### 2.5 Missing requirements and proposed defaults

| # | Gap | Proposed default |
|---|---|---|
| 1 | Password policy, lockout, session lifetime, MFA | Minimum 12 characters; Argon2id; lockout for 15 minutes after 5 failed attempts; session idle timeout 12 hours, absolute 7 days; MFA deferred to Phase 4 with the schema ready. |
| 2 | Email verification and password reset | Proposed for Phase 1 with a development outbox (no real sending); SMTP only at deployment. Unverified accounts cannot start assessments. Override in Section 7. |
| 3 | Asset types and ports | Websites and web applications only; one origin per asset; ports 80 and 443. |
| 4 | Verification validity | Valid until the target changes or the asset is revoked. Every assessment re-validates the destination policy at run time. Periodic re-verification is a Phase 4 item. A challenge is single use and expires after 24 hours (Section 5.3, Ownership verification). |
| 5 | Meaning of "confirmed" | "Evidence-confirmed" means the observation was directly captured. It is not a claim of exploitability. Reports carry a plain-language disclaimer that this is not a penetration test. |
| 6 | Data retention and privacy | Evidence is redacted (cookie values, tokens). Default retention: scans and evidence 12 months, audit logs 24 months, both configurable. Audit records are kept for their retention period even when the asset or organization they refer to is deleted (Section 5.3, Organization deletion and audit retention). |
| 7 | Rate limits and quotas | Login 5 per minute per IP; verification challenge issuance and attempts share a limit of 10 per hour per organization, and each challenge allows 5 failed attempts; assessments 5 per hour per organization with 1 running at a time; reports 20 per hour per organization. |
| 8 | Notifications | A small, real notification feed (assessment finished or failed, verification result, new critical finding) so the top-bar bell is functional. |
| 9 | Accessibility and browsers | WCAG 2.1 AA; evergreen browsers; reduced-motion preference respected. |
| 10 | Environments and CI | Local development, GitHub Actions for continuous integration (real PostgreSQL and Redis service containers), production on the VPS. No staging environment unless requested. |
| 11 | Observability | Structured JSON logs with request ids, health endpoints. Metrics and tracing are deferred. |
| 12 | Legal texts | Acceptable-use policy, authorization attestation wording, abuse contact, and privacy policy are owner-provided. The product records the attestation with user, time, and IP. |
| 13 | Definition of "testable" | The acceptance criteria in Section 5.9. |

### 2.6 Principal risks

| ID | Risk | Phase 1 mitigation | Residual risk |
|---|---|---|---|
| R1 | SSRF or DNS-rebinding bypass in the scanner | Single outbound component, address classification, IP pinning, redirect re-validation, and an adversarial test corpus (Section 5.8). | Network-level egress enforcement arrives in Phase 2. |
| R2 | A user verifies a domain they control, points it at a third party's IP, and uses the platform to send traffic there | The assessment makes a small, fixed set of safe requests (a few GETs and TLS handshakes); no crawling, no injection, no high volume. Rate limits, audit trail, blocklist, and an abuse contact. | Low-rate, benign-looking requests to a third party remain possible. Documented and accepted for Phase 1. |
| R3 | Cross-tenant data exposure | Organization-scoped data layer, composite foreign keys, cross-tenant tests on every endpoint, optional row-level security. | None if the tests pass; row-level security is defense in depth. |
| R4 | Findings read as proof of exploitability | Precise evidence-status wording, tooltips, and report disclaimers. | User interpretation; addressed by wording. |
| R5 | Scope creep into Phases 2 to 4 | Explicit out-of-scope list and approval gates. | Managed by process. |
| R6 | Local infrastructure cannot run the agreed stack | **Resolved.** pgserver and redislite were verified against the real requirements (Section 3.1). Both are used for development and tests only. | Docker Compose cannot be executed here. |
| R7 | Attacker-controlled evidence (headers, HTML, certificate fields, DNS text) rendered in the UI or PDF | Evidence is stored truncated and redacted, rendered as text only, never as HTML or markup, and the PDF generator does not interpret it. | Low. |
| R8 | Session theft, CSRF, or CORS misconfiguration | `HttpOnly`/`Secure`/`SameSite` cookies, CSRF token on state-changing requests, single-origin routing, locked-down CORS. | Low. |
| R9 | Secrets leaking through logs, evidence, or error messages | Redaction helpers, structured logging, and tests that assert no secrets appear in logs. | Low. |
| R10 | Dependency supply chain | Minimal dependencies, pinned lockfiles, `pip-audit` and `npm audit` in CI. | Normal. |

---

## 3. Technology stack — confirmed

Versions are the current registry releases checked on 2026-12-03. Exact versions will be pinned in lockfiles at the start of implementation, after compatibility checks.

| Layer | Choice | Version checked | Notes |
|---|---|---|---|
| Frontend framework | Next.js, App Router | 16.5.0 | React 19.3.1 |
| Language | TypeScript, strict | 7.0.2 | |
| Styling | Tailwind CSS | 4.3.5 | Design tokens as CSS variables |
| Charts | Recharts | 3.11.3 | One dependency; alternative in Section 7 |
| Icons | lucide-react | 1.87.0 | |
| Font | Inter, self-hosted (`@fontsource/inter`) | 5.3.0 | Google Fonts is unreachable here |
| Backend | FastAPI, Uvicorn | 0.165.1, 0.55.0 | Python 3.11 |
| Validation | Pydantic, pydantic-settings | 2.14.4, 2.16.4 | |
| ORM and migrations | SQLAlchemy, Alembic | 2.1.9, 1.20.1 | |
| Database | PostgreSQL, psycopg | 16+, 3.3.9 | Local server: `pgserver` (PostgreSQL 16.2), verified in Section 3.1 |
| Queue and broker | Celery with the `redis` extra, redis-py | 5.7.0, 8.2.0 | Local server: `redislite` (Redis 6.2.14), verified in Section 3.1 |
| HTTP client | httpx, httpcore | 0.29.0, 1.0.9 | Custom transport for IP pinning |
| TLS and X.509 | cryptography | 51.0.0 | |
| DNS | dnspython | 2.9.2 | |
| PDF | ReportLab | 5.1.3 | |
| Passwords | argon2-cffi | 25.1.0 | |
| Backend tests | pytest, pytest-cov, respx | 9.2.0, 7.1.0 | |
| Backend lint and types | ruff, mypy | 0.17.6, 2.4.1 | |
| Frontend tests | Vitest, Testing Library, Playwright (optional) | 5.1.2, 1.65.2 | |
| Frontend lint | ESLint | 10.16.0 | |
| Deployment | Docker Compose on a Linux VPS | — | To be authored, then executed on the VPS; no Compose file exists yet (Section 8) |

### 3.1 Feasibility test: local PostgreSQL and Redis (2026-12-03)

**Question tested.** Can `pgserver` and `redislite` reliably support the actual SQLAlchemy, Alembic, Celery, and Redis broker requirements in this environment? (Owner request, 2026-12-03.)

**Method.** Three spike scripts under `tools/feasibility/` (`test_postgres.py`, `test_celery.py`, `test_redis.py`) with pinned versions in `tools/feasibility/requirements.txt`, execution instructions in `tools/feasibility/README.md`, and a `run_all.sh` that runs all three. Each script creates a temporary working directory, generates its own passwords at run time, and removes everything when it finishes. They are development tooling, not application code, and nothing in the application imports them. They were first written and run in a throwaway environment under `/tmp`, then rerun from `tools/feasibility/` on 2026-12-03: each script on its own, then all three through `run_all.sh`. On the owner's requests of 2026-12-03, four checks were added to the PostgreSQL spike: the `scan_scope` composite foreign keys, the authorized audit retention purge, its audit record, and a negative test for the application role. No application code was written.

**Versions.** pgserver 0.1.4 (bundles PostgreSQL 16.2), redislite 6.2.912183 (bundles Redis 6.2.14), SQLAlchemy 2.1.9, psycopg 3.3.9, Alembic 1.20.1, Celery 5.7.0, kombu 5.7.0, redis-py 8.2.0, packaging 26.3, Python 3.11.2.

**Results.**

| Suite | Result |
|---|---|
| PostgreSQL: SQLAlchemy, schema features, row-level security, authorized audit purge, scan scope, Alembic, restart | 32 of 32 checks passed |
| Redis and Celery: redis-py, worker, task patterns, limits, routing, worker to database, broker restart | 27 of 27 checks passed |
| Redis: authentication, ACL user, AOF durability across SIGKILL | 3 of 3 checks passed |

**Reproducing.** `cd tools/feasibility && ./run_all.sh`, or `./.venv/bin/python <script>` for a single script. Each script prints one line per check, prints a summary, and exits with status 0 only if every check passed. The rerun from `tools/feasibility/` on 2026-12-03, with the four added checks, gave 32 of 32, 27 of 27, and 3 of 3. It left no running server processes or temporary directories, and no database, temporary file, secret, or other artifact in the repository. The added checks were also confirmed to fail when their protections are removed, using temporary copies outside the repository: the organization dropped from the `scan_scope` asset key; `EXECUTE` on the purge function granted to the application role; the audit triggers dropped; the trigger made to accept the superseded session variable; the application role made a member of the retention role; and the trigger's cutoff bound removed. The checks are therefore not vacuous.

**PostgreSQL: what was verified.** Connection through SQLAlchemy 2 and psycopg 3; UUID with `gen_random_uuid()`; JSONB storage and path queries; partial unique indexes; composite foreign keys that reject cross-tenant references; CHECK constraints; the append-only audit log with the authorized retention purge (`UPDATE` and `TRUNCATE` are always refused; `DELETE` is refused unless the current database role is the dedicated `audit_purger` identity and the row is older than the retention cutoff; the purge writes its own `audit.retention_purge` row in the same transaction; and the application role cannot purge, assume the purge or retention role, disable the triggers, or change the retention policy); `scan_scope` composite foreign keys (a scan of one organization cannot include an asset of another, in either direction, and a mismatched organization column is refused); row-level security with `FORCE ROW LEVEL SECURITY` and a non-superuser role (tenant A sees only its rows, tenant B only its rows, writes to another tenant are refused, and no tenant set means no rows); `FOR UPDATE SKIP LOCKED`; advisory locks; upserts; transaction rollback; 12 concurrent writers through the pool; UTF-8 encoding and UTC; data survival across a server restart. Alembic: `revision --autogenerate`, `upgrade head`, `check` (no pending changes), and `downgrade base`.

**Redis and Celery: what was verified.** The tests did **not** use redislite's in-process server, which cannot serve as the broker for a separate Celery worker (F10). They started the `redis-server` binary bundled with redislite as a normal standalone server process with a config file, bound to loopback, with `requirepass` (unauthenticated access rejected) and `protected-mode`. redis-py 8.2: SET/GET/EXPIRE, pipelines, Lua `EVAL`, lists, sorted sets. A Celery 5.7 worker with the prefork pool (concurrency 2) consumed the `default`, `scans`, and `reports` queues and answered `inspect().ping()`. Task patterns: simple task, chain, group, chord, routing to named queues, retry with backoff, soft time limit (a 30-second task was stopped at 5.0 seconds), `acks_late` with a clean unacked state, and result storage with expiry. A worker task wrote to PostgreSQL through SQLAlchemy and the row was visible to the API side. After a Redis restart the worker reconnected and processed a new task. The only traceback in the worker log was the deliberate soft-time-limit test.

**Findings and the decisions they force.**

| # | Finding | Decision |
|---|---|---|
| F1 | Installing plain `celery` and `redis` is not enough. The kombu 5.7 Redis transport imports `packaging`, which is declared only under the `redis` extra. The worker crashed at import until `celery[redis]` was installed. | Depend on `celery[redis]` and pin `packaging`. The extra also constrains redis-py to `>=6.4.0,<9.0.0`; kombu raises a version error below redis-py 6.1.0. |
| F2 | A database URL that contains percent-encoded characters (the Unix-socket URL does) cannot be written into `alembic.ini`; configparser interpolation fails. | Alembic reads the URL from application settings in `env.py`, with `%` escaped as `%%`. The URL is never stored in `alembic.ini`. |
| F3 | The bundled PostgreSQL build offers only the `plpgsql` and `vector` extensions. There is no `citext`, `pgcrypto`, `pg_trgm`, or `uuid-ossp`. | The schema uses core PostgreSQL features only: case-insensitive email through a unique index on `lower(email)`, UUIDs through `gen_random_uuid()`, and text search through `ILIKE`. Development and the official production image then behave the same. |
| F4 | The default role is the superuser `postgres`, and the table owner bypasses row-level security (verified in the test). | The development bootstrap creates a non-superuser application role, and the application connects as that role. Production does the same. Row-level security is defense in depth; application-level scoping remains primary. |
| F5 | pgserver starts PostgreSQL with TCP disabled and a Unix socket in the data directory, and it reference-counts handles in a file, so a crashed process leaves the server running. | A small development helper starts and stops PostgreSQL with `pg_ctl`. `pgserver` and `redislite` are development and test dependencies only; the application and the production images never import them. |
| F6 | Development Redis is 6.2.14; the production target is Redis 7. Every tested feature works on 6.2.14, and kombu has no server-version gate. | Accept the gap for local development and state it in the README. Continuous integration runs against `postgres:16` and `redis:7` service containers, so the production versions are covered. |
| F7 | With RDB snapshots only, a crash can lose recently queued tasks. With `appendonly yes` and `appendfsync everysec`, data survived SIGKILL. | Production Redis uses AOF. Development may use either. |
| F8 | On broker connection loss Celery does not cancel long-running tasks by default (`worker_cancel_long_running_tasks_on_connection_loss` is false in 5.x). | Set the option explicitly, and make assessment tasks idempotent and resumable. |
| F9 | redis-py 8.2 uses the RESP3 handshake by default; it works with Redis 6.2.14. | No action. Noted so that a future client change is not mistaken for a server fault. |
| F10 | redislite's in-process server cannot serve as the broker for a separate Celery worker. It is started and owned by the Python object that creates it, listens on a Unix socket (port 0), and lives only as long as that object. A Celery worker is a separate process with its own lifecycle, so it cannot depend on that instance. | The feasibility tests, and the development and test setup, start the `redis-server` binary bundled with redislite as a normal standalone server (config file, loopback, `requirepass`). The redislite Python API is not used as a broker. |
| F11 | A transaction-local custom variable (`app.audit_purge_cutoff`) cannot authorize the retention purge, because any session can set it with `set_config`. Under that design the application role could have deleted audit rows. | The purge is authorized by a dedicated `NOLOGIN` role that owns a `SECURITY DEFINER` function. `EXECUTE` is revoked from `PUBLIC` and granted only to the retention role, and the trigger checks `current_user` and the retention policy. A negative test proves that the application role cannot bypass it (Section 5.3). |

**Verdict.** Both packages are suitable for development and testing in this environment, with Redis run as the bundled `redis-server` binary (F10), and no architecture change is required. Production uses the official `postgres:16` and `redis:7` images. If either package later proves unreliable, I will stop and propose alternatives rather than switch engines silently.

---


## 4. Exact Phase 1 scope

### 4.1 In scope

1. **Foundation:** repository layout, configuration, secrets handling, linting, type checking, migrations, continuous integration, documentation.
2. **Authentication:** registration, login, logout, session management, profile, password change, email verification and password reset (development outbox; SMTP at deployment), role-based access control, audit events.
3. **Organizations:** one organization created at registration; roles `owner`, `admin`, `analyst`, `viewer` enforced on every endpoint; read-only member list; role assignment for additional members through a local operator command that requires an authenticated operator with `members.manage` in the target organization, enforces the role constraints, and audits every change (Section 5.3).
4. **Assets:** create, list, view, edit, soft delete; website and web-application types; authorization attestation; ownership verification by a DNS TXT record at `_cybershield-challenge.<hostname>` or an HTTP file at `/.well-known/cybershield-verify.txt`, either of which satisfies verification (Q3 = A); the challenge lifecycle is in Section 5.3.
5. **Safe website assessment:** the checks in Section 5.3, executed by a background worker with progress tracking and scan history.
6. **Findings:** evidence-based findings with severity, evidence status, remediation, verification steps, references, triage status, and history; deduplication across assessments.
7. **Dashboard:** overview cards, recent activity, latest findings, severity distribution, posture trend, assessment history; all from real data with empty states.
8. **Reports:** basic PDF reports generated in the worker, stored privately, and downloaded through an authenticated, tenant-checked endpoint (Section 5.3).
9. **Design system and application shell:** tokens, reusable components, collapsible sidebar, top navigation, responsive layout, reduced-motion support, skeletons, empty and error states.
10. **Security controls and security tests:** SSRF protection, scope enforcement, tenant isolation, audit logging, rate limits, secure headers.
11. **Honest module states:** Infrastructure, AI Security Analyst, and Monitoring pages marked with their target phase.

### 4.2 Explicitly out of scope for Phase 1

| Item | Target |
|---|---|
| Infrastructure scanning (Nmap, Lynis, Trivy, Checkov) and Docker-isolated workers | Phase 2 |
| Passive OWASP ZAP, crawling, spidering | Phase 2 |
| CVE, NVD, CISA KEV, CVSS enrichment | Phase 2 |
| AI explanations, prioritization, executive summaries | Phase 3 |
| Multi-factor risk-scoring model | Phase 3 |
| Scheduled assessments, change detection, alerting, historical comparison | Phase 4 |
| Team invitations, subscriptions, usage billing, SSO, MFA | Phase 4 |
| Non-standard ports, wildcard or subdomain-wide verification, servers, cloud assets | Phase 2+ |
| Network-level egress firewalling for workers | Phase 2 |

---

## 5. Phase 1 implementation plan

### 5.1 Work packages and order

Each package ends with tests. No package is reported complete until its tests have run.

**Acceptance gates.** Every planned test is an implementation gate: a feature is not complete until its automated tests have been executed and passed. The gates named by the owner on 2026-12-03 (email outbox, PDF storage, tenant authorization, scanner security, scope enforcement, severity rules, audit retention) are listed with their test files in Section 5.8, Acceptance gates. A design document, a code review, or a manual check does not satisfy a gate.

| # | Work package | Depends on |
|---|---|---|
| WP0 | Local PostgreSQL and Redis verified (Section 3.1); development helper to start and stop them; bootstrap of the non-superuser application role; repository scaffolding; configuration; `.env.example`; `.gitignore`; lint, type, and test tooling; CI workflow | — |
| WP1 | Database models and Alembic migrations for all Phase 1 tables | WP0 |
| WP2 | Authentication, sessions, roles, audit logging | WP1 |
| WP3 | Organizations and members | WP2 |
| WP4 | Assets and ownership verification | WP3 |
| WP5 | Scanner package: egress guard, checks, rule catalog, redaction, posture formula, unit tests | WP0 (independent of the web app) |
| WP6 | Celery integration, assessment orchestration, scan history, progress, cancellation | WP4, WP5 |
| WP7 | Findings API, triage, history, components | WP6 |
| WP8 | Dashboard analytics endpoints | WP7 |
| WP9 | PDF reports | WP7 |
| WP10 | Design system, application shell, and all pages | WP2 onward (parallel with backend work) |
| WP11 | Security hardening, security test suite, supply-chain checks | All |
| WP12 | Documentation, runbook, acceptance run, completion report | All |

### 5.2 Frontend

**Reference screenshot analysis.** The screenshot received on 2026-12-03 shows a dark navy enterprise dashboard with one vivid orange accent. Its design language:

- *Layering.* The sidebar and top bar use the darkest surface (`#07111D`). The main content sits on a slightly lighter panel (`#1A202E`). Cards are darker than the panel (`#07111D`) and are separated by a one-pixel border (about `#1B2531` to `#212B37`). Nested items are darker still (`#040E1A`). Table header rows use the panel color.
- *Accent.* One orange (`#F95719`, effectively the documented `#FF5A1F`) is used for the primary button, active navigation text, icon glyphs, and the chart line. The active navigation item is an orange-tinted pill (`#430C07`) with orange text. Icon tiles are orange-tinted squares with orange glyphs. One "hero" stat card is solid orange with a white glyph on a light orange tile.
- *Typography.* Near-white headings, slate secondary text, large light-weight numerals, sentence-case labels.
- *Components.* Stat cards with an icon tile; a severity list with counts and a circular arrow button; list items with small status tags; a line chart with dots, dashed vertical guides, and a soft gradient fill; a table with a lighter header row, asset chips, severity badges, and status dropdown chips.
- *Shape and depth.* Generous card radius (about 16 px), smaller radii for buttons and badges, very soft shadows; borders carry the separation.

**Design tokens (proposed).** The documented palette is the starting point; values are tuned to the screenshot's layering. The card layering is the screenshot's (Q5 = A).

| Token | Value | Role |
|---|---|---|
| `bg-canvas` | `#071321` | App background, sidebar, top bar |
| `bg-panel` | `#111D2C` | Main content panel |
| `bg-card` | `#071321` | Cards on the panel (Q5 = A) |
| `bg-raised` | `#1B2738` | Hover, selected rows, table headers, inputs, menus |
| `border-subtle` | `#1F2A3A` | Card and row borders |
| `accent` | `#FF5A1F` | Primary actions, active navigation, chart line |
| `accent-tint` | `#430C07` | Active navigation pill and icon tiles |
| `text-primary` | `#E8EDF5` | Headings and values |
| `text-secondary` | `#94A3B8` | Labels and metadata |
| Severity | Critical `#EF4444`, High `#F97316`, Medium `#F59E0B`, Low `#60A5FA`, Info `#94A3B8` | Badges use the color at low opacity for the background and the full color for text |
| Status | Success `#22C55E`, Warning `#F59E0B`, Critical `#EF4444`, Info `#3B82F6` | Same badge treatment |

Severity badges never use a solid fill, so an orange "high" badge is not mistaken for an orange action. Typography is Inter throughout, with tighter tracking and semi-bold weights for headings. Motion is restrained, and orange glows are used sparingly.

**Layout mapping.** CyberShield keeps the design language and builds its own interface around the sections required by Document 2.

| Reference pattern | CyberShield use |
|---|---|
| Sidebar with logo, version, four grouped items, and a plan card | The nine flat items from Document 2, an original shield logo and wordmark, phase badges on later-phase items, collapse to an icon rail, and a user profile card at the bottom |
| Top bar with two action buttons, bell with count, and avatar | Breadcrumb and page title on the left; "Add asset" (ghost) and "New assessment" (primary) on the right; notification bell with unread count; profile menu |
| Greeting header with a stats pill and time-range dropdown | Page title with a one-line subtitle and a working time-range selector |
| 2×2 stat grid with one solid orange hero card | Four overview cards in a row (Total Assets, Total Assessments, Confirmed Findings, Critical Risks); the first is the orange hero; the others use tinted icon tiles |
| Severity list with counts and arrows | Risk distribution panel: one row per severity with a count and a proportional bar; each row filters the findings table |
| "Latest trending attacks" list with status tags | "Latest findings" list with severity and evidence-status tags; "See all" opens the findings catalog |
| Score chart with a letter grade | "Security posture (provisional)" line chart with the numeric score and a "Provisional" badge; no letter grade |
| "Latest risk insights" table | Findings table with the columns required by Document 2 and inline triage for permitted roles |
| (no equivalent) | Assessment history chart: assessments per week with status colors |

**Not copied from the reference:** its product name, logo, navigation labels, action labels, plan card, letter grade, and exact card arrangement.

**Confirmed interface commitments (owner, 2026-12-03).** The navy and orange theme, the screenshot-inspired card layering (Q5 = A), the dashboard layout required by Document 2, responsive behavior on desktop, laptop, tablet, and mobile, and subtle animations that respect reduced-motion preferences are retained for Phase 1.

**Screenshot handling.** The reference image is not committed to the repository. If you want it versioned, I will add it under `docs/reference/`.

**Design system.** Color, spacing, radius, shadow, and type tokens as CSS variables. Components: Button, IconButton, Card, StatCard (animated counter), Badge (severity, status, evidence), DataTable (sortable, sticky header, responsive), Pagination, Tabs, Modal, Drawer, Dropdown, Tooltip, Skeleton, EmptyState, ErrorState, Toast, Progress, form controls with field errors, Breadcrumb, Avatar, Sidebar, Topbar, and the three chart components.

**Routes.**

| Route | Purpose | Phase 1 behavior |
|---|---|---|
| `/login`, `/register` | Authentication | Functional |
| `/forgot-password`, `/reset-password`, `/verify-email` | Account recovery and verification | Functional if email is included (Section 7) |
| `/` | Overview dashboard | Cards, insights, charts, findings table |
| `/assets`, `/assets/new`, `/assets/[id]` | Asset management | List, create with attestation, detail with verification wizard, assessments, findings, detected technologies |
| `/scans`, `/scans/[id]` | Website Scans | History, start assessment, live progress, results |
| `/vulnerabilities`, `/vulnerabilities/[id]` | Findings catalog | Filterable findings with evidence, remediation, verification steps, triage; a clear notice that CVE intelligence arrives in Phase 2 |
| `/infrastructure` | — | Coming soon, Phase 2 |
| `/ai-analyst` | — | Coming soon, Phase 3 |
| `/reports`, `/reports/[id]` | Reports | List, generate, download |
| `/monitoring` | — | Coming soon, Phase 4 |
| `/settings` | Profile, security, organization, audit log | Functional |

**States and behavior.** Skeleton loading for every data view, inline error with retry, and a designed empty state with a real call to action. Scan progress polls the scan endpoint. Motion respects `prefers-reduced-motion`. The sidebar collapses on desktop and becomes a drawer on mobile; tables become horizontally scrollable with a sticky first column.

### 5.3 Backend

**Module layout** (modular monolith):

```
backend/app/
  core/          configuration, security, logging, errors, pagination, rate limiting
  db/            session, base, Alembic environment
  modules/       auth, organizations, assets, scans, findings, reports,
                 dashboard, notifications, audit
  scanner/       pure assessment engine (no database, no FastAPI imports)
    egress/      address policy, DNS resolution, SafeHttpClient
    checks/      tls, https, headers, cookies, dns, content, metadata
    rules/       finding catalog: id, severity, text, remediation, references
    runner.py    orchestration and budgets
  ai/            Phase 3 boundary only: an interface definition, no provider code
```

**Assessment request budget.** Per approved hostname: at most one landing-page GET over HTTPS, one GET over HTTP on port 80, one GET each for `/robots.txt` and `/.well-known/security.txt`, a fixed set of TLS handshakes (protocol and weak-cipher probes), and a fixed set of DNS queries. No POST, PUT, or DELETE. No crawling. Connect timeout 5 s, read timeout 10 s, response body cap 256 KB, redirect cap 5 per fetch chain. Total assessment limit 120 s for a single-host assessment, plus 60 s for each additional hostname in the approved scope (Section 5.3, Assessment scope).

**Phase 1 check catalog and severity rationale.** The catalog is data-driven: each rule carries its id, severity, texts, remediation, verification steps, references, and a rule version that is stored on every finding it produces.

*What severity means here.* Every Phase 1 finding is a **configuration observation**: a fact that was directly observed about the asset's public configuration. Severity describes how serious the observed configuration is if it is misused or exploited. It is **not proof of exploitability**: no exploitation was attempted, and the assessment does not establish that an attacker can take advantage of the observation on this particular asset. Severity also does not yet weigh the asset's business importance, exposure, or compensating controls; that is the Phase 3 risk model. The interface and the reports say this in plain language next to the severity legend.

*Severity levels.*

- **Critical:** the observed configuration is expected to break the security guarantee for normal use or to expose all users (for example, no HTTPS, or an invalid certificate).
- **High:** the observed configuration removes an important protection or enables a practical attack under common conditions.
- **Medium:** the observed configuration weakens a protection; misuse requires additional conditions or has limited impact.
- **Low:** a hardening gap with limited direct impact.
- **Info:** an observation or hygiene item with no direct security impact.

*Evidence status.* `evidence_confirmed` means the observation was captured directly and is a deviation from a recommended configuration. `informational` means an observation that is not a deviation in itself. `version_indicator` is not produced in Phase 1, because no version-to-vulnerability mapping exists yet.

*Rules.* Forty rules in six groups. Changes from the first draft are marked **new** or **revised**.

| Rule | Check | Severity | Rationale | References |
|---|---|---|---|---|
| TLS-001 | HTTPS not available on port 443 | Critical | Traffic is not encrypted and the server is not authenticated; browsers warn users. | OWASP Transport Layer Protection Cheat Sheet; Mozilla TLS Configuration Guide |
| TLS-002 | Certificate expired | Critical | Browsers block access with a full-page warning; users who click through lose server authentication. | RFC 5280; CA/Browser Forum Baseline Requirements |
| TLS-003 | Certificate hostname mismatch | Critical | Same effect as an expired certificate: the server cannot prove it is the intended host. | RFC 6125; RFC 5280 §4.2.1.6 |
| TLS-004 | Certificate chain is not trusted (self-signed or unknown root) **revised** | High | The connection is encrypted, but the server's identity is not vouched for by a trusted authority. | RFC 5280 §6.1; Mozilla TLS Configuration Guide |
| TLS-005 | Certificate chain is incomplete **new** | Medium | Some clients connect (desktop browsers with cached intermediates); others fail (mobile, API clients). An interoperability and availability risk. | RFC 8446 §4.4.2; Mozilla TLS Configuration Guide |
| TLS-006 | Certificate expires within 14 days | High | Imminent loss of service and of the trust signal; a sign that renewal is not automated. | CA/Browser Forum Baseline Requirements |
| TLS-007 | Certificate expires within 30 days | Medium | The renewal window is closing; no immediate impact. | CA/Browser Forum Baseline Requirements |
| TLS-008 | Weak certificate key or signature (RSA < 2048, EC < 256, SHA-1) | High | Key sizes and signatures below current minimums. | NIST SP 800-57 Part 1 Rev. 5; CA/Browser Forum Baseline Requirements |
| TLS-009 | TLS 1.0 accepted | High | Deprecated protocol with known weaknesses; prohibited by current standards. | RFC 8996 (BCP 195) |
| TLS-010 | TLS 1.1 accepted | Medium | Deprecated protocol; no practical attack of the same severity as TLS 1.0, but still prohibited. | RFC 8996 (BCP 195) |
| TLS-011 | Broken cipher suite accepted (RC4, DES, NULL, EXPORT, anonymous) **revised** | High | These suites provide no confidentiality, no authentication, or are broken. | RFC 7465; RFC 8996 |
| TLS-012 | 3DES cipher suite accepted **new** | Medium | Deprecated block cipher with a known birthday attack on long sessions. | NIST SP 800-131A Rev. 2 |
| TLS-013 | TLS 1.3 not offered | Low | Not a vulnerability; TLS 1.3 improves security and handshake speed. | RFC 8446; Mozilla TLS Configuration Guide |
| HTTP-001 | Port 80 serves content without redirecting to HTTPS | High | Visitors who type the domain without a scheme get a clear-text first request that can be intercepted. | OWASP Transport Layer Protection Cheat Sheet; RFC 6797 |
| HTTP-002 | Redirect chain downgrades from HTTPS to HTTP | High | A secure entry point ends in clear text. | OWASP Transport Layer Protection Cheat Sheet |
| HTTP-003 | HSTS header missing | Medium | Without HSTS the browser does not enforce HTTPS, so stripping attacks remain possible. | RFC 6797; OWASP HSTS Cheat Sheet |
| HTTP-004 | HSTS `max-age` shorter than 18 weeks (10886400 seconds) **revised** | Low | RFC 6797 sets no minimum: `max-age` is how long the browser keeps enforcing HTTPS after it receives the header, and zero removes the policy. A short value means the protection lapses sooner after the last visit. This is a hardening gap, not a vulnerability, and 18 weeks is a benchmark from the preload program, not an RFC requirement (see the note below). | RFC 6797 §6.1.1 and §8.1 (max-age semantics; no minimum); RFC 6797 §11.2 (non-normative deployment advice); hstspreload.org submission requirements (preload program, not the RFC) |
| HTTP-005 | Active mixed content on the landing page (script, iframe, stylesheet, object) **new** | High | An attacker who can modify the clear-text subresource can run code inside the secure page. | W3C Mixed Content; MDN Mixed Content |
| HTTP-006 | Passive mixed content on the landing page (image, video, audio) **new** | Medium | Clear-text subresources can be replaced or observed; no code execution. | W3C Mixed Content; MDN Mixed Content |
| HDR-001 | Content-Security-Policy missing | Medium | CSP is defense in depth against script injection; its absence does not mean injection is possible. | OWASP Content Security Policy Cheat Sheet |
| HDR-002 | Content-Security-Policy contains unsafe directives | Medium | `unsafe-inline`, `unsafe-eval`, `data:`, or wildcard script sources weaken the policy. Flagged only for script-governing directives. | OWASP Content Security Policy Cheat Sheet |
| HDR-003 | Content-Security-Policy is report-only **new** | Low | The policy is not enforced; it only collects reports. | W3C Content Security Policy Level 3 |
| HDR-004 | `X-Content-Type-Options` missing or not `nosniff` | Low | MIME sniffing can turn uploads into executable content in limited cases. | OWASP Secure Headers Project; MDN |
| HDR-005 | No clickjacking protection (`X-Frame-Options` or CSP `frame-ancestors`) | Medium | The page can be framed by another site; impact depends on what the page lets users do. | RFC 7034; OWASP Clickjacking Defense Cheat Sheet |
| HDR-006 | `Referrer-Policy` missing | Low | Full URLs, including paths and query strings, may be sent to other sites. | W3C Referrer Policy; MDN |
| HDR-007 | `Permissions-Policy` missing | Low | Browser features are not restricted; defense in depth. | MDN Permissions-Policy |
| HDR-008 | `Cross-Origin-Opener-Policy` missing | Info | Cross-origin window isolation is not enabled. | MDN COOP |
| HDR-009 | Server or technology version disclosed in headers | Low | Aids reconnaissance; not a vulnerability by itself. | OWASP Web Security Testing Guide, Information Gathering |
| CKI-001 | Cookie set without `Secure` **revised** | Info | The cookie is also sent over clear text when the site is reachable over HTTP. The impact depends on what the cookie holds, which Phase 1 does not verify. | RFC 6265 and its current draft revision; OWASP Session Management Cheat Sheet |
| CKI-002 | Cookie set without `HttpOnly` **revised** | Info | Script can read the cookie if injection occurs. Analytics and preference cookies are commonly readable by design, and Phase 1 does not verify the cookie's purpose. | OWASP Session Management Cheat Sheet |
| CKI-003 | Cookie set without `SameSite` **revised** | Info | Cross-site request forgery exposure; modern browsers default to `Lax`, and the exposure depends on what the cookie is used for. | OWASP Session Management Cheat Sheet |
| DNS-001 | No SPF record | Medium | Anyone can send mail that appears to come from the domain. | RFC 7208 |
| DNS-002 | SPF policy authorizes everyone (`+all`, `?all`) | Medium | The SPF record explicitly permits all senders. | RFC 7208 §5.1 |
| DNS-003 | SPF policy is soft fail (`~all`) **new** | Info | Common and not a misconfiguration; `-all` is stricter once all senders are known. | RFC 7208 §5.1 |
| DNS-004 | No DMARC record | Medium | Receivers have no policy for mail that fails SPF or DKIM. | RFC 7489 |
| DNS-005 | DMARC policy is `p=none` | Low | Monitoring only; no enforcement. | RFC 7489 §6.3 |
| DNS-006 | No CAA record | Info | Any public CA may issue for the domain; absence is not a vulnerability. | RFC 8659 |
| DNS-007 | DNSSEC not enabled | Info | DNS answers are not cryptographically validated; common and not a vulnerability. | RFC 4033 to RFC 4035 |
| CFG-001 | `/.well-known/security.txt` missing | Info | No published contact for vulnerability reports. | RFC 9116 |
| CFG-002 | Directory listing detected on the landing page | Medium | The server lists its files; exposure depends on what is present. | OWASP Web Security Testing Guide, Configuration Testing |

*HSTS `max-age` (HTTP-004): what the RFC says and what it does not.* (Owner correction, 2026-12-03.)

- *The RFC's behavior.* RFC 6797 defines `max-age` as the number of seconds, after the header is received, during which the browser regards the host as a Known HSTS Host (§6.1.1). The value is a time to live relative to reception (§8.1). A value of zero tells the browser to stop regarding the host as a Known HSTS Host. If later responses omit the header, the browser keeps the policy until `max-age` elapses (§8.6). **The RFC specifies no minimum non-zero value.**
- *Where 18 weeks comes from.* The figure 10886400 seconds (18 weeks) is a preload-list eligibility criterion, not an RFC requirement. The Chromium HSTS preload program required a `max-age` of 10886400 seconds for domains submitted from 29 February 2016 (preloaded after Chrome 50) until the requirement changed on 11 October 2017 (Chrome 63); since then a submission requires at least 31536000 seconds (one year) together with `includeSubDomains` and `preload`. The rule uses 18 weeks only as a benchmark for a durable policy and says so in the finding text.
- *What the rule does not claim.* It does not assess preload eligibility and does not recommend preloading: hstspreload.org states that the benefits of preloading are minimal compared with HSTS itself and that preloading is not recommended. It does not claim that a short `max-age` is exploitable. While the policy is cached the browser enforces HTTPS; a short value only means that the policy expires sooner after the last visit.
- *Why the severity stays Low.* A short `max-age` is a hardening gap with limited direct impact. A short value can also be a deliberate stage: the preload program's own deployment guidance is to raise `max-age` in stages (5 minutes, 1 week, 1 month). The remediation text recommends a longer value and mentions the staged ramp.
- *Sources checked on 2026-12-03.* RFC 6797, https://www.rfc-editor.org/rfc/rfc6797; HSTS Preload List Submission, https://hstspreload.org/.

*Cookie classification (conservative).* Phase 1 reads cookies only from the landing page and never authenticates, so it cannot establish what a cookie is for. **A cookie's name is never treated as proof that the cookie is a session cookie, and a name match never raises a severity.** CKI-001 to CKI-003 are raised with severity Info and evidence status `informational`, and each finding states "purpose not verified". Three cases:

1. *Known non-session names: no finding.* A narrow, versioned list of cookies whose purpose is documented by their vendor (for example Google Analytics `_ga`, `_gid`, `_gcl_*`; Microsoft Clarity `_clck`, `_clsk`; Hotjar `_hj*`; consent managers such as `cookieyes-*` and `OptanonConsent`). A cookie on this list produces no finding; the observation and the matched list entry are kept in the evidence. Being on the list means "no finding", not "proven harmless", so an entry is added only when the vendor's own documentation states the cookie's purpose.
2. *Session-like names: informational, flagged for review.* A cookie whose name matches the session-like list (`session`, `sid`, `token`, `auth`, `jwt`, `connect.sid`, `phpsessid`, `jsessionid`, `asp.net_sessionid`, and names containing `session`) is still only an indicator. The finding is informational and adds the note "a session-like name is a reason to review, not proof". The evidence records the cookie name, the attributes that were present and absent, and which list it matched.
3. *Every other name: informational.* A cookie on neither list is informational, without the review note.

Consequences: cookie checks cannot produce a medium, high, or critical finding in Phase 1 and do not affect the posture score. They are observations for the asset owner to confirm. A later phase that can inspect an authenticated session may add evidence-based classification; it must not reuse the name list as proof.

*Suppression and "not assessed" rules.*

1. If HTTPS is unavailable (TLS-001), the HTTPS-dependent checks (TLS-002 to TLS-013, HTTP-002 to HTTP-006, HDR-001 to HDR-009, CKI-001 to CKI-003) are recorded as not assessed and produce no findings, and HTTP-001 is suppressed because TLS-001 already states the root problem.
2. If the landing page could not be fetched (timeout, connection refused, out-of-scope redirect), the header, cookie, and content checks are not assessed.
3. `/.well-known/security.txt` is assessed only on a 200 or 404 response; other statuses are not assessed.
4. A check that cannot obtain its evidence never produces a finding and never assumes absence.

Technology metadata (server software, framework, CDN, generator hints) is stored as asset components and is informational. It never produces a vulnerability claim in Phase 1.

*References.* Sources are listed by name. Exact URLs are verified and stored in the rule catalog when it is written, and each rule links to its primary source in the interface and in reports.

**Provisional posture score (approved by Q4 = A).** Start at 100. Subtract 25 per critical finding (cap 50), 10 per high (cap 30), 4 per medium (cap 16), and 1 per low (cap 4). Informational findings and findings marked as false positives do not affect the score. The score is computed from the findings of one assessment; it is not a risk score. It is shown as "Provisional posture score" with the formula available in the interface and in reports.

**Assessment scope and cross-host redirects.** (Owner correction, 2026-12-03.)

- *One origin per asset.* An asset is one origin: a scheme, a hostname, and port 80 or 443. Verification is per hostname; there are no wildcards and no subdomain-wide grants.
- *Approved scope.* Every assessment has an approved scope, fixed when the assessment is created and stored with the scan: the assessed asset's hostname plus the hostnames of any additional assets that the requester listed explicitly in `POST /scans` (`additional_asset_ids`). The default is none. Each additional asset must belong to the caller's organization, be verified, not be deleted, and be of the same type; at most three additional assets are accepted. The scanner receives the approved hostnames as its allow-list and cannot add to it.
- *No automatic expansion.* Membership in the same organization is never a reason to follow a redirect. A redirect to a hostname that is not in the approved scope is not followed, even when that hostname is a verified asset of the same organization. It is recorded as an observation (hop number, target URL, status code, reason) and the fetch for that check ends; the checks that depend on that page are recorded as not assessed.
- *Redirects inside the scope.* Same-host redirects are followed, except a downgrade from HTTPS to HTTP, which is not followed and is reported as HTTP-002, and a redirect to a port other than 80 or 443. A cross-host redirect is followed only to a hostname in the approved scope. Every hop is re-validated by the egress guard, and the cap of five hops applies to each fetch chain.
- *Work done per hostname.* Each hostname in the approved scope receives the same fixed probe set (Assessment request budget, above). Findings are attributed to the asset whose hostname they were observed on. The scan records the primary asset, the approved scope with the asset each hostname came from, and the final URL per hostname.
- *Concurrency.* A hostname may appear in the approved scope of only one running assessment at a time.
- *Interface.* The "New assessment" dialog shows the approved scope and offers the organization's other verified assets as an explicit list that is empty by default. After an assessment, if a redirect to an out-of-scope hostname was observed, the assessment page says so and explains that the hostname must be added as an asset, verified, and included explicitly in a new assessment. A common case is a redirect from `example.com` to `www.example.com`: the two are separate assets, and `www.example.com` is followed only if it is verified and listed.
- *Tests.* (1) Same-host redirect → followed. (2) Cross-host redirect to a hostname outside the approved scope → not followed and recorded as an observation. (3) Cross-host redirect to a verified asset of the same organization that was **not** listed → not followed (the regression test for automatic expansion). (4) Cross-host redirect to a hostname that was explicitly listed → followed, and findings are attributed to that asset. (5) `additional_asset_ids` containing an asset of another organization → 404; an unverified asset → refused with a clear message; a deleted asset → refused; more than three → 422; a duplicate of the primary asset → 422. (6) The approved scope is stored with the scan and is identical to the allow-list the scanner receives. (7) A hostname already in the approved scope of a running assessment → refused. (8) The request budget per hostname is asserted.

**Worker behavior.** Celery queues `scans` and `reports`. Tasks are idempotent, retry only on transient network errors with backoff, and have soft and hard time limits. Concurrency is 1 to 2. Progress is written to `scan_jobs` rows and polled by the frontend. `acks_late` is on with a visibility timeout longer than the hard time limit, and `worker_cancel_long_running_tasks_on_connection_loss` is set explicitly (F8). Production Redis uses AOF (F7).

**Ownership verification: challenge lifecycle.** (Owner correction, 2026-12-03. Q3 = A.)

*Record name and file path (exact).*

- **DNS TXT method.** The challenge is published as a TXT record at the name `_cybershield-challenge.<hostname>`, where `<hostname>` is the asset's normalized hostname: for the asset `example.com` the name is `_cybershield-challenge.example.com`. The value is `cybershield-verification=<token>`. No other name is queried or accepted: not the apex, not `_cybershield.example.com`, not a wildcard.
- **HTTP file method.** The challenge is published at `https://<hostname>/.well-known/cybershield-verify.txt` with the body `cybershield-verification=<token>`. It is fetched over HTTPS on port 443 only, through the same guarded client as the assessments. A redirect is not followed, any status other than 200 fails, and the body is capped at 4 KB.

*Issue.*

- `POST /api/v1/assets/{id}/verify/challenge` with `{"method": "dns_txt" | "http_file"}`. It requires the `asset.verify` permission and an asset of the caller's organization that is not deleted.
- The token is 256 bits from a cryptographically secure random source (`secrets.token_urlsafe(32)`), rendered as 43 base64url characters. It is specific to one asset: the challenge row is bound to `organization_id` and `asset_id`, and no two challenges share a token.
- Only `SHA-256(token)` is stored. The raw token is returned once, in this response, and is never stored, logged, or returned again. Because only the hash is kept, a lost token cannot be recovered; the owner issues a new challenge.
- The challenge expires 24 hours after issuance (`VERIFICATION_CHALLENGE_TTL_HOURS`, default 24). At most one `pending` challenge exists per asset, enforced by a partial unique index. Issuing a new challenge sets the previous one to `superseded`, whichever method it used.
- The response contains the verification id, the method, the exact record name or file URL, the value to publish, the expiry, and instructions. The interface shows the same values with a copy button. Issuance shares the rate limit of 10 per hour per organization with verification attempts and is audited (`asset.verification_challenge_issued`).

*Publish (by the asset owner, outside the platform).* The owner creates the TXT record or the file with the exact name and value. The interface suggests a short TTL (for example 300 seconds) for the TXT record. If a DNS provider splits the value into several strings, the resolver joins them before comparison.

*Verify.*

- `POST /api/v1/assets/{id}/verify` with `{"verification_id": "<uuid>"}`. It requires `asset.verify`. The service loads the challenge by id, organization, and asset. A challenge that does not belong to the caller's organization or to this asset is not found.
- The challenge must have status `pending` and `expires_at` in the future. Otherwise the attempt fails with a clear reason: `expired`, `superseded`, `already used`, or `too many attempts`.
- The service hashes the candidate token from the record or the file and compares it with the stored hash in constant time. The record or file must contain the value exactly, after surrounding whitespace is stripped.
- A failed attempt does not consume the challenge, because a typo or slow DNS propagation can be corrected. Each failure increments the attempt count, and after 5 failures the challenge becomes `failed` and a new one must be issued.
- On success, one transaction does all of the following: sets the challenge to `verified` with `verified_at`; sets the asset to `verified` with the method, the timestamp, and a reference to the challenge; writes the audit entry `asset.verified`; and creates a notification. The single-use guarantee comes from the conditional update `WHERE id = :id AND organization_id = :org AND asset_id = :asset AND status = 'pending' AND expires_at > now()`: if it updates one row, the attempt succeeded; if it updates none, the attempt fails. Two concurrent attempts cannot both succeed.
- The evidence stored on the challenge is redacted: the record name or file URL, the resolver used, the number of TXT records seen or the response status, and whether a match was found. The token, the hash, and the other values in the record are not stored.
- Failure reasons are specific and safe: record not found at the name, record found but the value does not match, DNS lookup failed, file not found, unexpected redirect, connection refused, destination resolves to a denied address range, challenge expired, challenge already used, challenge superseded, too many attempts. Every attempt is audited (`asset.verification_attempted` with the outcome).

*Invalidation, replay prevention, and cleanup.*

- **Expiry.** A challenge is valid for 24 hours. Expiry is enforced whenever a challenge is read or an attempt is made, and the retention command marks any remaining `pending` challenges past their expiry as `expired`.
- **Single use.** A `verified` challenge is never accepted again. Its hash stays in the row for the audit trail but is unusable.
- **Binding.** A challenge is valid only for the organization, asset, and method it was issued for. A token issued for one asset cannot verify another asset in the same organization, and a token issued in one organization cannot verify anything in another.
- **Supersede.** Issuing a new challenge invalidates the previous one.
- **Cancel.** Changing an asset's hostname or scheme, or deleting the asset, sets its `pending` challenges to `cancelled`. Changing the target also resets the asset to `pending_verification`, so the old verification no longer authorizes assessments.
- **Cleanup on the owner's side.** After success the interface tells the owner that the TXT record or the file can be removed. The platform does not need it again: verification stays valid until the target changes or the asset is revoked (Section 2.5), and assessments do not re-read the record.
- **Retention.** Challenge rows contain only hashes and redacted evidence and follow the asset's retention (12 months by default).
- **Tests.** Hashing at rest (the raw token is absent from the database, the logs, and every response except the issue response); the exact record name and file path; a wrong token; an expired challenge; a reused challenge; a superseded challenge; a challenge for another asset in the same organization; a challenge for another organization; two concurrent attempts with the correct token, of which exactly one succeeds; the attempt cap; cleanup when the target changes or the asset is deleted; the rate limit; and the audit entries.

**Email verification, password reset, and the development outbox.**

- *Tokens.* A verification or reset token is 256 bits of random data, single use, and stored only as a SHA-256 hash with an expiry (verification 24 hours, reset 1 hour). Issuing a new token invalidates the previous one. The raw token appears only in the link.
- *Links.* Links are built from an explicit `APP_BASE_URL` setting, never from the request's Host header, so a forged Host cannot redirect a link to another site: `{APP_BASE_URL}/verify-email?token=...` and `{APP_BASE_URL}/reset-password?token=...`.
- *Mailer interface.* One interface with two implementations. `SmtpMailer` is the production implementation. `OutboxMailer` is for development and tests only.
- *Development outbox.* `OutboxMailer` sends nothing. It writes the complete message, including the link, to a file in `.dev-outbox/` at the project root: one file per message, mode `0600`, in a directory that is git-ignored and is never served by the API or the frontend. The console and the logs show only the path of the file, never the token or the link. The developer opens the newest file and follows the link. A helper command, `python -m app.cli outbox latest`, prints the newest link to the terminal and is available only when `APP_ENV` is not `production`.
- *Production guarantees.* (1) `MAIL_TRANSPORT=outbox` with `APP_ENV=production` is a startup error, and `SmtpMailer` is the only transport that can run in production. (2) No mailer logs the message body, the token, or the link at any log level. (3) A logging filter redacts query parameters named `token`, `code`, or `password`, and the `Authorization` and `Cookie` headers. (4) The verify and reset endpoints return the same response whether or not the account exists, so accounts cannot be enumerated. (5) The endpoints are rate limited. (6) The frontend reads the token from the URL, submits it once, removes it from the address bar with `history.replaceState`, and the pages send `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- *Unverified accounts.* A user can sign in and explore the product, but cannot start an assessment until the email is verified. This limits anonymous use of the scanner.
- *Tests.* A recording mailer captures messages in memory. Tests assert that the token in the link hashes to the stored value, that a token cannot be used twice, and that an expired token is rejected. No filesystem or network is involved.

**Role permission matrix.** (Owner correction, 2026-12-03.)

*Permissions are cumulative.* Each role includes every permission of the roles below it: `viewer` ⊂ `analyst` ⊂ `admin` ⊂ `owner`. A higher role never loses a permission that a lower role has, and Phase 1 has no per-resource exceptions (for example, there is no "only my own assets" rule).

| Action | Code | viewer | analyst | admin | owner |
|---|---|---|---|---|---|
| Read the organization and the member list | `organization.read`, `members.read` | Yes | Yes | Yes | Yes |
| Read assets, verification history, and detected components | `asset.read`, `verification.read`, `component.read` | Yes | Yes | Yes | Yes |
| Read assessments, findings, reports, and the dashboard | `scan.read`, `finding.read`, `report.read`, `dashboard.read` | Yes | Yes | Yes | Yes |
| Download a report | `report.download` | Yes | Yes | Yes | Yes |
| Manage own profile, password, sessions, and notifications | `profile.update`, `password.change`, `session.revoke`, `notification.update` | Yes | Yes | Yes | Yes |
| Create an asset (with the authorization attestation) | `asset.create` | No | Yes | Yes | Yes |
| Issue a verification challenge and attempt verification | `asset.verify` | No | Yes | Yes | Yes |
| Start an assessment | `scan.create` | No | Yes | Yes | Yes |
| Cancel an assessment | `scan.cancel` | No | Yes | Yes | Yes |
| Triage a finding (status and note) | `finding.triage` | No | Yes | Yes | Yes |
| Generate a report | `report.create` | No | Yes | Yes | Yes |
| Update an asset (name, type, notes, or target; a target change resets verification) | `asset.update` | No | No | Yes | Yes |
| Delete an asset (soft delete) | `asset.delete` | No | No | Yes | Yes |
| Read audit logs | `audit.read` | No | No | Yes | Yes |
| Add or remove members and set non-owner roles (operator command only; no API route) | `members.manage` | No | No | Yes | Yes |
| Grant, change, or remove the `owner` role (operator command only) | `members.manage_owner` | No | No | No | Yes |
| Update the organization (name, slug) | `organization.update` | No | No | No | Yes |
| Delete the organization | `organization.delete` | No | No | No | Yes |

*Rules that apply to every row.*

- **Default deny.** An action that is not in the matrix is denied for every role.
- **Tenant first.** Every action applies only inside the caller's organization. A request for another organization's resource returns 404 for every role, including `owner`.
- **Personal actions.** Profile, password, sessions, and notifications are per user and are not role-gated; every authenticated user has them.
- **Email verification.** A user whose email is not verified keeps the read permissions of the role but cannot start an assessment: `scan.create` additionally requires a verified email.
- **Role changes.** No API route changes membership or roles in Phase 1. `members.manage` and `members.manage_owner` exist only in the operator command (Role assignment, below).
- **Organization deletion** requires the `owner` role, the current password, and the typed organization slug.

*One matrix for the API and for the tests.*

- The matrix is data in one module, `app/core/permissions.py`: an `Action` enumeration, a `Role` enumeration with an order, a map from each action to its minimum role, and `allows(role, action)`. No endpoint contains its own role check.
- Every route declares exactly one required action through a dependency, `require(action)`, except the public routes (health, login, registration, password reset, email verification), which are listed explicitly in the same module.
- The parametrized test is generated from the same map: for every route and every role it computes the expected outcome from the matrix (allowed → success; not allowed → 403) and asserts it. A second test asserts the cumulative property (each role's action set contains the set of the role below it). A third test walks the route table and fails if any route that is not public has no declared action. A fourth test asserts that each route's OpenAPI description states its minimum role, so the documentation cannot drift.
- The frontend reads the caller's permissions from `GET /auth/me` and hides controls the role cannot use. This is presentation only; the API is the enforcement point.

**Role assignment and testing in Phase 1.**

- *Roles.* `owner`, `admin`, `analyst`, `viewer`, with the cumulative permissions in the matrix above. `allows(role, action)` is the only place a permission is decided.
- *Assignment through the product.* The user who registers creates the organization and becomes its `owner`. In Phase 1 this is the only self-service path, so an organization created through the product has exactly one member.
- *Assignment by an operator.* Because invitations are deferred, a server command lets an operator add an existing user to an organization and set or change a role: `python -m app.cli members add <email> --org <slug> --role <role>`, `members set-role`, `members remove`. It is the only way to create a second member in Phase 1, and its authorization requirements are fixed as follows.
- *Authorization, layer 1: surface.* The command is a local process on the server. It is not mounted on any HTTP route, has no network listener, and is not reachable through the API, the frontend, or the worker. No route under `/api/v1` adds a member, changes a role, or removes a member in Phase 1; the API offers only the read-only Members list. The Phase 4 invitation flow will be an authenticated, role-checked, CSRF-protected, rate-limited endpoint that calls the same service function and the same checks.
- *Authorization, layer 2: operator identity.* The command requires the operator to authenticate as an existing user. It prompts for the operator's email and password, verifies the password with Argon2id through the same code path as login, and counts failures against the same lockout policy. It refuses to run without an authenticated operator; shell access alone is not accepted as authorization.
- *Authorization, layer 3: permission in the target organization.* The service loads the operator's membership in the organization named by `--org` and requires `allows(operator_role, "members.manage")`, which is true for `owner` and `admin` only. An operator who is not a member of that organization, or whose role is `analyst` or `viewer`, is refused.
- *Role and membership constraints.* The role must be exactly one of `owner`, `admin`, `analyst`, `viewer`; any other value is rejected before any database write, and the column also has a CHECK constraint. Only an `owner` may grant the `owner` role, change an `owner`'s role, or remove an `owner`; an `admin` is refused, because these actions require `members.manage_owner` in the matrix above. The organization must exist, the target user must exist (email matched case-insensitively), and the target's membership must be in the expected state: `add` requires that the user is not already a member, and `set-role` and `remove` require that the user is a member. An organization always keeps at least one `owner`: removing or demoting the last owner is refused. Every check and the write happen in one database transaction.
- *Audit record.* Every successful add, role change, and removal writes one `audit_logs` row in the same transaction as the change, so a change cannot be committed without its record. The row contains the action (`member.added`, `member.role_changed`, `member.removed`), the operator's user id and role, the target user id, the organization id, the previous role and the new role, the timestamp, and the source `cli`. A refused attempt writes a `member.change_denied` row with the reason. The table's append-only trigger prevents later modification.
- *Confirmation and output.* Before writing, the command prints the operator, the organization, the target user, and the previous and new role, and asks for confirmation. After the write it prints the audit entry id. It never prints a password or a password hash.
- *Limitation, stated plainly.* This governs the supported path. A person who holds the operating-system account and the database credentials can still change membership by other means. That is why production database access is restricted to the service account, and why the audit table is append-only and reviewable by owners and admins.
- *What the interface shows.* Settings → Members lists the members and their roles, read-only, with one sentence: "Team invitations and role management arrive in Phase 4. Roles are currently assigned by an administrator from the server." There are no disabled controls and no role selector.
- *Testing.* (1) The parametrized test generated from the matrix checks every endpoint against every role and asserts the expected status. (2) Fixtures create users with each role directly in the database and run the full asset, assessment, findings, and report flows for each. (3) The operator service is tested for: refusal without a valid operator login; refusal for an operator who is not a member of the target organization or lacks `members.manage`; rejection of an invalid role value; an `admin` being unable to grant, change, or remove an `owner`; refusal to remove or demote the last owner; `add` on an existing member and `set-role` or `remove` on a non-member; and exactly one audit row per change, written in the same transaction. (4) A route-inventory test asserts that no API route adds a member, changes a role, or removes a member. (5) Cross-tenant tests run for every role.
- *Not in Phase 1.* Invitation emails, accept-invite links, and role changes from the interface.

**Report storage, download authorization, and retention.**

- *Storage interface.* `ReportStorage` with `put`, `get`, `delete`, and `exists`. The application depends on the interface, not on a filesystem or a cloud SDK.
- *Development.* `LocalReportStorage` writes to `REPORT_STORAGE_DIR` (default `./var/reports`), outside any web root. Keys are `{organization_id}/{report_id}.pdf`, built from UUIDs only and never from user input. Files are written to a temporary name and renamed, with mode `0600` in a `0700` directory.
- *Production.* The same implementation on a private Docker volume mounted read-write into the worker and read-only into the API container. There are no public URLs and no static file serving, and no object-storage credentials are needed in Phase 1. An S3-compatible implementation can be added behind the same interface later without an API change.
- *Generation.* The worker builds the PDF in memory with a size cap (10 MB), computes its SHA-256, stores it, and updates the `reports` row with status, size, checksum, and storage key. The API never generates a PDF synchronously.
- *Tenant authorization.* `reports.organization_id` is required. List, detail, and download queries filter by the caller's organization and return 404 for another organization's report. The storage key is taken from the row, never from the request, so a guessed identifier cannot reach a file.
- *Download.* `GET /api/v1/reports/{id}/download` requires a session and the `viewer` role or higher, checks the tenant, streams the file with `Content-Type: application/pdf`, `Content-Disposition: attachment`, `Cache-Control: private, no-store`, and `X-Content-Type-Options: nosniff`, and writes an audit entry `report.downloaded`.
- *Retention.* Reports follow the retention of the scan and asset they belong to (default 12 months, configurable). Deleting an asset or an organization deletes the rows and the stored files. A scheduled expiry job is Phase 4; until then, retention is enforced on deletion and by the retention command (Organization deletion and audit retention, below). If a file is missing, the report is marked `missing` and the API returns a clear error.
- *Backups.* The production volume is part of the backup routine, alongside the database, and both are restored together (runbook).
- *Limits.* Report generation is rate limited per organization (20 per hour).

**Organization deletion, audit retention, and the append-only log.** (Owner correction, 2026-12-03.)

*The conflict, stated.* The audit log is append-only, the retention policy keeps audit records for 24 months, and deleting an organization deletes its data. These three rules conflict if deletion cascades into the audit table. The resolution is that **deleting an organization never deletes audit records**. Audit records are removed only by the retention purge, after their retention period.

*How the audit table is built so that this works.*

- `audit_logs.organization_id`, `audit_logs.actor_user_id`, and `audit_logs.resource_id` are plain UUID columns with **no cascading foreign key**. A row keeps the identifiers it was written with.
- The row also stores snapshots that stay meaningful after deletion: the organization slug at the time of the event, the actor's role at the time, the action, the resource type, the IP address, the user agent, and redacted metadata.
- **Append-only enforcement.** A `BEFORE UPDATE OR DELETE` row trigger and a `BEFORE TRUNCATE` statement trigger on `audit_logs` refuse every change. `UPDATE` and `TRUNCATE` are always refused. `DELETE` is refused unless the current database role is `audit_purger` **and** the row is older than the retention cutoff, which the trigger computes from the `retention_policy` table as `now() - audit_months`. No session variable is used for authorization, because any session can set a custom variable (F11).
- **Who is authorized to purge.** Three database roles are involved. The application role has `SELECT` and `INSERT` on `audit_logs` and nothing else, and is not a member of any other role. The purge identity `audit_purger` is a `NOLOGIN` role that owns one `SECURITY DEFINER` function, `audit_retention_purge(batch_limit)`. The retention role `audit_retention` is the only role with `EXECUTE` on that function, and `EXECUTE` is revoked from `PUBLIC`. The retention command connects with the retention role's own credentials, which the application never receives.
- **What the purge function does.** It reads `audit_months` from `retention_policy`, computes the cutoff, deletes rows older than the cutoff in one batch, and inserts one `audit.retention_purge` row with the cutoff, the retention period, and the number of rows removed, in the same transaction. The cutoff is not a parameter, so no caller can widen it. The function runs with a fixed `search_path`.
- **Why the application role cannot activate the purge.** It has no `UPDATE`, `DELETE`, or `TRUNCATE` privilege on `audit_logs`, no `EXECUTE` on the purge function, and no membership in `audit_purger` or `audit_retention`, so `SET ROLE` and `SET SESSION AUTHORIZATION` are refused. It cannot disable the triggers or change `retention_policy`, because it does not own them. Even if `DELETE` or `TRUNCATE` were granted by mistake, the triggers still refuse, because the application role is not `audit_purger`.
- **What the triggers cannot stop.** The table owner, the migration role, and a database superuser can drop the triggers or assume the purge identity. They are the only identities that can bypass the audit log, so their credentials are used only for migrations and are never available to the application or the retention command. The application role and the retention role cannot bypass it.

*Deleting an organization* (`DELETE /api/v1/organizations/current`, `owner` only).

1. The owner re-enters the current password and types the organization slug.
2. One transaction revokes every session of every member, marks running assessments as `cancelled`, sets `organizations.deletion_requested_at`, and writes the audit entry `organization.deletion_requested`. From that moment the organization and all of its data are invisible to the API, and no member can use it.
3. A purge task (idempotent, batched, resumable; implemented as the operator command `python -m app.cli organizations purge`, for which no schedule is set yet) deletes, in foreign-key order: report files, reports, findings and finding events, scan jobs, scan scope rows, scans, asset components, asset verifications, assets, notifications, memberships, and finally the organization row. It then writes `organization.purged` with the counts. **It does not touch `audit_logs`.**
4. The audit records of the deleted organization stay in the database until `created_at + 24 months`. They are no longer visible in the product, because there is no organization to view them in. An operator can still read them for an incident investigation.
5. The confirmation dialog says this in plain language before the owner confirms: what is deleted now, that audit records are kept for 24 months and then deleted, that they are not visible in the product after deletion, and that existing backups are not rewritten and age out under the backup rotation in the runbook.

*Deleting an asset* is a soft delete. The asset disappears from the product, its pending challenges are cancelled, and its audit records stay under the same retention rule.

*Retention purge.* `python -m app.cli retention run` connects as the retention role and calls `audit_retention_purge` in batches of 10,000, so each batch commits its own `audit.retention_purge` row. The audit period is stored in `retention_policy` and is set by migration from `AUDIT_RETENTION_MONTHS` (default 24). The same command, run as the application role, removes scans, evidence, and report files older than `SCAN_RETENTION_MONTHS` (default 12) and marks expired verification challenges. The runbook documents a daily cron for the command in Phase 1; a scheduled job is Phase 4. Nothing else in the system deletes audit rows.

*Tests.* As the application role: `UPDATE`, `DELETE`, and `TRUNCATE` are rejected; setting the superseded session variable changes nothing; calling the purge function is rejected; `SET ROLE` and `SET SESSION AUTHORIZATION` to the purge or retention role are rejected; disabling the triggers and changing `retention_policy` are rejected; and with `DELETE` and `TRUNCATE` granted by mistake the triggers still reject, for a row inside and a row outside the retention period. As the retention role: the purge removes only rows older than the policy cutoff, leaves the others, and writes its `audit.retention_purge` row in the same transaction, so a rolled-back purge removes nothing and records nothing. As the purge identity: a row inside the retention period is still refused. Deleting an organization removes its assets, scans, findings, reports, files, verifications, and memberships and leaves every audit row in place; after deletion the audit rows are still present and still blocked from `UPDATE` and `DELETE`; the API returns 404 for every resource of the deleted organization; a non-owner cannot delete the organization; a wrong password or slug is refused.

### 5.4 Database

All tenant tables include `organization_id`, timestamps, and indexes on the columns used for filtering.

| Table | Purpose and key constraints |
|---|---|
| `users` | Email unique case-insensitively through a unique index on `lower(email)`; Argon2id hash; status; lockout fields; email verification timestamp |
| `sessions` | SHA-256 hash of the session token, user, expiry, revocation, IP, user agent |
| `email_tokens` | Purpose (verify or reset), SHA-256 hash of the token, single use, expiry, used-at timestamp; the raw token is never stored |
| `organizations` | Name, slug, `deletion_requested_at` (set when the owner requests deletion; every tenant query excludes such organizations) |
| `organization_members` | Unique `(organization_id, user_id)`, role (`owner`, `admin`, `analyst`, `viewer`) |
| `assets` | Organization, type, normalized host, scheme, verification status and method, attestation record, soft delete; unique normalized host per organization among active assets |
| `asset_verifications` | Organization, asset, method (`dns_txt`, `http_file`), status (`pending`, `verified`, `failed`, `expired`, `superseded`, `cancelled`), SHA-256 hash of the challenge token (the raw token is never stored), issued, expiry, and verified timestamps, attempt count, redacted evidence, failure reason; composite foreign key to the asset's organization; a partial unique index allows at most one `pending` row per asset |
| `scans` | Organization, asset, requester, status, configuration, summary, observations, start and end times, error |
| `scan_jobs` | One row per check group with status, attempt, duration, error |
| `scan_scope` | The approved scope of an assessment: scan, organization, asset, role (`primary` or `additional`), and the hostname as it was when the assessment started; composite foreign keys to `scans(id, organization_id)` and `assets(id, organization_id)` make it impossible to include another organization's asset; unique `(scan_id, asset_id)`; the scanner's allow-list is read from this table and from nowhere else |
| `findings` | Organization, scan, asset, rule id, severity, evidence status, triage status, evidence (JSON), remediation, verification steps, references, fingerprint, first and last seen |
| `finding_events` | Triage and status history with actor and note |
| `asset_components` | Detected technology metadata with detection source and evidence |
| `reports` | Organization, scan or asset, type, status, storage key, size, SHA-256, generator, retention timestamp |
| `notifications` | User, type, payload, read state |
| `audit_logs` | Append-only (triggers refuse `UPDATE`, `TRUNCATE`, and every `DELETE` unless the current role is `audit_purger` and the row is older than the retention cutoff); organization id and slug snapshot, actor user id and role, action, resource type and id, IP, user agent, redacted metadata, created at; no cascading foreign keys, so records survive asset and organization deletion |
| `retention_policy` | The retention periods (for example `audit_months` 24); readable by the application role and the purge identity, writable only by the migration role |

Cross-tenant references are prevented with composite foreign keys such as `(scan_id, organization_id)` referencing `scans(id, organization_id)`. The `vulnerabilities` and `remediations` tables are created in Phases 2 and 3, not now.

**Database constraints from the feasibility test (Section 3.1).** The schema uses core PostgreSQL features only (F3): no `citext`, `pgcrypto`, or `pg_trgm`. The application connects as a non-superuser role in development and in production, so row-level security is effective (F4). Alembic reads the database URL from application settings in `env.py`, never from `alembic.ini` (F2).

### 5.5 API

All routes are under `/api/v1`. Permissions are cumulative and are defined once in the role permission matrix (Section 5.3): `viewer` reads and downloads; `analyst` also creates assets, verifies ownership, starts and cancels assessments, triages findings, and generates reports; `admin` also updates and deletes assets and reads audit logs; `owner` also updates and deletes the organization. Every route declares its required action, and the tests are generated from the same matrix.

| Area | Endpoints |
|---|---|
| Auth | `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `PATCH /auth/me`, `POST /auth/change-password`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}`; plus `verify-email`, `resend-verification`, `forgot-password`, `reset-password` if email is included |
| Organizations | `GET /organizations/current`, `PATCH /organizations/current`, `DELETE /organizations/current` (owner only, with password and slug confirmation), `GET /organizations/current/members` |
| Assets | `GET /assets`, `POST /assets`, `GET /assets/{id}`, `PATCH /assets/{id}`, `DELETE /assets/{id}`, `POST /assets/{id}/verify/challenge`, `POST /assets/{id}/verify`, `GET /assets/{id}/verifications`, `GET /assets/{id}/scans`, `GET /assets/{id}/components` |
| Scans | `POST /scans` (body: `asset_id` and optional `additional_asset_ids`, at most three), `GET /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `GET /scans/{id}/findings` |
| Findings | `GET /findings`, `GET /findings/{id}`, `PATCH /findings/{id}`, `GET /findings/{id}/events` |
| Reports | `POST /reports`, `GET /reports`, `GET /reports/{id}`, `GET /reports/{id}/download` |
| Dashboard | `GET /dashboard/summary`, `GET /dashboard/trends`, `GET /dashboard/severity-distribution` |
| Notifications | `GET /notifications`, `POST /notifications/{id}/read`, `POST /notifications/read-all` |
| Audit | `GET /audit-logs` |
| Health | `GET /health/live`, `GET /health/ready` |

Deferred and documented: `/ai/analyze` (Phase 3), infrastructure routes (Phase 2), monitoring routes (Phase 4), CVE intelligence routes (Phase 2), invitations (Phase 4). No route adds a member, changes a role, or removes a member in Phase 1. These changes are made only with the local operator command, which requires an authenticated operator with `members.manage` in the target organization and audits every change (Section 5.3).

### 5.6 Dependencies

**Backend runtime:** FastAPI, Uvicorn, SQLAlchemy, Alembic, psycopg, Pydantic, pydantic-settings, argon2-cffi, httpx, cryptography, dnspython, ReportLab, `celery[redis]` (which brings redis-py and `packaging`, F1), email-validator. Each is required by a feature named in the brief.

**Backend development and test only:** pytest, pytest-cov, respx (HTTP mocking for scanner tests), ruff, mypy, pip-audit, and pgserver and redislite (local servers for development and tests; never imported by the application or the production images, F5).

**Frontend runtime:** Next.js, React, TypeScript, Tailwind CSS, Recharts, lucide-react, `@fontsource/inter`.

**Frontend development:** ESLint, Vitest, Testing Library, Playwright (optional end-to-end smoke).

**Infrastructure:** Development runs PostgreSQL 16.2 through pgserver and Redis 6.2.14 through the redislite binary (Section 3.1). Continuous integration uses `postgres:16` and `redis:7` service containers. Production uses the official `postgres:16` and `redis:7` images with AOF, through Docker Compose.

No AI SDK, no vulnerability-feed client, and no paid service is added in Phase 1.

### 5.7 Security considerations

**Threat model summary for Phase 1.**

- *Valuable assets:* credentials and session tokens; tenant data (assets, findings, evidence, reports); the platform's ability to make outbound requests.
- *Trust boundaries:* browser to application; application to database and Redis; worker to the public internet; and untrusted, attacker-controlled target data (headers, HTML, certificate fields, DNS text) flowing into the database, the UI, and PDFs.
- *Controls:* server-side validation on every input; tenant-scoped data access; guarded egress; redacted, text-only evidence; secure headers and CSRF protection on the application; append-only audit log; rate limits.

**Specific controls.**

1. **Egress guard.** Denied ranges include loopback, private, link-local, carrier-grade NAT, multicast, broadcast, reserved, IPv6 unique-local and link-local, IPv4-mapped and NAT64 addresses, and known cloud metadata endpoints. Connections are pinned to validated IPs. Redirects are re-validated per hop; a scheme downgrade is never followed; a cross-host redirect is followed only to a hostname in the assessment's approved scope (Section 5.3, Assessment scope).
2. **Scope enforcement.** An assessment cannot start unless the asset is verified. The target is normalized; changing it resets verification and requires a new one. The scanner's allow-list is the assessment's approved scope: the asset's own hostname plus any additional assets the requester listed explicitly. It never grows during the assessment.
3. **Tenant isolation.** Organization-scoped queries, composite foreign keys, and cross-tenant tests. Row-level security is defense in depth: every tenant table has it enabled with a `tenant_isolation` policy, `audit_logs` has its own three policies, and the application connects as a non-superuser role that does not own the tables and cannot bypass row-level security, so the policies apply to it (F4). The tables are owned by the migration role, which bypasses the policies as their owner, so the migrations must never run as the application role. `FORCE ROW LEVEL SECURITY`, which would apply the policies to the owner as well, is not used.
4. **Authentication.** Argon2id, password policy, lockout, rate limiting, session rotation on login, revocation on logout and password change, hashed session tokens at rest, CSRF token on state-changing requests. Verification and reset tokens are single use, stored hashed, never logged, and their endpoints do not reveal whether an account exists. Ownership challenges are single use, expire after 24 hours, are stored only as a hash, and are bound to one organization and one asset (Section 5.3).
5. **Input and output safety.** Strict Pydantic schemas, no mass assignment, evidence rendered as text, no `dangerouslySetInnerHTML`, bounded evidence size.
6. **Secrets.** Environment variables only, `.env.example` committed and `.env` ignored, no secrets in logs or error responses, startup validation that refuses to run with insecure production settings.
7. **Audit.** Registration, login, logout, failed login, password change, asset create and delete, verification challenge issuance and attempts, assessment start and cancel, report generation and download, role changes, organization update and deletion, and retention purges. Audit records are append-only: only the dedicated purge identity can delete, and only rows older than the retention period. They survive asset and organization deletion for that period (Section 5.3).
8. **Worker.** Non-root user, hard timeouts, request budget, no application secrets beyond database and Redis access.
9. **Application hardening.** Security headers, locked-down CORS, request-size limits, and a production startup check that rejects test-only settings, including the development mail outbox.
10. **Report files.** Private storage outside any web root, tenant-checked download through the API, no public links, and deletion together with the owning asset or organization.

### 5.8 Testing plan

Only tests that are actually executed will be reported.

| Layer | What is tested | Approach |
|---|---|---|
| Scanner unit tests | Every check against recorded fixtures; rule catalog completeness; redaction; posture formula | pytest, respx |
| Egress security | Address corpus (private, loopback, link-local, CGNAT, multicast, reserved, ULA, IPv4-mapped, NAT64, metadata); redirect chains (cross-host inside and outside the approved scope, downgrade, loops, over the cap); DNS-rebinding simulation; non-HTTP schemes; userinfo and port tricks; oversized and slow responses | pytest |
| API tests | Every endpoint: success, validation errors, authentication required, pagination, rate limits | pytest with the ASGI app |
| Permissions | Every route against every role, generated from the same matrix the API enforces; the cumulative property; every non-public route declares an action; OpenAPI states the minimum role | parametrized pytest |
| Tenant isolation | For every organization-scoped endpoint, a user from organization B receives 404 for organization A resources | parametrized pytest |
| Authentication security | Session rotation, logout revocation, CSRF rejection, password policy, lockout, token hashing at rest | pytest |
| Ownership verification | Challenge issuance, hashing at rest, the exact record name and file path, expiry, single use, the attempt cap, supersede and cancel, binding to one organization and asset, replay attempts, cleanup | pytest with a fake resolver and a local fixture server |
| Database | Migrations up and down on an empty database; constraints; unique indexes; composite foreign keys; audit append-only behavior; row-level security with a non-superuser role | pytest against real PostgreSQL |
| Audit and retention | The append-only trigger; purge limited to rows older than the declared cutoff; the purge writes its own record; organization deletion removes tenant data and report files and keeps every audit row | pytest against real PostgreSQL |
| Worker | Idempotency, timeouts, retries, cancellation, failure paths, reconnection after a broker restart | pytest against real Redis |
| PDF | Required sections present; no markup injection from evidence; size limits | pytest with text extraction |
| Email and outbox | Token hashing, single use, expiry, no account enumeration, redaction of tokens in logs, production refuses the outbox | pytest with a recording mailer |
| Report storage | Tenant-checked download, 404 for another organization's report, no path traversal through the key, deletion with the asset | pytest with a temporary storage directory |
| Rule catalog | Every rule has a positive test (evidence present produces the finding) and a negative test (evidence absent or ambiguous produces none); severity, texts, and references are present | pytest |
| Frontend | Type check, lint, production build; component tests for design-system primitives and empty, loading, and error states | `tsc`, ESLint, `next build`, Vitest |
| End-to-end smoke (optional) | Register, log in, create asset, verify, assess, view findings, download report | Playwright against a local fixture target |
| Supply chain | Known-vulnerability audit of Python and npm dependencies | pip-audit, npm audit |
| Manual acceptance | The full flow against a domain the owner controls | Manual |

**Acceptance gates (owner confirmation, 2026-12-03).** Every planned test in this section is an implementation gate. A feature is reported complete only when its automated tests have been executed and every one passed. If a gate has not run, or has any failing test, the feature is reported as incomplete in the completion report, with the failing test names. A design document, a code review, or a manual check does not satisfy a gate.

| Area | Gate tests | Acceptance criterion |
|---|---|---|
| Email outbox and token safety | `backend/tests/auth/test_email_outbox.py`: token hashing at rest, single use, expiry, no account enumeration, log redaction, production refuses the outbox | 10 |
| PDF report storage | `backend/tests/reports/test_report_storage.py`: private storage with `0600` files, key built from UUIDs only, no path traversal, deletion with the asset | 5, 11 |
| Tenant authorization | The cross-tenant suite for every organization-scoped endpoint; report download returns 404 for another organization; the permission tests generated from the role matrix | 8, 9, 11 |
| Scanner security | `backend/tests/scanner/test_dns_resolution.py`, `test_ip_pinning.py`, `test_tls_hostname.py`, `test_response_limits.py`, and the egress address corpus | 8 |
| Scope enforcement | `backend/tests/scanner/test_redirects.py` and `test_scope_enforcement.py`, including the regression test for a verified asset that was not listed | 8, 13 |
| Severity rules and evidence wording | `backend/tests/scanner/test_rule_catalog.py`: a positive and a negative case per rule; severity, rationale, references, and rule version present; informational findings and version indicators never presented as proof of exploitability | 3 |
| Audit retention and the append-only log | `backend/tests/audit/test_audit_retention.py`: the application role cannot update, delete, truncate, call the purge, assume the purge or retention role, disable the triggers, or change the policy; the purge removes only rows older than the policy cutoff and writes its own record in the same transaction; organization deletion keeps audit rows | 14 |
| Ownership verification | `backend/tests/verification/test_challenge_lifecycle.py`: exact record name and file path, hashing at rest, expiry, single use, binding to one organization and asset, replay attempts, cleanup | 2 |

The completion report lists every gate with the test names that were executed and their real results (Section 5.9, criterion 15).

**Scanner end-to-end tests and the loopback rule.** The production egress policy must reject loopback, so local fixture targets need a test-only policy that exists solely in the test package. A startup assertion guarantees that test-only settings cannot be enabled in production. The production policy has no switch to allow private ranges. A local fixture server (HTTP and HTTPS) with configurable behavior (redirects, slow responses, large bodies, headers, TLS versions, generated certificates) is started per test. Unit tests use a fake resolver and never touch the network. An opt-in integration test may use public DNS; it is not part of continuous integration.

**Scanner validation suite.** (Owner request, 2026-12-03.)

*DNS resolution*

- The resolver returns every A and AAAA record. The guard classifies all of them and rejects the target if any address is denied (fail closed).
- Tests: public addresses only → allowed; public plus private → denied; IPv6 unique-local only → denied; empty answer or NXDOMAIN → clear error; resolver timeout → clear error and no partial assessment; CNAME chain ending at a private address → denied; several A records with one loopback → denied.
- The addresses used for the connection are exactly the validated set.

*IP pinning (DNS rebinding)*

- The client connects to the validated IP address, not to the hostname. TLS SNI and the Host header carry the original hostname.
- Test: a fake resolver returns a public address for the validation lookup and a loopback address for every later lookup; a local server counts connections; the test asserts that the connection went to the validated address and that the local server received nothing.
- Test: the socket peer address equals the validated address, checked through a transport hook.

*TLS hostname validation*

- The validated connection verifies the chain and the hostname against the asset hostname, with SNI.
- Tests with generated certificates and an injected trust store: valid certificate → success; certificate for another name → mismatch; expired → error; self-signed or unknown CA → error; IP-only SAN → mismatch for a hostname target; a wildcard matches one label only; the server observes the expected SNI value.
- The protocol and cipher probes use a separate context with verification disabled, and never reuse the validated session.

*Redirect restrictions*

- Every hop is re-validated for scheme, host, port, and resolved addresses.
- Tests: same-host redirect → followed; cross-host redirect to a hostname outside the approved scope → not followed and recorded as an observation; cross-host redirect to a verified asset of the same organization that was not listed in the approved scope → not followed; cross-host redirect to a hostname that was explicitly listed → followed; HTTPS to HTTP downgrade → not followed and reported as HTTP-002; HTTP to HTTPS → followed; a loop → stops at the cap; more than five hops → stops; redirect to a denied address range → not followed; redirect to a non-HTTP scheme → not followed; credentials in the redirect URL → rejected; redirect to a port other than 80 or 443 → not followed; malformed or missing `Location` → stops; relative redirects resolve against the previous URL.
- The assessed URL and the final in-scope URL per hostname are recorded on the scan.

*Response limits*

- Connect timeout, read timeout, and total deadline: a server that accepts and never replies; a slow-drip server; a server that sends a large body; a chunked response without a length; a compressed response that expands beyond the cap; too many or oversized headers. Each test asserts the cap and that the connection is closed.
- Only `gzip` and `deflate` are decoded, with a cap on the decompressed size. HTML is parsed only when the content type is HTML.
- No cookies are stored or sent; no credentials; a fixed User-Agent.
- A test asserts the request budget: at most four HTTP requests, the fixed set of TLS handshakes, and the fixed set of DNS queries.

*Scope enforcement*

- An assessment can be created only for an asset in the caller's organization that is verified, not deleted, and unchanged since verification. Tests: unverified asset → refused with a clear message; another organization's asset → 404; target changed after verification → refused until re-verified; deleted asset → 404; a second concurrent assessment for the same asset → refused; hourly cap exceeded → 429. Each asset in `additional_asset_ids` passes the same checks (same organization, verified, not deleted, not already in the approved scope of a running assessment), and at most three are accepted.
- The scanner receives the approved scope as an explicit allow-list, refuses any hostname outside it, and cannot add to it (unit test).
- Verification is scope-limited too: the HTTP file challenge fetches only `https://<hostname>/.well-known/cybershield-verify.txt` through the same guard and follows no redirect, and the DNS challenge queries TXT at `_cybershield-challenge.<hostname>` only and makes no connection to the host (Section 5.3, Ownership verification).

**False positives: prevention and handling.**

1. *Evidence required.* A check that cannot obtain its evidence records "not assessed" and produces no finding. Absence is never assumed.
2. *Absent means absent.* "Missing header" findings are raised only when a response was received and the header is not in it. The evidence lists the header names that were present (names only), the URL, and the status code.
3. *Scope stated.* Findings based on the landing page say so ("on the landing page"). A deeper crawl may find more; that is Phase 2.
4. *Conservative rules where ambiguity is known.* CSP is flagged only for script-governing directives. Directory listing requires both a title or body marker and a listing-like structure. SPF soft fail is informational. Cookie rules never infer a cookie's purpose from its name alone: a cookie whose purpose is not established is informational, and a cookie on the narrow documented non-session list is recorded without a finding. `security.txt` is assessed only on 200 or 404.
5. *No version claims.* Banner versions are informational components, never findings.
6. *Triage.* A user with the `analyst` role or higher can mark a finding as `false_positive` with a note. The change is kept in `finding_events`. False positives are excluded from the posture score and from open counts, and the reason is shown.
7. *Stability across assessments.* The fingerprint of a finding includes the rule id and the evidence discriminator, so the same observation is updated rather than duplicated. A finding marked false positive stays so on later assessments unless its evidence changes materially.
8. *Rule versions.* Every finding stores the rule version that produced it, so a later change to a rule does not rewrite history.
9. *Tests.* Every rule has a positive test and a negative test. Examples: HSTS present with `max-age=31536000` → no finding; `max-age=10886400` → no HTTP-004 (the boundary); `max-age=10886399` and `max-age=0` → HTTP-004 with the observed value in evidence; a header with `preload` and `includeSubDomains` → no finding and no preload claim; header present but empty → finding with the empty value in evidence; port 80 redirects to HTTPS → no HTTP-001; port 80 closed → no finding; `security.txt` returns 403 → not assessed; a non-HTML landing page → no mixed-content finding.

**Continuous integration.** GitHub Actions runs backend tests against `postgres:16` and `redis:7` service containers, and runs frontend lint, type check, and build.

### 5.9 Acceptance criteria

1. A new user can register, log in, and see a dashboard with honest empty states and no numbers.
2. A website asset cannot be assessed until ownership is verified. The challenge is issued for the exact name `_cybershield-challenge.<hostname>` or the file `/.well-known/cybershield-verify.txt`, is stored only as a hash, expires, and is single use. A wrong token, an expired challenge, a reused challenge, and a challenge issued for another asset or organization each fail with a clear reason, and a correct token succeeds.
3. An assessment shows progress, completes, and produces findings with evidence, severity, evidence status, remediation, and verification steps.
4. A repeat assessment preserves history, deduplicates findings, and marks findings that are no longer detected as "not detected in latest assessment".
5. A PDF report downloads and contains the executive summary, asset information, assessment date, findings with severity, evidence, risk explanations, and remediation.
6. Every dashboard value comes from real data; charts show empty states until data exists.
7. Later-phase navigation items are clearly labeled and contain no dead controls.
8. The cross-tenant, egress security, and scanner validation suites pass, including the redirect-scope regression test (a verified asset of the same organization that was not listed is not followed).
9. The role matrix tests pass for all four roles and are generated from the same matrix the API enforces; every non-public route declares an action. Operator role assignment requires an authenticated operator with permission in the target organization, enforces the role and membership constraints, writes an audit record for every add, role change, and removal, and no API route changes membership or roles.
10. Verification and reset links work from the development outbox, and no token appears in any log.
11. A report can be downloaded by its own organization and returns 404 for another organization.
12. The completion report lists only tests that were run, with their real results.
13. A cross-host redirect is followed only when its hostname is explicitly in the assessment's approved scope; the approved scope is stored with the scan, is identical to the scanner's allow-list, and does not change during the assessment.
14. Deleting an organization removes its tenant data and report files and keeps every audit record for the retention period. The application database role cannot update, delete, or truncate audit rows, call the retention purge, assume the purge or retention role, disable the audit triggers, or change the retention policy. The retention command removes only records older than the policy period and writes its own audit record in the same transaction.
15. Every acceptance gate in Section 5.8 has run and passed. No gated feature (email outbox, PDF storage, tenant authorization, scanner security, scope enforcement, severity rules, audit retention, ownership verification) is reported complete without its automated test results.

### 5.10 Documentation deliverables

`README.md` (setup and run), `docs/architecture.md`, `docs/security.md` (threat model and controls), `docs/rules.md` (rule catalog with rationale and references), `docs/api.md` (or generated OpenAPI), `docs/runbook.md` (operations and backups), `.env.example`, and the Phase 1 completion report in the format required by Document 3.

---

## 6. Essential questions and owner answers

Recorded on 2026-12-03.

| # | Question | Owner answer | Effect on the plan |
|---|---|---|---|
| Q1 | The UI/UX reference screenshot was not attached. How should I proceed? | **A. I will upload it in my next message.** Received on 2026-12-03. | Analyzed in Section 5.2. The design tokens and layout mapping are derived from it. |
| Q2 | Docker, PostgreSQL, and Redis are not installed here and Debian mirrors are unreachable. How should they run? | **A. Real engines, no Docker.** | Verified in Section 3.1: PostgreSQL 32 of 32, Celery with Redis 27 of 27, Redis extras 3 of 3. Both packages are used for development and tests only. The plan is to author Docker Compose files for the VPS and execute them there; none has been written yet (Section 8). |
| Q3 | Which ownership verification methods should Phase 1 implement? | **A. DNS TXT record and HTTP file challenge.** | Either method satisfies verification. Both are passive. The HTTP file fetch goes through the same guarded outbound path as assessments. |
| Q4 | What should Phase 1 show for risk, given that the risk-scoring model is Phase 3? | **A. Provisional model.** | Rule-based severity per check and a transparent posture score (Section 5.3), labeled provisional in the UI and in reports. Phase 3 replaces it with the full multi-factor model. |
| Q5 | Card surface color: the documented palette has cards lighter than panels, while the screenshot has cards darker than the panel. Which layering should I use? | **A. Follow the screenshot's darker card layering.** | Cards `#071321`, main panel `#111D2C`, raised surfaces, hover states, table headers, and inputs `#1B2738` (Section 5.2). |

**Owner requests of 2026-12-03 and where they are addressed.**

| # | Request | Section |
|---|---|---|
| 1 | Verify pgserver and redislite against the real SQLAlchemy, Alembic, Celery, and broker requirements; stop and propose alternatives if unsuitable | 3.1 |
| 2 | Define how the development outbox exposes verification and reset links safely, with no real email and no tokens in production logs | 5.3, Email verification |
| 3 | Clarify how the four roles are assigned and tested with invitations deferred; no unusable role functionality | 5.3, Role assignment |
| 4 | Specify report storage for development and production, tenant authorization, download access, and retention | 5.3, Report storage |
| 5 | Define automated tests for DNS resolution, IP pinning, TLS hostname validation, redirects, response limits, and scope; explain false-positive handling | 5.8, Scanner validation suite; False positives |
| 6 | Review the severity levels, document rationale and references, and state that findings are configuration observations | 5.3, Check catalog |
| 7 | Retain the approved theme, card layering, dashboard layout, responsive design, and subtle animations | 5.2 |
| 8 | Keep cookie classification conservative: a cookie name alone is never proof that a cookie is a session cookie, and ambiguous cookies are informational or not assessed, never an unjustified security finding | 5.3, Check catalog (Cookie classification); 5.8, False positives |
| 9 | Document the exact authorization requirements of the operator command: explicit server-side authorization, validation of organization membership and role constraints, an audit record for every change, and no unrestricted public API | 5.3, Role assignment; 5.7 |
| 10 | Add the feasibility scripts with concise execution instructions under `tools/feasibility/`, leave no generated databases, temporary files, secrets, or unnecessary artifacts, and confirm that the scripts rerun independently | 3.1; `tools/feasibility/README.md` |
| 11 | Specify the exact DNS TXT challenge record name, a cryptographically random asset-specific challenge with expiry, hash-only storage bound to organization and asset, invalidation after success or expiry, and the complete issue, publish, verify, and cleanup lifecycle | 5.3, Ownership verification; 5.4; 5.8; 5.9 |
| 12 | Correct HTTP-004: the 18-week threshold is not a universal RFC 6797 requirement; distinguish the RFC's HSTS behavior from preload-list eligibility guidance, and do not overstate the impact | 5.3, Check catalog (HSTS max-age) |
| 13 | Document whether permissions are cumulative and exactly what each role can read, create, update, delete, download, and manage; the API and the parametrized tests must use the same matrix | 5.3, Role permission matrix; 5.5; 5.8; 5.9 |
| 14 | Resolve the cross-host redirect ambiguity: no automatic expansion to another asset of the same organization; a cross-host redirect requires explicit inclusion in the assessment's approved scope | 2.3, D3; 5.3, Assessment scope; 5.7; 5.8; 5.9 |
| 15 | Document challenge expiry, single-use behavior, hashing, replay prevention, and cleanup; clarify how organization deletion interacts with append-only audit logs and retention, without silently deleting audit records | 5.3, Ownership verification; 5.3, Organization deletion and audit retention; 5.4; 5.8; 5.9 |
| 16 | Document in Section 3.1 that redislite's in-process server cannot serve as the broker for a separate Celery worker, and that the tests used the bundled `redis-server` as a normal server | 3.1, F10 |
| 17 | Extend the PostgreSQL spike with the audit purge exception and the `scan_scope` composite foreign keys, run the suite, and report the exact results | 3.1; `tools/feasibility/test_postgres.py` |
| 18 | Confirm that all planned Phase 1 tests are implementation acceptance gates; the named areas are not complete until their automated tests pass | 5.1; 5.8, Acceptance gates; 5.9 |
| 19 | Explain how PostgreSQL distinguishes an authorized retention purge from an ordinary application `DELETE`; prove with a negative test that the application role cannot bypass the audit log; confirm the cutoff limit and that the purge is audited | 3.1, F11; 5.3, Organization deletion and audit retention; 5.4; 5.8; 5.9; `tools/feasibility/test_postgres.py` |

These answers are final unless you change them.

---

## 7. Decisions I have made unless you override them

| # | Decision | Override if you prefer |
|---|---|---|
| 1 | Include email verification and password reset in Phase 1. The development outbox writes messages to a private, git-ignored directory and never sends mail (Section 5.3). SMTP credentials are needed only at deployment. Unverified accounts cannot start assessments. | Defer email to a later phase. |
| 2 | Server-side sessions rather than JWT; MFA deferred to Phase 4. | JWT, or MFA in Phase 1. |
| 3 | One organization per user at registration; invitations deferred to Phase 4. Additional members and roles are assigned by a local operator command that requires an authenticated operator with `members.manage` in the target organization, enforces the role constraints, and audits every change (Section 5.3). | Invitations in Phase 1. |
| 4 | A small real notification feed so the top-bar bell works. | No bell until Phase 4. |
| 5 | No demo data by default; an optional, development-only, clearly labeled seed command is available for design review. | No demo seed at all. |
| 6 | Recharts for charts. | Custom SVG charts with no chart dependency. |
| 7 | Ports 80 and 443 only; per-hostname verification; no wildcards. | Non-standard ports in Phase 1. |
| 8 | PostgreSQL Row-Level Security as defense in depth, included if it does not endanger stability. | Defer to Phase 2. |
| 9 | PDF reports use a light, print-friendly theme with brand accents; the web application stays dark. | Dark PDF. |
| 10 | Audit log is written from day one and viewable by admins and owners in Settings. | Write-only in Phase 1. |
| 11 | Default retention: scans and evidence 12 months, audit logs 24 months, configurable. | Different retention. |
| 12 | Reports are stored on a private filesystem volume through a storage interface in Phase 1; object storage is a later option behind the same interface. | Object storage in Phase 1 (requires credentials). |
| 13 | Verification challenges expire after 24 hours and allow 5 failed attempts; issuance and attempts share a limit of 10 per hour per organization. An assessment may include at most 3 additional verified assets in its approved scope. | Different values. |
| 14 | Audit records survive asset and organization deletion for the 24-month retention period and are removed only by the retention command; the confirmation dialog says so. | A shorter period or immediate deletion, which would require changing the append-only rule and a documented legal basis. |

---

## 8. Implementation status

Phase 1 is implemented through WP12. This section records the state of each work package of Section 5.1, what each package left undone, and what is not implemented. It was brought up to date on 2026-12-12, at WP12; `docs/completion-report.md` is the full record.

| Work package (Section 5.1) | State | Evidence | Left undone |
|---|---|---|---|
| WP0 — local PostgreSQL and Redis, development helper, scaffolding, configuration, tooling, CI | Complete | `backend/tools/dev_services.py`; `.env.example`; `.gitignore`; `backend/pyproject.toml`; `.github/workflows/ci.yml` (runs on GitHub Actions) | — |
| WP1 — models and migrations | Complete | `0001_initial_schema`, `0002_membership_self_lookup`, `0003_worker_and_scan_lifecycle`, `0004_report_worker_grants`; `backend/tests/db` | — |
| WP2 — authentication, sessions, roles, audit logging | Complete | `app/modules/auth`, `app/modules/audit`, `app/core/permissions.py`; `backend/tests/auth`, `backend/tests/audit`, `backend/tests/core`, `backend/tests/security` | — |
| WP3 — organizations and members | Complete | `app/modules/organizations`; `backend/tests/organizations` | — |
| WP4 — assets and ownership verification | Complete | `app/modules/assets`; `backend/tests/assets`, `backend/tests/verification` | — |
| WP5 — scanner package | Complete as WP5-A | `app/scanner`; `backend/tests/scanner`; `docs/02-wp5a-scanner-and-production-readiness.md` | "WP5-A decisions and known limits" |
| WP6 — Celery integration, assessment orchestration, history, progress, cancellation | Complete as WP5-B | `app/worker`, `app/modules/scans`; `backend/tests/scans`, `backend/tests/worker`; `docs/03-wp5b-worker-and-scans.md` | "Decisions and known limits" |
| WP7 — findings API, triage, history, components | Complete as the project's WP6 | `app/modules/findings`; `backend/tests/findings`; `docs/04-wp6-findings-triage-and-components.md` | "Known limitations", "Not done" |
| WP8 — dashboard analytics endpoints | Complete | `app/modules/dashboard`; `backend/tests/dashboard`; `docs/05-wp8-dashboard.md` | "Not done" |
| WP9 — PDF reports | Complete | `app/modules/reports`; `backend/tests/reports`; `docs/06-wp9-pdf-reports.md` | "Not done" |
| WP10 — design system, application shell, and all pages | Complete | `frontend/`; `docs/07-wp10-frontend-integration.md` | "Not done" |
| WP11 — security hardening, security test suite, supply-chain checks | Complete | `docs/08-wp11-security-hardening.md`; the eight gates of its Section 8.4 | Section 8.8 |
| WP12 — documentation, runbook, acceptance run, completion report | Complete | `README.md`; `docs/architecture.md`; `docs/security.md`; `docs/rules.md`; `docs/api.md`; `docs/runbook.md`; `docs/completion-report.md`; `docs/09-wp12-documentation-runbook-and-acceptance.md` | `docs/09` Section 7 |

The package numbers differ from Section 5.1 in two places: the roadmap's WP5 was split into WP5-A (the scanner package) and WP5-B (the worker and assessments, the roadmap's WP6), and the roadmap's WP7 (the findings API) is the project's WP6. There is no package numbered WP7.

**Not implemented.** These Phase 1 items of the roadmap have no implementation; `docs/completion-report.md` lists them with their reasons.

- The notifications API (`GET /notifications`, `POST /notifications/{id}/read`, `POST /notifications/read-all`) and the top-bar bell. Rows are written; no route reads them.
- The audit-log read API (`GET /audit-logs`) and its Settings view. The log is written; no route reads it.
- The retention command `python -m app.cli retention run`. The database function, its roles, and its tests exist; nothing calls it.
- The optional demo seed.
- Docker Compose for the VPS.

Two further gaps are not in the list above: the confirmation dialog of Section 5.3 (step 5) has no implementation, because no page in the interface calls the organization-deletion route (the route and the purge command exist), and the WP11 proposal to rate-limit `POST /api/v1/auth/change-password` was not approved.

**Not verified.** The manual acceptance on a domain the owner controls, the eight-step production-readiness test of `docs/02`, the assessment of a public domain, and HTTP file verification end to end were not run: this environment has no outbound HTTPS or public DNS. The optional Playwright smoke test was not run: Playwright is not installed. A browser pass, a repeat of the WP5-B isolated end-to-end run, a production start, a backup and restore, an organization purge on real data, the retention purge, and a downgrade on a database with data were not run either; `docs/completion-report.md` Sections 6 and 9 list them with their reasons.

What changed in the last plan revision (your security clarification of 2026-12-03):

1. **The purge is authorized by a database role, not by a session variable (Section 3.1, F11; Section 5.3).** The earlier design let a transaction declare a cutoff with `set_config`, which any session can call, so the application role could have deleted audit rows. That design is withdrawn. `UPDATE` and `TRUNCATE` are always refused. `DELETE` is refused unless the current database role is `audit_purger`, a `NOLOGIN` role that owns one `SECURITY DEFINER` function, and the row is older than the cutoff computed from `retention_policy`. `EXECUTE` on the function is revoked from `PUBLIC` and granted only to the retention role, which connects with its own credentials.
2. **The application role cannot activate the purge (Section 5.3).** It has no `UPDATE`, `DELETE`, or `TRUNCATE` privilege on `audit_logs`, no `EXECUTE` on the purge function, and no membership in the purge or retention role. It cannot disable the triggers or change the policy. Even with `DELETE` and `TRUNCATE` granted by mistake, the triggers refuse.
3. **Tests and results (`tools/feasibility/test_postgres.py`).** Two positive checks (`retention purge deletes only rows older than the policy cutoff`, `retention purge is audited in the same transaction`) and one negative check (`application role cannot bypass the append-only audit log or run the retention purge`). The suite was rerun on 2026-12-03: PostgreSQL 32 of 32, Celery with Redis 27 of 27, Redis 3 of 3. Five deliberate misconfigurations, applied to temporary copies outside the repository, each made the relevant check fail.

Earlier revisions, which you reviewed, applied your three final updates (redislite broker limitation, two additional spike checks, acceptance gates), your five corrections, and your three adjustments.

Until WP12, the table above read "WP3 to WP12 — Not started" and the section ended with "Next. WP3 (organizations and members) follows WP2."
