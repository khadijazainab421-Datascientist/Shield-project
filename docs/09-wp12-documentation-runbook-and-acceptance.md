# WP12: Documentation, runbook, acceptance run, completion report

**Status: implemented on 2026-12-12. The decisions in §5 were approved by the
owner on 2026-12-12. The work is committed on the feature branch; there is no
pull request, no merge, and no deployment.**

Sections 1–4 are what was found. Section 5 is the decision table. Section 6 is
the plan that follows from the decisions. Section 8 is the implementation
record.

---

## 1. What was verified before planning

| Check | Result |
|---|---|
| `git fetch origin --prune` | exit 0 |
| HEAD | `4e0f069ad32150f7549a36aed3a1fc8621743aba` ("WP11: add security regression tests and development audit"), equal to `origin/arena/92f5b127-shield-project` |
| Working tree | clean before this file was written |
| `origin/main` | `8325ca4ae53ea88a98ce8cd8ce6abb18cd157e01`, the merge of pull request #6, which contains WP0–WP8. WP9 `69a5083`, WP10 `beaa13c` and WP11 `4e0f069` are on the feature branch only |
| Open pull requests; issues | none |
| CI for `4e0f069` | run `49003428353` (workflow_dispatch): success; the Backend and Frontend jobs succeeded |
| Repository | public |

Tool versions in this sandbox: Python 3.11.2, OpenSSL 3.0.20, Node 22.22.3,
npm 10.9.8, pytest 9.2.0, ruff 0.17.6, mypy 2.4.1, Alembic 1.20.1, pip-audit
2.10.1, Vitest 5.1.2, Next.js 16.5.0, TypeScript 5.9.3, ESLint 9.39.5.

The preview stack is running: uvicorn on `0.0.0.0:8000` with
`--timeout-keep-alive 65` (pid 592187), `next start` on `0.0.0.0:3000` (pid
658141), a Celery worker on `scans,maintenance`, a Celery worker on `reports`,
Celery beat, the development PostgreSQL, and Redis on `127.0.0.1:38351`. Three
idle PostgreSQL clusters from the last test runs are still alive under
`/tmp/cybershield-test-*` (F5: pgserver leaves a server running when a process
exits without stopping it).

## 2. The milestone

`docs/01` §5.1 lists the last package as **WP12 "Documentation, runbook,
acceptance run, completion report" (depends on All)**. WP0–WP11 are complete, so
the dependency is met.

The roadmap defines WP12 in four places.

| Roadmap | What it requires |
|---|---|
| §5.10 Documentation deliverables | "`README.md` (setup and run), `docs/architecture.md`, `docs/security.md` (threat model and controls), `docs/rules.md` (rule catalog with rationale and references), `docs/api.md` (or generated OpenAPI), `docs/runbook.md` (operations and backups), `.env.example`, and the Phase 1 completion report in the format required by Document 3." |
| §5.8 Testing plan | "Only tests that are actually executed will be reported." "The completion report lists every gate with the test names that were executed and their real results." A feature whose gate has not run, or has a failing test, "is reported as incomplete in the completion report, with the failing test names." |
| §5.9 Acceptance criteria | Criterion 12: "The completion report lists only tests that were run, with their real results." Criterion 15: "Every acceptance gate in Section 5.8 has run and passed. No gated feature … is reported complete without its automated test results." The other thirteen criteria are what the report has to account for. |
| §5.3 Backend | The runbook is named three times. The report volume "is part of the backup routine, alongside the database, and both are restored together (runbook)". The organization-deletion dialog says that existing backups "age out under the backup rotation in the runbook". "The runbook documents a daily cron for the command in Phase 1", the command being `python -m app.cli retention run`. |

The roadmap has no section that describes WP12 on its own, and it names no test
file for it. The acceptance run is the execution of the gates and suites that
already exist.

## 3. What already exists

### 3.1 The documentation deliverables of §5.10

| Deliverable | State at HEAD | Source material that exists |
|---|---|---|
| `README.md` (setup and run) | One line: `# Shield-project` | `backend/tools/dev_services.py` (its three commands and the start lines it prints); `.env.example`; `frontend/README.md` (run, variables, preview, layout, checks); `tools/feasibility/README.md`; `docs/01` §3 and §3.1 |
| `docs/architecture.md` | Absent | `docs/01` §2 and §5.3–§5.6; the code: 17 tables, 4 migrations, 46 routes, 3 queues, 4 database roles, the scanner package, the frontend tree |
| `docs/security.md` | Absent | `docs/01` §2.3, §2.6, §5.3 and §5.7; `docs/08` §3, §4 and §8; the code |
| `docs/rules.md` | Absent | `app/scanner/rules/catalog.py`: 40 rules, each with id, group, severity, evidence status, title, description, rationale, remediation, verification steps, references (name and URL) and rule version; `SEVERITY_MEANING` and `EVIDENCE_MEANING`; `app/scanner/posture.py`; `docs/01` §5.3 (cookie classification, suppression rules, the HSTS note) |
| `docs/api.md` (or generated OpenAPI) | Absent | The route table with the action every route declares; `app/core/permissions.py`, `errors.py`, `pagination.py`, `rate_limit.py`; OpenAPI at `/api/openapi.json` outside production; a test asserts that the OpenAPI description of every protected route states its minimum role |
| `docs/runbook.md` | Absent | `tools/dev_services.py`; `app/cli.py`; `app/worker/celery_app.py`; the health routes; the production validators in `app/core/config.py`; `docs/02` (the eight-step production-readiness test), `docs/03` (worker behaviour), `docs/05` (rate limits), `docs/06` (report failure modes) |
| `.env.example` | Exists, 193 lines | 74 keys for the 97 settings of `Settings`; 21 further settings appear as commented lines; `DB_ECHO` and `TRUSTED_PROXY` appear nowhere in the file |
| Phase 1 completion report | Absent | `docs/08` §8.4–§8.5 (the gate ledger and the WP11 results); `docs/02`–`docs/07`; the commit history |

Not a deliverable of §5.10, but stale: `docs/01` §8 still says "WP3 to WP12 —
Not started". WP11 decision D11 left it for WP12.

### 3.2 The eight acceptance gates of §5.8

| Gate | File named in §5.8 | File on disk |
|---|---|---|
| Email outbox and token safety | `tests/auth/test_email_outbox.py` | same |
| PDF report storage | `tests/reports/test_report_storage.py` | same |
| Tenant authorization | the cross-tenant suite, the permission tests | six `test_*cross_tenant.py` files, `tests/security/test_cross_tenant_completeness.py`, `tests/security/test_route_inventory.py`, the permission suites of `tests/auth`, `assets`, `dashboard`, `findings`, `organizations`, `reports` and `scans`, and `tests/core/test_permissions.py` |
| Scanner security | `test_dns_resolution.py`, `test_ip_pinning.py`, `test_tls_hostname.py`, `test_response_limits.py`, the address corpus | the same four, plus `test_address_policy.py` |
| Scope enforcement | `test_redirects.py`, `test_scope_enforcement.py` | `test_redirect_validation.py` (the roadmap's `test_redirects.py`) and `test_scope_enforcement.py` |
| Severity rules and evidence wording | `test_rule_catalog.py` | `test_rules_catalog.py` |
| Audit retention and the append-only log | `tests/audit/test_audit_retention.py` | same |
| Ownership verification | `tests/verification/test_challenge_lifecycle.py` | same |

All eight gates have a file. The WP11 gate run executed 33 files and 800 tests
(`docs/08` §8.4–§8.5). The full backend suite was 1,820 tests at 97 % coverage.
The frontend suite is 34 files and 270 tests.

### 3.3 The fifteen acceptance criteria of §5.9

| # | Criterion (abridged) | Evidence that exists | What the report has to state |
|---|---|---|---|
| 1 | Register, log in, dashboard with honest empty states | `tests/auth/test_registration.py`, `test_login.py`; the dashboard tests for an organization without data; the WP10 browser check | — |
| 2 | Ownership verification lifecycle | `tests/verification/test_challenge_lifecycle.py`; `tests/assets/test_probes.py` | The HTTP file method is tested with an injected resolver and connect function only; it cannot be exercised end to end here (WP11 D10) |
| 3 | Assessment progress, completion, findings | `tests/scans/`, `tests/worker/`, `tests/findings/`; `docs/03` | No assessment of a public domain was ever run: the sandbox has no outbound HTTPS |
| 4 | Repeat assessment: history, deduplication, "not detected in latest assessment" | `tests/scans/test_persistence.py`; `tests/findings/test_scan_findings.py`; `tests/worker/test_scan_task.py` | — |
| 5 | PDF report content and download | `tests/reports/test_report_pdf.py`, `test_report_collector.py`, `test_reports_api.py`, `test_report_storage.py` | — |
| 6 | Dashboard values from real data | `tests/dashboard/` | — |
| 7 | Later-phase items labeled, no dead controls | the frontend tests of the shell; the WP10 browser check | — |
| 8 | Cross-tenant, egress and scanner validation suites, including the redirect-scope regression | the WP11 gate run | — |
| 9 | Role matrix tests; operator command; no route changes membership | `tests/core/test_permissions.py`; `tests/auth/test_permissions_dependency.py`; `tests/security/test_route_inventory.py`; `tests/organizations/test_members_cli.py`; `tests/auth/test_users_cli.py` | — |
| 10 | Outbox links work; no token in any log | `tests/auth/test_email_outbox.py`; `tests/core/test_logging.py`; the `/verify-email` and `/reset-password` pages; the WP10 browser check opened the verification link | The reset-password page has no component test and was not part of the browser check |
| 11 | Report download returns 404 for another organization | `tests/reports/test_report_cross_tenant.py` | — |
| 12 | The report lists only tests that were run, with real results | — | WP12 writes it |
| 13 | Cross-host redirect only inside the approved scope | `tests/scanner/test_scope_enforcement.py`, `test_redirect_validation.py`; `tests/scans/test_scan_scope.py` | — |
| 14 | Organization deletion; audit immutability; the retention command | `tests/organizations/test_organization_deletion.py`; `tests/audit/test_audit_retention.py`; `tests/reports/test_report_storage.py` | There is no retention command. The last sentence of the criterion is met by the database function and its tests. The application-role half of the roadmap's command has no implementation (G2) |
| 15 | Every gate has run and passed | the WP11 gate run; the WP12 acceptance run | WP12 writes it and names the tests |

### 3.4 Phase 1 items of the roadmap that are not implemented

| Roadmap item | State |
|---|---|
| Notifications: `GET /notifications`, `POST /notifications/{id}/read`, `POST /notifications/read-all`, and the top-bar bell (§2.5 item 8, §5.5, §7 decision 4) | Rows are written for `asset_verified`, `scan_completed`, `scan_failed` and `scan_cancelled`. There is no router, no bell, and no "new critical finding" notification |
| Audit log: `GET /audit-logs` and its Settings view (§5.5, §7 decision 10) | The log is written and `Action.AUDIT_READ` exists; no route uses it |
| Retention: `python -m app.cli retention run` (§5.3) | Not implemented (WP11 D7 was not approved). The CLI has `db bootstrap`, `outbox latest`, `members add`, `members set-role`, `members remove`, `users create`, `organizations purge` |
| Demo seed (§7 decision 5) | `DEMO_SEED_ENABLED` exists and a production start refuses it; there is no seed command |
| Deployment: Docker Compose for the VPS (§3, Q2) | No Dockerfile and no Compose file (WP11 D6 was not approved) |
| Change-password throttling (WP11 D8) | Not implemented |
| Supply chain (WP11 D5(b)–(f)) | No npm development audit in CI, no dependency hashes, no SHA-pinned Actions, no scheduled audit, no SBOM |
| Organization deletion in the interface (§5.3, Organization deletion and audit retention) | Found on 2026-12-12 while the documents were written (G13). `DELETE /api/v1/organizations/current` exists and is tested, and `python -m app.cli organizations purge` removes the data. No page or control in `frontend/src` calls the route |

## 4. Gap analysis

**G1. The completion report's format is defined by a document that is not in the
repository.** `docs/01` says Document 3 was "Reviewed in full", and §5.10
requires the report "in the format required by Document 3". The content
requirements are known from §5.8 and §5.9; the required layout is not. No such
file has ever been committed: `git log --all --diff-filter=A -- docs` lists
`01` to `08` only.

**G2. The runbook's retention section has nothing to document.** §5.3 requires a
daily cron for `python -m app.cli retention run`; the command does not exist.
The database side is complete and tested (function, roles, policy, audit row),
and `RETENTION_DATABASE_URL`, `DB_RETENTION_PASSWORD` and `admin_session_scope`
exist for it. The application-role half (removal of scans, evidence and report
files older than `SCAN_RETENTION_MONTHS`, and marking expired verification
challenges) has no code at all.

**G3. Five Phase 1 items are not implemented** (§3.4: the notifications API and
bell, the audit-log read API and its view, the retention command, the demo seed,
the deployment artifacts). They are outside the scope §5.1 gives WP12. §5.8
requires that a feature whose gate has not run is reported as incomplete, so
the report can state them; it cannot make them complete.

**G4. Parts of the acceptance run cannot be executed in this sandbox.**

- The manual acceptance "against a domain the owner controls" (§5.8) and the
  eight-step production-readiness test (`docs/02`) need outbound HTTPS and
  public DNS. The sandbox has neither.
- The optional Playwright smoke test is not installed. The browser checks of
  WP8–WP10 used `puppeteer-core` with `@sparticuz/chromium` from
  `/tmp/preview-check`, outside the repository.
- The preview cannot start an assessment: its egress policy refuses loopback,
  and `backend/.env.development` must not be modified.
- CI logs cannot be downloaded from the sandbox. The evidence is the job and
  step conclusions from the API.

**G5. Two gate file names of §5.8 are unused**: `test_redirects.py` and
`test_rule_catalog.py`. The mapping was decided in WP11 (D1) and has to be
repeated in the completion report.

**G6. `.env.example` does not mention `DB_ECHO` and `TRUSTED_PROXY`.**
`TRUSTED_PROXY` decides whether `X-Forwarded-For` is honoured, which is what the
audit rows and the rate-limit keys record as the caller's address.

**G7. `docs/01` §8 is stale** (§3.1).

**G8. "Reconnection after a broker restart" has no test in the backend suite.**
The worker layer of §5.8 lists it. It is covered by
`tools/feasibility/test_celery.py` and by the WP5-B demonstration (`docs/03`).

**G9. Drift.** The rule catalog, the route table and the settings list are
generated from code. A hand-written copy is correct on the day it is written and
drifts afterwards.

**G10. The report cannot contain the CI result of its own commit.** The run
happens after the commit. WP11 recorded the local results and reported the CI
result afterwards.

**G11. `main` does not contain WP9–WP11.** The completion report would describe
a state that `main` does not have.

**G13. The organization-deletion dialog of §5.3 has no interface.** `DELETE /api/v1/organizations/current` exists and is tested, and `python -m app.cli organizations purge` removes the data. No page or control in `frontend/src` calls the route: `frontend/src/lib/api/organizations.ts` has `current`, `update` and `members` only. The dialog the roadmap describes, including its statement that existing backups age out under the backup rotation in the runbook, is therefore not in the product, and the runbook has no rotation to refer to (G12). WP12 reports this; it does not add the dialog.

**G12. The runbook has parameters the roadmap does not define**: the backup
rotation ("age out under the backup rotation in the runbook"), recovery
objectives, log retention, and monitoring (§2.5 item 11 defers metrics and
tracing).

## 5. Decisions

The owner approved all ten decisions on 2026-12-12. The last column records the
approved option; the recommendation made at the time is kept beside it.

| # | Question | Options | Recommendation | Approved |
|---|---|---|---|---|
| D1 | Completion report format (G1) | (a) Use the outline in §6.5, which follows §5.8 and §5.9, and mark the report "format to be confirmed against Document 3". (b) The owner pastes Document 3's format requirements and I follow them. (c) The owner adds Document 3 to the repository. | (b) if the owner has the text at hand; otherwise (a) | **(a)** The outline of §6.5; the report is marked as provisional pending Document 3 |
| D2 | Acceptance run (G4) | (a) The eight gates with per-test names, the full backend suite with coverage, ruff, mypy, `alembic check`, both `pip-audit` runs, the frontend lint, type check, tests, build and audit, all locally, and one CI run on the final commit. (b) (a) plus a repeat of the isolated end-to-end run of WP5-B. (c) (a) plus a browser pass against the running preview, which writes accounts and records into the development database. (d) (a) without the CI run. | (a) | **(a)** No browser pass, no isolated WP5-B rerun, one CI run on the final commit |
| D3 | Retention command (G2) | (a) Implement the audit half: `python -m app.cli retention run` connects as `audit_retention` and calls `audit_retention_purge` in batches, with tests. (b) Implement both halves, the second being the application-role removal of old scans, evidence and report files and the marking of expired challenges. (c) No code: the runbook documents the `psql` call as the retention role, and the report says the command is missing. (d) Leave as is and report the gap. | (a). The owner declined this as WP11 D7; the runbook requirement of §5.3 is what brings it back. (b) is a package of its own, because it deletes tenant data | **(d)** No retention code and no documented `psql` procedure; the gap is reported |
| D4 | The unimplemented Phase 1 items of §3.4 (G3) | (a) The completion report records them as incomplete, and WP12 stays documentation-only. (b) A separate package before WP12 implements the notifications API and bell and the audit-log read API and its Settings view. (c) They are implemented inside WP12. | (a). (b) only if the owner wants them in Phase 1 before the report is written | **(a)** WP12 is documentation and acceptance only |
| D5 | `docs/rules.md` and `docs/api.md` (G9) | (a) Hand-written documents whose tables are produced from the code at writing time by scripts outside the repository, with a note on how to regenerate them. (b) Generator tools under `backend/tools/` and a test that fails when the documents drift. (c) A committed OpenAPI snapshot next to `docs/api.md`. | (a) now; (b) can be added later without changing the documents | **(a)** The regeneration commands are recorded in each document; no generator is committed |
| D6 | Existing files (G6, G7) | (a) Update `docs/01` §8, and add `DB_ECHO` and `TRUSTED_PROXY` to `.env.example` as commented lines. (b) Update `docs/01` §8 only. (c) Change neither. | (a) | **(a)** |
| D7 | The CI result in the report (G10) | (a) The report records the local run and says that the CI result of the final commit is reported after the run, not in the document. (b) A second commit adds the CI run and its result. | (a) | **(a)** One commit; the CI result is reported to the owner after the run |
| D8 | Names, and the end of the package (G11) | (a) `docs/09-wp12-documentation-runbook-and-acceptance.md` for this record and `docs/completion-report.md` for the report; one commit on the feature branch; no pull request. (b) Other names. (c) (a) and a pull request to `main` at the end. | (a) for the names; the pull request is a separate decision at the end | **(a)** One commit on the feature branch; no pull request, no merge, no deployment |
| D9 | Runbook parameters the roadmap leaves open (G12) | (a) The runbook documents the procedures and lists the backup rotation, the recovery objectives, the log retention and the monitoring as values the owner has to set; no number is presented as policy. (b) The owner supplies the values now. (c) I propose values for the owner's confirmation. | (b) if the owner has them; otherwise (a) | **(a)** Every such value is marked "owner to set" |
| D10 | `docs/security.md` in a public repository | (a) The same level of detail as `docs/08`: the controls with their evidence, and the gaps named. (b) A summary that refers to `docs/08` for the gaps. | (a). `docs/08` is already public, and §5.8 requires the report to be honest about what is incomplete | **(b)** A summary; `docs/08` holds the detailed record and the remaining risks |

## 6. Proposed scope

### 6.1 Work packages and sequence

| # | Package | Output | Depends on |
|---|---|---|---|
| WP12-0 | Discovery and plan | this document | — |
| WP12-1 | Fact base | scratch files under `/tmp/wp12-scratch/`: the route table, the settings table, the rule catalog, tables and columns, dependency versions, the test inventory, the CLI help | WP12-0 |
| WP12-2 | `README.md` | setup, run, tests, layout, links | WP12-1 |
| WP12-3 | `docs/architecture.md` | the as-built architecture and the deviations from the roadmap | WP12-1 |
| WP12-4 | `docs/security.md` | threat model, controls, gaps | WP12-1, D10 |
| WP12-5 | `docs/rules.md` | 40 rules, severities, evidence statuses, posture formula | WP12-1, D5 |
| WP12-6 | `docs/api.md` | conventions, the 46-route table, deferred routes | WP12-1, D5 |
| WP12-7 | `docs/runbook.md` | operations, backups, incidents | WP12-1, D3, D9 |
| WP12-8 | Acceptance run | per-test results of the gates, the full suites, the audits, CI | WP12-2 to WP12-7, D2 |
| WP12-9 | Completion report | `docs/completion-report.md` | WP12-8, D1 |
| WP12-10 | Record and status | Section 8 of this document, `docs/01` §8, `.env.example` | WP12-9, D6 |
| WP12-11 | Final checks | link check, secret scan, `git status` | WP12-10 |

D3(d) was approved: no retention code and no test are added. D5(a) was
approved: the route and rule tables are produced by scripts outside the
repository, which are not committed.

### 6.2 Files likely to change

New:

- `README.md` (replaces the one line)
- `docs/architecture.md`
- `docs/security.md`
- `docs/rules.md`
- `docs/api.md`
- `docs/runbook.md`
- `docs/completion-report.md` (name per D8)
- `docs/09-wp12-documentation-runbook-and-acceptance.md` (this file)

Changed, if D6(a) is approved:

- `docs/01-architecture-review-and-phase-1-plan.md`, Section 8 only
- `.env.example`, two commented lines

Not touched: everything under `backend/app`, `backend/migrations`,
`backend/tests`, `frontend/src`, `frontend/package.json`,
`frontend/package-lock.json`, and `.github/workflows/ci.yml`. D3(d) and D5(a) approve no exception.

### 6.3 API contracts

None. No HTTP route is added, removed, or changed. D3(d): the CLI is unchanged;
`retention run` is not added.

### 6.4 Database changes

None. No migration. D3(d): the existing function, roles, policy and settings are
described as they are; nothing in the application calls the purge function.

### 6.5 Test strategy, and the outline of the completion report

The acceptance run is the test of WP12.

1. **Gates.** The 33 files of the WP11 gate command (`docs/08` §8.5), executed
   on the final tree, with every test name and its result recorded. The gate to
   file mapping of §3.2 is repeated in the report.
2. **Full suites.** `pytest -q --cov=app`; `ruff format --check`; `ruff check`;
   `mypy`; `alembic check`; `pip-audit` on both requirements files; the
   frontend lint, type check, tests, build and audit. The frontend build runs in
   a copy of `frontend/`, because an in-place build replaces the `frontend/.next`
   directory that the running preview serves.
3. **CI.** One `workflow_dispatch` run on the final commit (D2(a)). A push to the
   feature branch does not start CI.
4. **Document checks** (scripts outside the repository, or a committed test if
   D5(b) is approved): every route in `docs/api.md` exists in the application
   and every application route is in the document; the same for the 40 rules and
   the catalog; the same for the settings and `.env.example`; every command in
   the README and the runbook exists; every relative link resolves; no secret
   pattern in any new or changed file.
5. **Retention (D3(d)).** No new test. The gate run includes
   `tests/audit/test_audit_retention.py`, which tests the database function, not
   a command.

Outline of the completion report, for D1(a):

1. Summary and status: what Phase 1 delivers, and what is incomplete.
2. Scope and deliverables: WP0–WP12 with their commits and documents.
3. Acceptance gates: for each gate, the files, the test names that were
   executed, and the real results (counts, duration, date, environment).
4. Acceptance criteria 1–15: state and evidence.
5. Test runs: the commands, their results, the environment versions, the CI run.
6. Incomplete or unverified items, with the reason for each.
7. Deviations from the roadmap: package numbering, the `/website-scans` route,
   the two gate file names, dependency versions.
8. Known limitations and residual risks.
9. Not run: the manual acceptance on a domain the owner controls, the
   assessment of a public domain, the HTTP file verification end to end, the
   optional Playwright smoke test.

### 6.6 Acceptance criteria for WP12

1. Every deliverable of §5.10 exists, and every statement in it is traceable to
   the code, the tests, the migrations, or `docs/01`–`docs/08` at the final
   commit.
2. The commands in the README and the runbook are the real ones, checked
   against `--help`, the docstrings, and the running stack. Every procedure
   that could not be executed here is marked as such.
3. The acceptance run has executed the eight gates on the final tree, and the
   report lists the test names with their real results. The full backend and
   frontend suites and all audits pass. The CI run for the final commit is dispatched after the commit and its
   result is reported to the owner (D7(a)); it is not recorded in the documents.
4. The report maps the fifteen criteria of §5.9 to evidence, and names every
   incomplete or unverified item (§5.8, criteria 12 and 15).
5. No secret, token, password, cookie, or tenant data appears in any new or
   changed file. No generated artifact is staged.
6. No application code, migration, route, schema, or existing behaviour
   changes.
7. `docs/01` §8 reflects the real status (D6(a)).

### 6.7 Risks and dependencies

- **The format risk (G1).** A report written without Document 3 may not match
  its required layout. D1(a) accepts this and marks the report as provisional.
- **The honest-status risk.** The report has to say that five Phase 1 items are
  not implemented, that the retention command is missing, and that the manual
  acceptance was not run. It must not present them as complete.
- **The drift risk (G9).** D5(a) accepts hand-written documents whose tables were
  generated at writing time; each document records how to regenerate its table.
- **The unexecuted-procedure risk.** Backup, restore, and production deployment
  cannot be run here. The runbook has to mark them as written, not executed.
- **The preview.** The acceptance run must not rebuild `frontend/.next` in
  place, must not modify `backend/.env.development`, and must not write to the
  development database; D2(a) approves no browser pass.
- **The sandbox limits (G4).** No outbound HTTPS, no public DNS, no Playwright,
  no CI log download.
- **Dependencies.** WP0–WP11 complete; the CI workflow. D2(a) uses no browser
  pass, and D1(a) writes the report without Document 3.

### 6.8 Out of scope

- Application code, migrations, routes, dependencies, and CI changes.
- (D4(a)) The notifications API and bell, the audit-log read API and its view,
  the demo seed, the deployment artifacts, and the organization-deletion dialog
  (G13). Each is reported as incomplete.
- A pull request, a merge into `main`, or a deployment.
- The manual acceptance on a domain the owner controls, and the optional
  Playwright suite.

## 7. Not done

- No pull request, no merge into `main`, and no deployment (D8(a)).
- No application code, migration, route, schema, dependency, or CI change
  (D3(d), D4(a), D5(a)).
- No retention command and no documented `psql` procedure (D3(d)).
- The Phase 1 items of §3.4 that are not implemented stay unimplemented
  (D4(a)); the organization-deletion dialog was not added (G13).
- No browser pass against the running preview and no repeat of the WP5-B
  isolated end-to-end run (D2(a)).
- The manual acceptance on a domain the owner controls, the eight-step
  production-readiness test, and the optional Playwright smoke test were not
  run (G4).
- Backup and restore were not executed: `pg_dump` and `pg_restore` are not on
  `PATH` in this environment, although both ship with the `pgserver` bundle in
  the backend virtualenv.
- The CI result of the WP12 commit was in neither this document nor the
  completion report at WP12 (D7(a)); it is recorded in
  `docs/completion-report.md` §10 (§8.10).

## 8. Implementation record (2026-12-12)

### 8.1 What was done

| # | Package (§6.1) | Outcome |
|---|---|---|
| WP12-0 | Discovery and plan | This document. The owner approved D1–D10 on 2026-12-12. |
| WP12-1 | Fact base | Scratch files under `/tmp/wp12-scratch/`, outside the repository: the 46 routes, the 97 settings, the 40-rule catalog, the 17 tables, the dependency versions, the test inventory, the CLI help. |
| WP12-2 | `README.md` | Written; the one-line placeholder was replaced. |
| WP12-3 | `docs/architecture.md` | Written. |
| WP12-4 | `docs/security.md` | Written as a summary that refers to `docs/08` (D10(b)). |
| WP12-5 | `docs/rules.md` | Written; the 40 rule sections were produced from the catalog by `gen_rules.py`. |
| WP12-6 | `docs/api.md` | Written; the route tables, the query-parameter table, and the model appendix were produced from the application by `gen_api.py`. |
| WP12-7 | `docs/runbook.md` | Written. Every procedure that could not be executed here is marked as such. |
| WP12-8 | Acceptance run | §8.4. |
| WP12-9 | `docs/completion-report.md` | Written from the recorded results of WP12-8. |
| WP12-10 | Record and status | This section; `docs/01` §8; the two commented lines in `.env.example`. |
| WP12-11 | Final checks | §8.5. |

### 8.2 Files

New:

| File | Lines |
|---|---:|
| `docs/09-wp12-documentation-runbook-and-acceptance.md` | this file |
| `docs/architecture.md` | 391 |
| `docs/security.md` | 125 |
| `docs/rules.md` | 992 |
| `docs/api.md` | 982 |
| `docs/runbook.md` | 309 |
| `docs/completion-report.md` | 901 |

Changed:

| File | Change |
|---|---|
| `README.md` | 181 lines; it was one line |
| `docs/01-architecture-review-and-phase-1-plan.md` | Section 8 only: the status table, the numbering note, the "Not implemented" and "Not verified" lists, and the closing line |
| `.env.example` | 199 lines; six lines added: `# DB_ECHO=false` and `# TRUSTED_PROXY=false` with their notes |

Not touched: everything under `backend/app`, `backend/migrations`,
`backend/tests`, `backend/tools`, `frontend/src`, `frontend/package.json`,
`frontend/package-lock.json`, `.github/workflows/ci.yml`, and `docs/02` to
`docs/08`. `git diff --stat` lists the three modified files and no other.

### 8.3 Decisions as applied

| # | Approved | Where it is visible |
|---|---|---|
| D1(a) | The outline of §6.5; the report is provisional pending Document 3 | The note under the title of `docs/completion-report.md` and its nine sections |
| D2(a) | Local gates and suites, audits, one CI run; no browser pass, no WP5-B rerun | §8.4; §8.9; §7 |
| D3(d) | No retention code, no `psql` procedure | `docs/runbook.md` §8; `docs/completion-report.md` §6 item 3 and criterion 14 |
| D4(a) | Documentation only; the gaps are reported | §8.2; `docs/completion-report.md` §6 |
| D5(a) | Tables generated by scripts outside the repository | "Regenerating this document" in `docs/rules.md` and `docs/api.md` |
| D6(a) | `docs/01` §8; `DB_ECHO` and `TRUSTED_PROXY` as commented lines | §8.2 |
| D7(a) | The CI result is reported after the run, not in a document | §8.9; §7 |
| D8(a) | `docs/09` and `docs/completion-report.md`; one commit; no pull request, merge, or deployment | §8.2; §8.9; §7 |
| D9(a) | The runbook's open values are marked "owner to set" | `docs/runbook.md` §7 and §9 |
| D10(b) | A security summary that refers to `docs/08` | `docs/security.md` |

### 8.4 The acceptance run

Environment: Python 3.11.2 with OpenSSL 3.0.20; Node 22.22.3 and npm 10.9.8;
PostgreSQL 16.2 through `pgserver` 0.1.4 and Redis 6.2.14 through `redislite`
6.2.912183 for the tests; pytest 9.2.0, ruff 0.17.6, mypy 2.4.1, Alembic 1.20.1,
pip-audit 2.10.1, Vitest 5.1.2, Next.js 16.5.0, TypeScript 5.9.3, ESLint 9.39.5.
`CYBERSHIELD_TEST_ADMIN_URL` and `CYBERSHIELD_TEST_REDIS_URL` were not set, so
the tests started their own PostgreSQL and Redis in a temporary directory.

| # | Command | Result |
|---|---|---|
| 1 | The 33-file gate command of `docs/08` §8.5, with a pytest plugin that recorded every executed test | `800 passed, 2 warnings in 64.30s (0:01:04)`, exit 0, 18:34:55–18:36:00 UTC |
| 2 | `./.venv/bin/pytest -q --cov=app --cov-report=term-missing:skip-covered` | `1820 passed, 3 warnings in 317.73s (0:05:17)`, exit 0, 18:36:10–18:41:29 UTC; `TOTAL 7684 159 1576 80 97%`; 68 files with complete coverage |
| 3 | `./.venv/bin/ruff format --check app tools migrations tests` | `242 files already formatted`, exit 0 |
| 4 | `./.venv/bin/ruff check app tools migrations tests` | `All checks passed!`, exit 0 |
| 5 | `./.venv/bin/mypy` | `Success: no issues found in 119 source files`, exit 0 |
| 6 | `./.venv/bin/alembic check` | `No new upgrade operations detected.`, exit 0 |
| 7 | `./.venv/bin/pip-audit -r requirements.txt --strict` | `No known vulnerabilities found`, exit 0 |
| 8 | `./.venv/bin/pip-audit -r requirements-dev.txt --strict` | `No known vulnerabilities found`, exit 0 |
| 9 | `npm run lint` | exit 0 |
| 10 | `npm run typecheck` | exit 0 |
| 11 | `npm test` | `Test Files 34 passed (34)`, `Tests 270 passed (270)`, exit 0 |
| 12 | `npm audit --omit=dev --audit-level=high` | `found 0 vulnerabilities`, exit 0 |
| 13 | `npm run build`, in a copy of `frontend/` | exit 0; `Generating static pages using 1 worker (18/18)`; 21 routes, 15 static and 6 dynamic |
| 14 | `curl` against the preview | `/health/ready` answered `200` on ports 3000 and 8000; `/` answered `200` on port 3000 |

Runs 1 and 2 were run from `backend/`, runs 3 to 8 from `backend/` between
18:41:34 and 18:41:55 UTC, runs 9 to 12 from `frontend/` between 18:42:01 and
18:42:57 UTC, and run 13 between 18:43:13 and 18:43:27 UTC.

Run 1 recorded 800 results, all `passed`: no failed, skipped, or errored test.
The per-test list is in `docs/completion-report.md` §3; the records are in
`/tmp/wp12-scratch/gate_results.json`. Run 13 used a copy at
`/tmp/wp12-scratch/frontend-build`, which was removed afterwards;
`frontend/.next/BUILD_ID` was unchanged, so the running preview kept serving
its existing build.

### 8.5 Document checks

| Check | Method | Result |
|---|---|---|
| Routes | `doc_checks.py`, against the application | 46 of 46 routes are in `docs/api.md`; no extra route is named; the four deferred routes do not exist |
| Rules | `doc_checks.py`, against the catalog | 40 of 40 sections, each with its title, severity, evidence status, and version |
| Rule texts | Comparison with the catalog | Title, group, description, rationale, remediation, verification steps, and references are equal for all 40 rules |
| Settings | `doc_checks.py`, against `Settings` | 97 of 97 settings are in `.env.example` (74 active keys, 23 commented); no unknown key |
| Commands | `--help` of `app.cli`, `tools/dev_services.py`, and `alembic`; the scripts in `frontend/package.json` | Every `app.cli`, `tools/dev_services.py`, `alembic`, and `npm run` command in `README.md` and `docs/runbook.md` exists, except `python -m app.cli retention run`, which both documents name as not implemented. The documents also name `npm ci`, `npm test`, `npm start`, and `npm audit`, and the tool commands `uvicorn`, `celery`, `next start`, `pytest`, `ruff`, `mypy`, `pip-audit`, `pip install`, and `python3.11 -m venv`. `pg_dump` and `pg_restore` are not on `PATH`; both ship with the `pgserver` bundle in the backend virtualenv |
| Links | `link_secret_checks.py` | The 40 internal anchors of `docs/rules.md` resolve; there is no relative markdown link; of 316 backticked path references, 275 resolve to a file, 31 are the shorthand `docs/01` to `docs/09`, and 10 are noted in the report |
| Secrets | `link_secret_checks.py` | No private key, cloud or API token, JWT, or URL with a password; every credential in `.env.example` is `CHANGE_ME`; the eight high-entropy strings are setting names, the repository path, the branch name, and a temporary directory |
| Read-through | Each document read against the code | §8.6 |

The scripts are outside the repository and are not committed (D5(a)):
`facts.py`, `routes_dump.py`, `gen_rules.py`, `gen_api.py`,
`regen_snippet.sh`, `record_plugin.py`, `doc_checks.py`,
`link_secret_checks.py`, `gen_report.py`, and `report_template.md`, with their
outputs `facts.json`, `routes.json`, `gate_results.json`, `gate_run.log`,
`full_suite.log`, and `frontend_build.log`.

### 8.6 What the read-through corrected

| Document | Corrections |
|---|---|
| `docs/architecture.md` | The redirect and budget paragraph (six `SCAN_*` names); the fields of a report finding; the sentence on the findings of an assessment; the row-level-security paragraph (there is no `FORCE ROW LEVEL SECURITY`) and the rows for `sessions`, `organization_members`, `scan_jobs`, and `audit_logs`; the later-phase and frontend-test bullets; the WP6/WP7 mapping row |
| `docs/runbook.md` | The two worker rows (`scans,maintenance` and `reports`); the keep-alive note; the checked and not-checked configuration tables; the deletion step; the queued-scan lifetime formula; the `destination_denied` wording; the backup and restore paragraph, which now says that `pg_dump` and `pg_restore` are not installed here |
| `docs/security.md` | T1, CSRF, T5, the task limit, and the reporting statements |
| `docs/api.md` | A setting name written from memory (`SESSION_ABSOLUTE_TIMEOUT_DAYS` is the real one); the sentence on paths relative to `/api/v1`; the `{id}` shorthand for path parameters (10 occurrences); the note on the bounded observations list |
| `docs/rules.md` | Two notes that named the catalog's rationale as the risk explanation shown with a finding. The rationale is not stored on a finding and is shown in neither the interface nor the PDF |
| `README.md` | "`up` prints the two commands" (three processes are started); the list of unimplemented items, which named two gaps as roadmap items |
| `docs/01` §8 | The same split of the list: five roadmap items, then two gaps that are not roadmap items |
| `docs/completion-report.md` | The evidence of criteria 1, 6, 7, 9, 10, and 14, checked against the test files and the WP10 browser check; the summary rows |

### 8.7 The gaps of §4, after WP12

| Gap | Outcome |
|---|---|
| G1 | The report follows the outline of §6.5 and is marked provisional. Document 3 is still missing. |
| G2 | Reported. `docs/runbook.md` §8 says the command does not exist and gives no `psql` procedure; the report lists it as item 3 of its §6 and in criterion 14 (D3(d)). |
| G3 | Reported in `README.md`, `docs/01` §8, and `docs/completion-report.md` §6. |
| G4 | Reported. §7 of this document and §9 of the report list what was not run. |
| G5 | The mapping is in `docs/completion-report.md` §3.2. |
| G6 | `DB_ECHO` and `TRUSTED_PROXY` are commented lines in `.env.example`. |
| G7 | `docs/01` §8 has the WP0–WP12 table. The status line at the top of `docs/01` was left unchanged at WP12 (D6(a)) and was corrected after the closure review (§8.10). |
| G8 | Reported: `docs/completion-report.md` §6, item 19. |
| G9 | Each generated document carries a regeneration note. Nothing in the test suite compares the documents with the code (D5(a)). |
| G10 | The CI result was reported to the owner after the run (D7(a)). It is recorded in `docs/completion-report.md` §10, which was added after the WP12 commit (§8.10). |
| G11 | Reported in `README.md`, `docs/01` §8, and `docs/completion-report.md` §1 and §6 item 24. `main` is unchanged. |
| G12 | The runbook lists the four values as "owner to set" (D9(a)). |
| G13 | Reported in `README.md`, `docs/01` §8, and `docs/completion-report.md` §6 item 4. No dialog was added. |

### 8.8 Not verified, and remaining risks

- **The CI result.** One run is dispatched on the WP12 commit after it is pushed; its result is reported to the owner (D7(a), G10) and is recorded in `docs/completion-report.md` §10 (§8.10).
- **The format of the completion report** is provisional (G1).
- **The status line at the top of `docs/01`** said that WP0 to WP2 were complete and WP3 was next. D6(a) approved the update of Section 8 only. It was corrected after the closure review (§8.10).
- **The comment on `RETENTION_DATABASE_URL` in `.env.example`** said that the role is used only by `app.cli retention run`, which does not exist. D6(a) approved two commented lines only. It was corrected after the closure review (§8.10).
- **The 61 external links of `docs/rules.md`** were not fetched: this environment has no outbound access to those hosts.
- **Backup and restore** were not executed: `pg_dump` and `pg_restore` are not on `PATH` here, although both ship with the `pgserver` bundle in the backend virtualenv.
- **The frontend build ran in a copy**, not in place.
- **The gate command's file list** is the WP11 mapping (G5).
- **Three PostgreSQL server processes from earlier test runs** are still alive under `/tmp/cybershield-test-*`; the two WP12 runs started and stopped their own.
- **The documents are hand-written copies of generated tables** (G9). They are correct at this commit and drift afterwards.
- **The scratch scripts** are outside the repository and are not committed (§8.5).

### 8.9 Commit, push, and CI

The WP12 commit contains the files of §8.2 on `arena/92f5b127-shield-project`.
Its hash cannot be written in the document it contains. The commit is pushed to
the same branch. No pull request is opened, nothing is merged into `main`, and
nothing is deployed (D8(a)). One `workflow_dispatch` run of the CI workflow is
dispatched on that commit; the result is reported to the owner and is not
recorded here (D7(a)).

### 8.10 After the closure review

The Phase 1 closure review that followed WP12 found statements in the documents
that did not match the tree. A documentation-only pass after the WP12 commit
corrected them; no application code, test, migration, dependency, or
configuration value changed. The counts in §8.5 are those of the WP12 commit; the checks were re-run
on the corrected documents, and `docs/completion-report.md` §5.3 records the
re-run.

| Document | Correction |
|---|---|
| `docs/01`, status line | It said that WP0 to WP2 were complete and WP3 was next. It now says that Phase 1 is implemented through WP12. |
| `docs/01` §3 and the answer to Q2 | They said that Compose files are written for the VPS. They now say that none has been written. `docs/08` G6 quotes the earlier wording. |
| `docs/01` §5.3 | The purge is named as the operator command `python -m app.cli organizations purge`, for which no schedule is set. |
| `docs/01` §5.7 | It named `FORCE ROW LEVEL SECURITY`. The migrations enable row-level security without `FORCE`; the policies apply to the application role because it does not own the tables and cannot bypass row-level security. The feasibility spike of Section 3.1 did use `FORCE`. |
| `docs/01` §8 | The two further gaps are no longer called "not roadmap items": the deletion dialog is described as the item of §5.3, step 5. "Not verified" lists what the completion report lists. |
| `.env.example` | The comment on `RETENTION_DATABASE_URL` no longer names a command that does not exist. |
| `docs/runbook.md` §7 and §11 | The backup tools are described as present in the backend virtualenv but not on `PATH`; the downgrades are described as exercised on empty databases by `tests/db/test_migrations.py`. |
| `docs/completion-report.md` | Criterion 9 names two more test files, the commands row says which commands were checked, items 15 and 18 give the accurate reasons, and §10 records the CI result. |

The format of the completion report is still provisional: Document 3 has not
been committed.
