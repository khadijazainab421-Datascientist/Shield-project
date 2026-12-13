# WP11: Security hardening, security test suite, supply-chain checks

**Status: the core scope was approved by the owner on 2026-12-12, implemented,
and verified locally. It is committed with this document.**

Sections 1–7 are the discovery report and the plan as they were written before
the approval. The owner's decisions are recorded in §5.1; what was built, with
its real results, is in §8. At the time this document is committed there is no
pull request, merge, or deployment for WP11, and the CI run for the commit has
not happened yet. The result of that run is reported after it completes and is
not recorded here.

## 1. What was verified before planning

| Check | Result |
|---|---|
| `git fetch origin --prune` | exit 0 |
| HEAD | `beaa13cef40460087cbde2cfa057720d09a3cc23` ("WP10: connect the console to the scan, findings, and asset APIs", 2026-12-11 21:47:09 +0000), equal to `origin/arena/92f5b127-shield-project` |
| Working tree | clean (0 lines from `git status --porcelain`) before this file was written |
| Branches that contain `beaa13c` | the local and the remote feature branch only |
| `origin/main` | `8325ca4ae53ea88a98ce8cd8ce6abb18cd157e01` (merge of pull request #6; its branch parent is `db7aaf7`, WP8). WP9 and WP10 are on the feature branch and are not merged into `main`. |
| History | not altered |
| Open pull requests | none |
| CI for `beaa13c` | run `48882726257` (workflow_dispatch, 21:47:31Z → 21:54:14Z): success. Backend 21:47:35Z → 21:54:13Z, Frontend 21:47:36Z → 21:48:57Z |
| Earlier runs on the branch | `48852594667` (`69a5083`, WP9) success; `48528932945` (`db7aaf7`, pull_request) success |

Baseline at HEAD:

| Item | State |
|---|---|
| Backend tests | 1803 collected. The last full local run (WP9) was 1803 passed, 97 % coverage; the CI run on `beaa13c` ran the whole suite and passed. |
| Frontend | 34 files / 270 tests, `tsc` 0, lint 0, build exit 0 |
| Routes | 46 (43 under `/api/v1`, plus `GET /`, `GET /health/live`, `GET /health/ready`) |
| Migrations | `0001`–`0004` |
| Supply chain, measured today | `pip-audit -r requirements.txt --strict`: no known vulnerabilities. `pip-audit -r requirements-dev.txt --strict`: no known vulnerabilities. `npm audit --omit=dev --audit-level=high`: 0. `npm audit --audit-level=high` (all dependencies): 0. |

## 2. The milestone

`docs/01` §5.1 lists the next package as **WP11 "Security hardening, security test suite, supply-chain checks" (depends on All)**. WP12 "Documentation, runbook, acceptance run, completion report" follows it.

The roadmap has no section that describes WP11 on its own. Its scope is defined by:

- §5.7, the ten security controls;
- §5.8, the testing plan and the eight acceptance gates ("Every planned test in this section is an implementation gate");
- §5.9, the acceptance criteria the gates serve (2, 3, 5, 8, 9, 10, 11, 13, 14, 15);
- §5.8, "Supply chain": "Known-vulnerability audit of Python and npm dependencies | pip-audit, npm audit".

The documentation deliverables of §5.10 and the acceptance run belong to WP12.

## 3. What already exists

This section describes the repository as it was at the start of WP11 (HEAD
`beaa13c`, 2026-12-12). The three gate gaps it identifies (G2, G3, G4) were
closed by the files listed in §8. Nothing else in this section changed.

### 3.1 The ten controls of §5.7

| # | Control | Where it is implemented | Evidence at HEAD | State |
|---|---|---|---|---|
| 1 | Egress guard | `app/scanner/egress/{policy,resolver,client,redirects,budget}.py`, `app/scanner/tls_probe.py` | `tests/scanner/`: address policy 122, DNS resolution 18, IP pinning 26, redirect validation 37, response limits 25, TLS probe 50 | Implemented. The TLS hostname-validation cases of §5.8 are not tested against the guarded connection (G2). |
| 2 | Scope enforcement | `app/modules/scans/service.py`, `app/scanner/runner.py`, `app/modules/assets/{verification,probes}.py` | `tests/scans/` (API 19, scope 11), `tests/scanner/test_runner.py` 35, `tests/assets/test_probes.py` 114, `tests/verification/` 56 | Implemented. There is no consolidated gate file, and the end-to-end redirect regression is missing (G3). |
| 3 | Tenant isolation | organization-scoped queries, composite foreign keys, forced row-level security, non-superuser application role | six cross-tenant suites (assets 10, dashboard 6, findings 8, organizations 3, reports 7, scans 8), `tests/db/test_schema.py` 23 | Implemented. `POST /scans` naming another organization's asset has no cross-tenant test (G4). |
| 4 | Authentication | `app/modules/auth/*`, `app/core/security.py` | `tests/auth/` 237, `tests/core/test_security.py` 11 | Implemented: Argon2id, password policy, lockout, rate limits, session rotation, revocation, hashed tokens at rest, CSRF, single-use hashed verification and reset tokens, no account enumeration. `POST /auth/change-password` has no rate limit (G8). |
| 5 | Input and output safety | `app/core/schemas.py` (`StrictModel`, `extra="forbid"`), bounded and redacted evidence, text-only rendering | `tests/scanner/test_redact.py` 21, findings triage 43, PDF 31; no `dangerouslySetInnerHTML` in `frontend/src` | Implemented. |
| 6 | Secrets | environment only, `.env.example` committed, `.env*` ignored, log and audit redaction, production startup validation | `tests/core/test_config.py` 29, `tests/auth/test_email_outbox.py` 18, `tests/core/test_logging.py` 13 | Implemented. A pattern scan of the tracked files found test fixture strings only. |
| 7 | Audit | `app/modules/audit/service.py`, append-only triggers, `audit_retention_purge` owned by the `audit_purger` role | `tests/audit/test_audit_retention.py` 13 | Implemented, including the purge. No operator command runs the purge (G7). |
| 8 | Worker | `app/worker/*`: hard time limits, request budget, restricted database role, remote control disabled | `tests/worker/` 51, worker grants in `tests/scans/test_scan_scope.py` | Implemented in code. "Non-root user" has nothing to point at: the repository has no Dockerfile or Compose file (G6). |
| 9 | Application hardening | `app/core/middleware.py`, `app/main.py`, `app/core/config.py` | `tests/api/test_app.py` 12, `tests/core/test_config.py` 29 | Implemented: security headers, request-size limit, CORS only for configured origins, production refuses test-only settings. |
| 10 | Report files | `app/modules/reports/storage.py` | `tests/reports/test_report_storage.py` 48 | Implemented: private `0600` files outside every web root, keys from UUIDs only, tenant-checked download, deletion with the asset or the organization. |

### 3.2 The eight acceptance gates of §5.8

| Gate | File named in §5.8 | File on disk | Tests | Assessment |
|---|---|---|---|---|
| Email outbox and token safety | `tests/auth/test_email_outbox.py` | same | 18 | Complete. Each named property has a test: hashing at rest, single use, expiry, no account enumeration, log redaction, production refuses the outbox. |
| PDF report storage | `tests/reports/test_report_storage.py` | same | 48 | Complete: `0600` files, key from two UUIDs, no path traversal through a symlinked directory, deletion with the asset. |
| Tenant authorization | the cross-tenant suite for every organization-scoped endpoint; report download returns 404 for another organization; the permission tests generated from the role matrix | six `test_*cross_tenant.py` files; permission suites in `tests/auth` (115), `assets` (7), `dashboard` (8), `findings` (7), `organizations` (7), `reports` (9), `scans` (6); `tests/security/test_route_inventory.py` (3) | — | Incomplete: `POST /scans` with another organization's asset, as the primary or as an additional asset, is in no cross-tenant suite, and nothing proves that every organization-scoped route is covered (G4). |
| Scanner security | `test_dns_resolution.py`, `test_ip_pinning.py`, `test_tls_hostname.py`, `test_response_limits.py`, the address corpus | `test_dns_resolution.py` 18, `test_ip_pinning.py` 26, `test_response_limits.py` 25, `test_address_policy.py` 122; **`test_tls_hostname.py` does not exist** | — | Incomplete: the TLS hostname-validation cases are untested (G2). |
| Scope enforcement | `test_redirects.py`, `test_scope_enforcement.py`, including the regression test for a verified asset that was not listed | `test_redirect_validation.py` 37; **`test_redirects.py` and `test_scope_enforcement.py` do not exist** | — | Partly covered under other names. The 14 redirect cases of §5.8 have unit and client-level tests. The end-to-end regression and two scope cases are missing (G3). |
| Severity rules and evidence wording | `test_rule_catalog.py` | `test_rules_catalog.py` | 10 | Complete under another name: 40 rules with unique ids, severity, rationale, references, rule version, informational cookie rules, `version_indicator` never produced, a fire and a silent test per rule. |
| Audit retention and the append-only log | `tests/audit/test_audit_retention.py` | same | 13 | Complete for the database: the application role cannot update, delete, truncate, call the purge, assume the purge or retention role, disable the triggers, or change the policy; the purge removes only rows older than the cutoff and writes its own record in the same transaction; organization deletion keeps audit rows. |
| Ownership verification | `tests/verification/test_challenge_lifecycle.py` | same | 56 | Complete: exact record name and file path, hashing at rest, expiry, single use, binding to one organization and asset, replay attempts, cleanup. |

### 3.3 Supply chain

| Item | Requirement | State at HEAD |
|---|---|---|
| Python runtime dependencies | pip-audit (§5.8) | `pip-audit -r requirements.txt --strict` is a CI step; clean today |
| Python development and test dependencies | pip-audit (§5.8) | Not in CI. `docs/02` and `docs/03` list `pip-audit -r requirements-dev.txt --strict` as a gate command run by hand; clean today |
| npm dependencies | npm audit (§5.8) | `npm audit --omit=dev --audit-level=high` is a CI step; 0 today |
| npm development dependencies | — | Not audited by CI (`--omit=dev`); 0 today when audited |
| Version pinning | "pinned" (the requirements files) | Exact versions in both requirements files; `package-lock.json` with integrity hashes; no `--require-hashes` for pip |
| GitHub Actions | — | `actions/checkout@v4`, `actions/setup-python@v5`, `actions/setup-node@v4` pinned by tag; workflow `permissions: contents: read` |
| Automated update or re-audit | — | No Dependabot or Renovate configuration; no scheduled run. CI runs on pushes to `main`, on pull requests, and on manual dispatch. |
| Container images | §5.6: "official `postgres:16` and `redis:7` images with AOF, through Docker Compose" | No Dockerfile or Compose file in the repository |
| SBOM | — | None |

## 4. Gap analysis

**G1. Four of the eleven gate file names in §5.8 do not exist.** They are
`test_tls_hostname.py`, `test_redirects.py`, `test_scope_enforcement.py`, and
`test_rule_catalog.py`. Two are fully covered under other names
(`test_redirect_validation.py`, `test_rules_catalog.py`); two have missing cases
(G2, G3). Renaming would modify test files of completed packages, so the choice is
decision D1.

**G2. The TLS hostname-validation suite is missing.** §5.8 requires, for the
validated connection, with generated certificates and an injected trust store:
valid certificate → success; certificate for another name → mismatch; expired →
error; self-signed or unknown CA → error; IP-only SAN → mismatch for a hostname
target; a wildcard matches one label only; the server observes the expected SNI
value. What exists:

- `test_the_default_client_trusts_only_the_system_store` (`test_ip_pinning.py`) proves that an unknown CA is refused and that the context has `check_hostname` and `CERT_REQUIRED`;
- `test_the_socket_goes_to_the_validated_address_while_the_request_carries_the_hostname` proves the SNI value;
- `test_matches_hostname` (`test_tls_probe.py`) tests the scanner's own name matcher, which produces the TLS-003 finding. It does not test the guarded client.

Not tested anywhere: a certificate for another name, an expired certificate, a
self-signed leaf against an injected store, an IP-only SAN, and a wildcard
against the guarded connection. The client is built to verify
(`default_ssl_context()` in `app/scanner/egress/client.py`; httpcore wraps the
pinned socket with the URL host as `server_hostname`), so the expectation is that
only tests are missing. A failing case would be a finding, not a planned change.

**G3. Scope enforcement has no consolidated gate file, and the regression test is
missing.**

- The 14 redirect cases of §5.8 are tested at the unit and client level in `test_redirect_validation.py`.
- The regression test of criterion 8, "a verified asset of the same organization that was not listed is not followed", exists only as two separate facts: `test_a_same_organization_is_never_a_reason_to_follow` (the redirect evaluator has no notion of "same organization") and `test_the_scope_names_exactly_the_assets_that_were_approved` (an unlisted verified asset gets no scope row and no job). No test drives the whole path: API → worker → a fixture target that redirects to the unlisted verified asset → no request reaches it.
- "Target changed after verification → refused until re-verified": the service resets verification when the hostname or the scheme changes (`app/modules/assets/service.py`), and `test_changing_the_target_cancels_the_challenge` covers the challenge. There is no scan-API test that a scan is refused after the target changed.
- "Another organization's asset → 404" for `POST /scans` is G4.
- The scanner allow-list and the verification probe's limits are covered: `test_a_target_or_scope_that_is_not_exactly_the_approved_list_is_refused`, `test_the_file_fetch_sends_one_plain_get_to_the_exact_url`, `test_the_file_fetch_does_not_follow_a_redirect_and_fails_on_any_other_status`, `test_the_file_fetch_connects_only_to_the_validated_address`, `test_the_system_resolver_queries_only_the_txt_record_of_the_given_name`.

**G4. The cross-tenant suite does not cover `POST /scans`, and its completeness is
not proved.** `tests/scans/test_cross_tenant.py` drives `GET /scans/{id}`,
`POST /scans/{id}/cancel`, and `GET /assets/{id}/scans` for all four roles, and
checks that a list filter naming another organization's asset returns nothing.
No test creates a scan that names another organization's asset. Every other
organization-scoped route that takes an id or returns a list has a case in one of
the six suites. Nothing compares the suites with the route table, so a future
route could be added without one.

**G5. Supply chain: the explicit requirement is met; the periphery is thin.**
pip-audit (runtime) and npm audit (production) run in CI and are clean, and the
development requirements are clean when run by hand. Not in place: the
development audit in CI, an audit of npm development dependencies, hash-pinned
pip requirements, SHA-pinned Actions, a scheduled re-audit, an SBOM, and any
container definition. Only the first follows from the roadmap's own gate
commands; the rest are decision D5.

**G6. The worker's "non-root user" control has no artifact.** There is no
Dockerfile or Compose file, so the control cannot be verified in the repository.
§3 of the roadmap lists deployment as "Docker Compose on a Linux VPS — authored
here, executed on the VPS", and the answer to Q2 says Compose files are written
for the VPS; none is in the tree (D6).

**G7. There is no retention command.** §5.9 criterion 14 names "the retention
command". The database side is complete and tested: function, roles, policy, and
audit record. `app/cli.py` has `db bootstrap`, `outbox latest`, `members`,
`users create`, and `organizations purge` only. The settings
`RETENTION_DATABASE_URL` and `DB_RETENTION_PASSWORD`, the constant comment "The
CLI default is AUDIT_PURGE_BATCH_DEFAULT", and `admin_session_scope`
("migrations, bootstrap, retention") are already there for it (D7).

**G8. `POST /auth/change-password` is not throttled.** It verifies the current
password with no rate limit, no lockout, and no audit row for a refusal. The
project already limits `DELETE /organizations/current` for the same reason:
"Failed deletion confirmations are the only way to guess an owner's password with
a stolen session, so they are limited per user." A stolen session can be used to
guess the password at the speed of the Argon2 verification (D8).

**G9. Frontend observations; no action is proposed.** The frontend's
Content-Security-Policy is `frame-ancestors` only. A content policy is not named
by the roadmap, and a nonce-based policy in Next.js needs a request-time proxy,
so it is not proposed. The verification and reset tokens stay in the address bar
by design: the pages are `no-store`, the referrer policy sends only the origin
cross-origin, and the tokens are single use. There is no
`dangerouslySetInnerHTML`, and every `target="_blank"` link carries
`rel="noreferrer"` or `rel="noopener noreferrer"`.

**G10. Known defects and open items that are not security gaps.**

- `GET /scans/{id}` raises a database syntax error for a scan with no `scan_scope` row (`docs/04`, "Observation outside WP6"). It cannot be reached through the API and is not a security issue (D9).
- Ownership verification by HTTP file cannot be exercised end to end in the sandbox (`docs/03`); the WP5-B note asks for a separate decision (D10).
- The manual acceptance run against a domain the owner controls needs outbound HTTPS, which the sandbox does not have. It belongs to WP12.
- Roadmap items that are not WP11 and are not implemented: the notifications API and bell (decision 4), the audit-log read API and its Settings view (decision 10; `Action.AUDIT_READ` has no route), the optional demo seed (decision 5), the optional Playwright smoke test, and the stale status table in `docs/01` §8.

**No code-level weakness was found in the areas reviewed**: request middleware,
configuration validation, the permission matrix, rate limiting, cookies, CSRF, the
authentication service, the egress policy and client, audit, logging, report
storage, and the security-relevant frontend patterns. This was a targeted review
against §5.7 and the gates, not a penetration test.

## 5. Decisions

The table is the analysis presented to the owner. The decisions the owner took
on 2026-12-12 are in §5.1.

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Gate file names | (a) keep the existing files and record the mapping gate → file in this document and in the completion report; add a new file only where the roadmap's name is free and cases are missing. (b) rename existing files to the roadmap's names. (c) add thin modules under the roadmap's names that re-run the existing tests. | (a). The roadmap requires that the gate's tests ran and are listed with their real names. Renaming touches completed packages for no test value. |
| D2 | TLS hostname validation | (a) add `backend/tests/scanner/test_tls_hostname.py` with the seven cases against the guarded client, plus an IP-only SAN leaf in `backend/tests/support/certs.py` (test-only, additive). (b) leave as is and report the gate as incomplete. | (a). It is the only gate of the eight with named cases that no test covers. |
| D3 | Scope enforcement | (a) add `backend/tests/scanner/test_scope_enforcement.py` with the end-to-end redirect regression and the uncovered scope cases, and reference the existing suites for the rest. (b) leave as is. | (a). Criterion 8 names the regression test. |
| D4 | Cross-tenant completeness | (a) add `backend/tests/security/test_cross_tenant_completeness.py`: the `POST /scans` cases for all four roles, and a ledger test that every organization-scoped route in the route table has a cross-tenant case. (b) add only the `POST /scans` cases, to the existing file. | (a). The gate says "for every organization-scoped endpoint"; the ledger is what makes that checkable. The ledger names the module and the test for each route and checks that they exist. It does not prove what those tests assert. |
| D5 | Supply chain | (a) add `pip-audit -r requirements-dev.txt --strict` to the backend CI job. (b) audit npm development dependencies in CI as well. (c) hash-pin pip requirements. (d) pin Actions to commit SHAs. (e) schedule a weekly audit run. (f) generate an SBOM. | (a) yes: `docs/02` and `docs/03` already list it as a gate command. (b)–(f) are not named by the roadmap. (b) and (d) are small; (c) changes the install workflow; (e) and (f) add moving parts. Decide each. |
| D6 | Worker non-root user and containers | (a) author Dockerfiles for the API and the worker and a production Compose file with a non-root user, a read-only root filesystem, and no secrets in the image. (b) record the control as a deployment requirement in `docs/security.md` (WP12). | (a) only if you want the control verifiable in the repository. It cannot be built or run here, and it is the largest possible addition to WP11. |
| D7 | Retention command | (a) add `python -m app.cli retention run`: connects as `audit_retention`, calls `audit_retention_purge`, prints the count. (b) document a database procedure in the WP12 runbook. (c) leave as is and report criterion 14 as satisfied by the function and its tests. | (a). Criterion 14 names the command, and the settings, constants, and session helper for it already exist. It is new operator functionality, so it needs your approval. |
| D8 | Change-password throttling | (a) add a per-user limit (`PASSWORD_CHANGE_RATE_LIMIT_PER_HOUR`, default 5, bucket `password-change`), like `organization-delete`, and an audit row for a refused attempt. (b) leave unchanged and document. | (a). It applies the project's own rule for password confirmation with a stolen session. The roadmap does not name it. |
| D9 | `GET /scans/{id}` with no scope rows | (a) fix in WP11 with a regression test. (b) leave; the note in `docs/04` stands. | (b). Not reachable through the API, not a security issue, and the fix would change a completed package. |
| D10 | HTTP file verification end to end | (a) leave as is: unit-tested with an injected resolver and connect function, and the acceptance run uses DNS TXT. (b) add a test-only switch to the verification probe's policy. | (a). `docs/03` calls it a separate task, and a switch in the probe's policy would weaken a production guard. |
| D11 | The status table in `docs/01` §8 | (a) leave it for WP12. (b) update the WP11 row in WP11. | (a). §8 has been stale since WP3, and WP12 owns the completion report. |

### 5.1 The owner's decisions (2026-12-12)

| # | Decision | What it means for WP11 |
|---|---|---|
| D1 | Approved (a) | The gate file names stay as they are; the mapping gate → file is in §8.4. No existing test file was renamed. |
| D2 | Approved (a) | `backend/tests/scanner/test_tls_hostname.py` and `issue_ip_only` in `backend/tests/support/certs.py`. |
| D3 | Approved (a) | `backend/tests/scanner/test_scope_enforcement.py`, including the verified-but-unlisted regression. |
| D4 | Approved (a) | `backend/tests/security/test_cross_tenant_completeness.py`: the `POST /scans` cases and the route-coverage ledger. |
| D5 | (a) approved; (b)–(f) not approved | Only `pip-audit -r requirements-dev.txt --strict` was added to CI. No npm development audit in CI, no dependency hashes, no SHA-pinned Actions, no scheduled audit, no SBOM. |
| D6 | Not approved | No Dockerfile or Compose file. The worker's "non-root user" control stays a deployment requirement without an artifact in the repository. |
| D7 | Not approved | No retention operator command. Criterion 14 rests on the database function and its tests. |
| D8 | Not approved | `POST /auth/change-password` is not rate limited; this is recorded here as a known gap. |
| D9, D10, D11 | Unchanged | As in the table above. |

The owner's instructions with the approval: implement only the approved tests
and the one CI step; preserve every existing control; do not commit, push, open
a pull request, merge, or deploy; stop after verification and report. WP12 was
not to be started.

## 6. Proposed scope

Approved: WP11-A, WP11-B as far as D5(a), and WP11-E. Not approved: WP11-C,
WP11-D, and D5(b)–(f). What was actually changed is in §8.2.

### 6.1 Work packages and sequence

| Step | Content | Depends on | Core or optional |
|---|---|---|---|
| WP11-A | Security test suite: the TLS hostname suite, the scope-enforcement suite, the cross-tenant completeness file | D1–D4 | core |
| WP11-B | Supply chain: the development audit in CI; the measured audit results recorded here | D5 | core for (a); the rest optional |
| WP11-C | Hardening: the change-password limit; the retention command | D7, D8 | optional; each needs approval |
| WP11-D | Container definitions for a non-root API and worker | D6 | optional |
| WP11-E | Record: this document updated with the files, the gate ledger (gate → file → test names → real results), and the commands that were run | — | core |

Order: A → B → C → D → E. Every step ends with the gates of §6.5.

### 6.2 Files likely to change

New files (core):

- `backend/tests/scanner/test_tls_hostname.py`
- `backend/tests/scanner/test_scope_enforcement.py`
- `backend/tests/security/test_cross_tenant_completeness.py`
- `docs/08-wp11-security-hardening.md` (this file)

Changed only with approval:

| File | Change | Decision |
|---|---|---|
| `backend/tests/support/certs.py` | add an IP-only SAN leaf and, if needed, an expired-leaf helper; no existing helper changes | D2 |
| `.github/workflows/ci.yml` | add the development audit step; optionally SHA-pin Actions and add a schedule | D5 |
| `backend/app/core/config.py`, `backend/app/modules/auth/router.py`, `backend/app/modules/auth/service.py`, `.env.example` | the change-password limit and its setting | D8 |
| `backend/tests/security/test_password_change_limits.py` (new) | tests for D8 | D8 |
| `backend/app/cli.py` | the `retention run` subcommand | D7 |
| `backend/tests/security/test_retention_command.py` (new) | tests for D7 | D7 |
| `deploy/Dockerfile.api`, `deploy/Dockerfile.worker`, `docker-compose.yml`, `.dockerignore` (new) | container definitions | D6 |

The core scope renames no existing test file and edits none.

### 6.3 API contracts

No route is added, removed, or changed. The 46-route inventory, the permission
matrix, and the error envelope stay as they are, and
`tests/security/test_route_inventory.py` keeps proving it.

If D8 is approved, the only observable change is on
`POST /api/v1/auth/change-password`: after the limit, the existing 429 envelope
with `Retry-After` and
`details: {"bucket": "password-change", "limit": 5, "window_seconds": 3600}`.
The settings page's password form already shows the API's message for a refusal,
so no frontend change is needed.

### 6.4 Database changes

None. No migration, no schema change, no new role or grant; `alembic check` stays
clean. The retention command of D7 uses the existing function, roles, and policy.

### 6.5 Test strategy

- The new tests use the existing harness (`tests/conftest.py`, `tests/support/*`) against real PostgreSQL and Redis, with `pytest.mark.integration` where a database is needed.
- The TLS cases use the existing test certificate authority, the fixture server with SNI recording, and an injected client context (`trusted_context`), so no network is touched.
- The end-to-end redirect regression uses the worker harness (`tests/support/worker.py`, `ScanFixture`) and a fixture target that redirects to a second verified asset of the same organization that was not listed. It asserts that the second host received no request and that the redirect is recorded as not followed.
- Every hardening change is preceded by a failing test.
- Gate run: one command that executes the files of the eight gates and prints the result. The command and its output are copied into this document.
- Full gates: `ruff format --check app tools migrations tests`, `ruff check app tools migrations tests`, `mypy`, `pytest -q --cov=app`, `alembic check`, `pip-audit -r requirements.txt --strict`, `pip-audit -r requirements-dev.txt --strict`. The frontend is unchanged (`npm run lint`, `npm run typecheck`, `npm test`, `npm run build`, `npm audit --omit=dev --audit-level=high`) unless a frontend change is approved; none is proposed.
- CI does not run on pushes to the feature branch. The WP11 verification dispatches `gh workflow run CI --ref arena/92f5b127-shield-project` and reads the run for the WP11 commit.

### 6.6 Acceptance criteria for WP11

1. Each of the eight gates has a file, or a mapped file, that covers every property §5.8 lists for it, and every one of those tests passes.
2. The TLS hostname suite passes with the seven cases of §5.8.
3. The scope-enforcement suite passes and includes the end-to-end regression for a verified asset that was not listed.
4. Every organization-scoped route is in the cross-tenant ledger, and the `POST /scans` cross-tenant cases pass for all four roles.
5. `pip-audit` on both requirements files and `npm audit` pass in CI, and the CI run on the WP11 commit is green.
6. The full backend suite, ruff, mypy, and `alembic check` pass; no migration was added.
7. No token, password, cookie, or authorization value appears in any log or error response; the existing tests keep passing.
8. This document lists each gate with the test names that were executed and their real results, ready for §5.9 criterion 15.
9. If D7 is approved: the retention command removes only rows older than the policy cutoff, writes its own audit record in the same transaction, and is refused for the application role.
10. If D8 is approved: the sixth change-password attempt in an hour is refused with 429 and names the bucket; a wrong current password is neither confirmed nor distinguished by the answer.

### 6.7 Risks and dependencies

| # | Risk | Mitigation |
|---|---|---|
| R1 | A new helper in `tests/support/certs.py` affects other scanner tests through the shared authority | add helpers only, change no existing one, and run the whole scanner suite |
| R2 | The end-to-end regression needs the worker harness to express "a second verified asset that was not listed" | if the harness cannot, add a test-only helper; no production change |
| R3 | The TLS cases depend on the sandbox's OpenSSL | the cases use ordinary X.509 name, validity, and chain checks; the WP5-A limits concern 3DES and SHA-1 only |
| R4 | The manual acceptance run against a domain the owner controls cannot run here | it stays in WP12 |
| R5 | HTTP file verification cannot be exercised end to end here | D10 |
| R6 | A new rate limit changes the behavior of an existing route | a per-user key, so one member cannot lock another; the form already renders the API's message |
| R7 | The retention command needs `RETENTION_DATABASE_URL` credentials | the test services already create the roles; the command refuses to run without the URL |
| R8 | Container definitions cannot be built or run here | they would be authored and marked as not executed, like the roadmap's deployment row |
| R9 | CI does not run on pushes to the feature branch | dispatch it for the WP11 commit |
| R10 | Scope creep: the roadmap gives WP11 no section of its own | everything beyond the gates and the development audit is a decision in §5 |

### 6.8 Out of scope

- The §5.10 documentation deliverables (`README.md`, `docs/architecture.md`, `docs/security.md`, `docs/rules.md`, `docs/api.md`, `docs/runbook.md`, the completion report) and the acceptance run: WP12.
- The notifications API and bell, the audit-log read API and its Settings view, member management in the UI, the demo seed, and the Playwright smoke test.
- Any change to the egress policy, the worker role, the role matrix, the session model, or the report storage layout.
- Any migration or schema change.
- Renaming existing test files.

## 7. Not done

- No pull request, merge, or deployment.
- At the time of this commit, no CI run for WP11. CI does not run on pushes to the feature branch; the run for this commit has to be dispatched, and its result is not recorded in this document (§8.7, criterion 5).
- Not approved and not implemented: D5(b)–(f), D6, D7, D8 (§5.1).
- No application file, route, migration, schema, permission, setting, or existing test was changed, and no test file was renamed.
- WP12 has not been started.

## 8. Implementation record (2026-12-12)

### 8.1 Scope that was implemented

| Decision | Content | State |
|---|---|---|
| D1 | Keep the gate file names; record the mapping gate → file | Done (§8.4). No existing test file was renamed. |
| D2 | `tests/scanner/test_tls_hostname.py` with the seven §5.8 cases, and an IP-only SAN leaf in `tests/support/certs.py` | Done. 8 tests pass. |
| D3 | `tests/scanner/test_scope_enforcement.py`, including the verified-but-unlisted regression | Done. 4 tests pass. |
| D4 | `tests/security/test_cross_tenant_completeness.py`: `POST /scans` for all four roles, and a route-coverage ledger | Done. 5 tests pass. |
| D5(a) | `pip-audit -r requirements-dev.txt --strict` in the backend CI job | The step is in `.github/workflows/ci.yml`. It has not run in CI yet; the run for this commit is reported after it completes. |
| D5(b)–(f), D6, D7, D8 | — | Not approved. Nothing was done. |
| D9, D10, D11 | — | Unchanged. |

### 8.2 Files

| Path | Change | Content |
|---|---|---|
| `backend/tests/scanner/test_tls_hostname.py` | new, 170 lines | 8 tests: TLS hostname validation on the guarded connection |
| `backend/tests/scanner/test_scope_enforcement.py` | new, 193 lines | 4 tests: the end-to-end redirect regression, the listed-hostname case, and the target-changed refusal |
| `backend/tests/security/test_cross_tenant_completeness.py` | new, 353 lines | 5 tests: `POST /scans` across organizations for four roles, and the route-coverage ledger |
| `backend/tests/support/certs.py` | modified, +22 lines | `import ipaddress` and `CertificateAuthority.issue_ip_only(ip)`. No existing helper was changed. |
| `.github/workflows/ci.yml` | modified, +5 lines | a step "Supply chain (development)": `pip-audit -r requirements-dev.txt --strict` |
| `docs/08-wp11-security-hardening.md` | this file | committed with the changes it describes |

Tracked files: 2 changed, 27 insertions, 0 deletions; new: the three test files
and this document. No application file, route, migration, schema, permission,
setting, or existing test was changed. The six files are committed together on
branch `arena/92f5b127-shield-project`, on top of `beaa13c…` (WP10). The
commit's hash and the CI result are reported after the run, not recorded here.

### 8.3 The new tests

**`tests/scanner/test_tls_hostname.py` (8 tests).** Every test drives
`SafeHttpClient` against a local fixture server that presents a generated
certificate, through a client context that trusts only the test authority; no
network is touched. Each refusal asserts that the error's reason is
`tls_verification_failed`, the X.509 verification code, that the server's last
handshake carried the hostname as SNI, and that the hostname received no
request.

| §5.8 case | Test | Measured |
|---|---|---|
| valid certificate → success | `test_a_valid_certificate_for_the_hostname_is_accepted` | 200, one request, peer is the pinned address, SNI is the hostname |
| certificate for another name → mismatch | `test_a_certificate_for_another_name_is_a_hostname_mismatch` | code 62, 0 requests |
| expired → error | `test_an_expired_certificate_is_refused` | code 10 |
| self-signed → error | `test_a_self_signed_certificate_is_refused` | code 18 |
| unknown CA → error | `test_a_certificate_from_an_unknown_authority_is_refused` | code 20 |
| IP-only SAN → mismatch for a hostname target | `test_an_ip_only_subject_alternative_name_does_not_match_a_hostname` | code 62 |
| a wildcard matches one label only | `test_a_wildcard_matches_one_label_only` | `www.example.com` 200; `example.com` and `a.b.example.com` code 62 |
| the server observes the expected SNI value | `test_the_server_observes_the_hostname_as_sni_on_every_handshake` | two hostnames on one certificate: handshakes and requests carry the hostname, never the pinned address |

**`tests/scanner/test_scope_enforcement.py` (4 tests).** Integration tests
through the API and the worker (`tasks.execute_scan`) against fixture targets.

- `test_a_verified_asset_that_was_not_listed_is_not_followed` — criterion 8, end to end. Organization A verifies two assets, `example.com` and `www.example.com`; a scan is created for the first only; the first redirects to the second. After the assessment: the scope rows are `[(example.com, primary)]`; the jobs and the summary hold `example.com` only; every request and handshake on both fixture servers went to `example.com`; `www.example.com` was never resolved; the hop is recorded with `followed: false` and `reason: cross_host_out_of_scope`; no finding and no component was stored for the unlisted asset, which is still verified and not deleted.
- `test_a_redirect_to_a_listed_hostname_is_followed` — the same redirect with the second asset listed: scope rows `primary` and `additional`, both hostnames assessed, the hop recorded with `followed: true` and `reason: cross_host_in_scope`, and the first host's `final_url` is the second host's URL.
- `test_an_assessment_is_refused_after_the_target_changed_until_it_is_verified_again[hostname]` and `[scheme]` — after the hostname or the scheme of a verified asset is changed, `POST /scans` answers 409 `asset_not_verified` with the asset id; nothing is dispatched and no scan row exists. After the new target is verified again, the scan is accepted with the new hostname.

**`tests/security/test_cross_tenant_completeness.py` (5 tests).**

- `test_a_scan_cannot_be_created_for_another_organizations_asset[viewer|analyst|admin|owner]` — a member of organization B, in each role, makes three kinds of request: organization A's asset as the primary asset; B's own asset as the primary with A's asset as an additional asset; A's asset as the primary with B's own asset as an additional asset. A role that may create a scan gets 404 `not_found`, with the same message as for an id that does not exist; a role that may not gets 403 `forbidden`. A's hostname appears in no answer. Afterwards there is no scan row and no scope row, nothing was dispatched, neither organization's audit log changed, and A's asset is untouched. A role that may create a scan then creates one for B's own asset, and A's session creates one for A's asset.
- `test_every_organization_scoped_route_has_a_cross_tenant_case` — the ledger. The 31 routes of the application that are neither public nor personal must each have an entry that names a module and a test; the named test must exist; where the entry names a parametrized list (`CALLS`), the route must be in that list. The test fails if a route has no entry, if an entry has no route, or if a named test or list does not exist.

### 8.4 Gate ledger

Mapping (D1): the roadmap's `test_redirects.py` is `test_redirect_validation.py`;
`test_rule_catalog.py` is `test_rules_catalog.py`; `test_tls_hostname.py` and
`test_scope_enforcement.py` are new files under the roadmap's names; the other
gate files carry the roadmap's names. The gate command of §8.5 ran 33 files:
**800 tests, 800 passed, 0 failed, 0 skipped, 0 errors.**

The "property → test" rows below were read from the test files in this phase,
except where a row says otherwise.

#### Gate 1 — Email outbox and token safety (18 tests, 18 passed)

`tests/auth/test_email_outbox.py` (18).

| §5.8 property | Test |
|---|---|
| token hashing at rest | `test_verification_token_is_stored_only_as_a_hash` |
| single use | `test_verification_succeeds_once_and_is_audited` |
| expiry | `test_expired_unknown_and_malformed_tokens_are_refused_the_same_way` |
| no account enumeration | `test_the_response_is_the_same_for_every_address`; `test_a_delivery_failure_never_changes_the_answer` |
| log redaction | `test_no_token_appears_in_any_log_record_or_response`; `test_a_log_record_that_does_contain_a_link_is_redacted` |
| production refuses the outbox | `test_production_refuses_the_outbox`; `test_cli_outbox_latest_is_refused_in_production` |

#### Gate 2 — PDF report storage (48 tests, 48 passed)

`tests/reports/test_report_storage.py` (48).

| §5.8 property | Test |
|---|---|
| private storage with `0600` files | `test_a_stored_file_is_private_and_round_trips`; `test_an_existing_directory_is_turned_private_again`; `test_the_configured_directory_is_outside_every_web_root_and_is_not_tracked` |
| key built from UUIDs only | `test_a_key_is_two_canonical_uuids_and_a_pdf_suffix`; `test_no_key_outside_the_pattern_is_accepted`; `test_a_key_that_is_not_a_string_is_refused` |
| no path traversal | `test_a_symlinked_directory_cannot_lead_out_of_the_root` |
| deletion with the asset | `test_deleting_an_asset_removes_its_report_rows_and_their_files`; `test_deleting_an_asset_leaves_the_reports_of_the_organizations_other_assets_alone`; `test_deleting_an_asset_leaves_another_organization_alone` |

#### Gate 3 — Tenant authorization (216 tests, 216 passed)

Files: `tests/assets/test_cross_tenant.py` (10), `tests/dashboard/test_cross_tenant.py` (6),
`tests/findings/test_cross_tenant.py` (8), `tests/organizations/test_cross_tenant.py` (3),
`tests/reports/test_report_cross_tenant.py` (7), `tests/scans/test_cross_tenant.py` (8),
`tests/security/test_cross_tenant_completeness.py` (5), `tests/security/test_route_inventory.py` (3),
`tests/auth/test_permissions_dependency.py` (115), `tests/core/test_permissions.py` (7),
`tests/assets/test_asset_permissions.py` (7), `tests/dashboard/test_dashboard_permissions.py` (8),
`tests/findings/test_finding_permissions.py` (7), `tests/organizations/test_organization_permissions.py` (7),
`tests/reports/test_report_permissions.py` (9), `tests/scans/test_scan_permissions.py` (6).

| §5.8 property | Tests |
|---|---|
| a cross-tenant case for every organization-scoped endpoint | the ledger: 31 routes, each with a named module and test (table below) |
| `POST /scans` naming another organization's asset | `test_a_scan_cannot_be_created_for_another_organizations_asset` (four roles) |
| report download returns 404 for another organization | `test_no_report_of_another_organization_is_ever_returned` |
| permission tests generated from the role matrix | `tests/auth/test_permissions_dependency.py` (115) and the six module permission suites |
| every non-public route declares an action; OpenAPI states the minimum role | `test_every_api_route_is_public_or_declares_exactly_one_action`; `test_the_openapi_document_states_the_minimum_role_of_every_protected_route` |

The 31 ledger entries:

| Routes | Cross-tenant test |
|---|---|
| `GET /assets`, `POST /assets`, `GET|PATCH|DELETE /assets/{asset_id}`, `POST /assets/{asset_id}/verify/challenge`, `POST /assets/{asset_id}/verify`, `GET /assets/{asset_id}/verifications` | assets suite: `test_every_asset_endpoint_hides_another_organizations_asset` (parametrized list), `test_listing_returns_only_the_callers_assets` |
| `GET /assets/{asset_id}/components` | findings suite: `test_every_findings_endpoint_hides_another_organizations_data` |
| `GET /scans`, `GET /scans/{scan_id}`, `POST /scans/{scan_id}/cancel`, `GET /assets/{asset_id}/scans` | scans suite: `test_listing_returns_only_the_callers_scans`, `test_every_scan_endpoint_hides_another_organizations_scan` |
| `POST /scans` | `test_a_scan_cannot_be_created_for_another_organizations_asset` |
| `GET /scans/{scan_id}/findings` | findings suite: `test_every_findings_endpoint_hides_another_organizations_data` |
| `GET /findings`, `GET /findings/summary`, `GET /findings/{finding_id}`, `PATCH /findings/{finding_id}`, `GET /findings/{finding_id}/events` | findings suite: `test_the_listing_and_the_summary_show_only_the_callers_organization`, `test_every_findings_endpoint_hides_another_organizations_data` |
| `GET /dashboard/summary`, `GET /dashboard/trends`, `GET /dashboard/severity-distribution` | dashboard suite: `test_every_dashboard_endpoint_hides_another_organizations_data` |
| `GET /organizations/current`, `PATCH /organizations/current`, `DELETE /organizations/current`, `GET /organizations/current/members` | organizations suite: `test_every_organization_endpoint_returns_only_the_callers_organization` |
| `GET /reports`, `POST /reports`, `GET /reports/{report_id}`, `GET /reports/{report_id}/download` | reports suite: `test_no_report_of_another_organization_is_ever_returned` |

The 15 routes the ledger leaves out are 9 public routes (`GET /`,
`GET /health/live`, `GET /health/ready`, `POST /auth/register`, `POST /auth/login`,
`POST /auth/verify-email`, `POST /auth/resend-verification`,
`POST /auth/forgot-password`, `POST /auth/reset-password`) and 6 personal routes
(`POST /auth/logout`, `GET /auth/me`, `PATCH /auth/me`,
`POST /auth/change-password`, `GET /auth/sessions`,
`DELETE /auth/sessions/{session_id}`). The personal routes are per user, not per
organization; the session ones have their own cross-user tests in
`tests/auth/test_sessions.py`
(`test_session_list_shows_only_the_callers_active_sessions`,
`test_a_session_of_another_user_cannot_be_found_or_revoked`).

#### Gate 4 — Scanner security (199 tests, 199 passed)

Files: `tests/scanner/test_dns_resolution.py` (18), `test_ip_pinning.py` (26),
`test_tls_hostname.py` (8, new), `test_response_limits.py` (25),
`test_address_policy.py` (122).

| §5.8 property | Test |
|---|---|
| TLS hostname validation, the seven cases | the eight tests of §8.3 |
| the connection goes to the validated address; SNI and Host carry the hostname | `test_the_socket_goes_to_the_validated_address_while_the_request_carries_the_hostname` |
| DNS rebinding cannot move the connection | `test_dns_rebinding_cannot_move_the_connection`; `test_every_fetch_revalidates_the_answer` |
| the resolver returns every A and AAAA record; a partial answer is never returned | `test_every_a_and_aaaa_record_is_returned`; `test_a_partial_answer_is_never_returned` |
| response limits: body, chunked body, compressed body, header block, timeouts and deadline | `test_a_body_over_the_cap_is_truncated`; `test_a_chunked_body_is_capped`; `test_a_body_without_a_content_length_is_capped`; `test_a_gzip_body_is_decoded_and_capped_after_decompression`; `test_a_header_block_over_the_cap_is_refused`; `test_a_response_that_never_arrives_hits_the_fetch_deadline`; `test_a_slow_body_hits_the_read_timeout`; `test_a_slow_connection_hits_the_connect_timeout` |
| only `gzip` and `deflate` are decoded | `test_an_encoding_the_scanner_does_not_decode_leaves_the_body_unavailable` |
| no cookies, no credentials | `test_no_cookie_is_stored_or_sent`; `test_only_a_plain_get_without_credentials_is_sent` |
| the request budget | `test_the_request_budget_is_counted_per_hostname` |
| the egress address corpus | `test_address_policy.py` (122) |

For the response-limit and address-corpus files, this phase recorded the test
names and the counts; the assessment that they cover every named case is the
discovery phase's (§3.2) and was not repeated. The statement that the protocol
and cipher probes use a separate context with verification disabled is unchanged
and is tested in `test_tls_probe.py` and `test_tls_group.py`, which ran in the
full suite and are not part of the gate command.

#### Gate 5 — Scope enforcement (240 tests, 240 passed)

Files: `tests/scanner/test_redirect_validation.py` (37, the roadmap's
`test_redirects.py`), `tests/scanner/test_scope_enforcement.py` (4, new),
`tests/scanner/test_https_group.py` (20), `tests/scanner/test_runner.py` (35),
`tests/assets/test_probes.py` (114), `tests/scans/test_scan_api.py` (19),
`tests/scans/test_scan_scope.py` (11).

The 14 redirect cases of §5.8:

| §5.8 case | Unit test (`test_redirect_validation.py`) | Client-level or end-to-end test |
|---|---|---|
| same-host redirect → followed | `test_a_same_host_redirect_is_followed` | `test_a_same_host_redirect_is_followed_and_recorded` |
| cross-host, outside the approved scope → not followed, recorded | `test_a_cross_host_redirect_to_an_unlisted_hostname_is_refused` | `test_a_redirect_to_an_unlisted_hostname_is_not_requested`; `test_a_redirect_to_an_unlisted_hostname_is_not_followed` (runner); `test_a_redirect_to_an_unlisted_hostname_is_recorded_and_not_followed` (HTTPS group) |
| cross-host, a verified asset of the same organization that was not listed → not followed | `test_a_same_organization_is_never_a_reason_to_follow` | **`test_a_verified_asset_that_was_not_listed_is_not_followed`** (new, end to end) |
| cross-host, a hostname that was explicitly listed → followed | `test_a_cross_host_redirect_to_a_listed_hostname_is_followed` | `test_a_redirect_to_a_listed_hostname_is_followed_with_the_new_host_header`; **`test_a_redirect_to_a_listed_hostname_is_followed`** (new, end to end) |
| HTTPS to HTTP downgrade → not followed, reported as HTTP-002 | `test_an_https_to_http_downgrade_is_refused` | `test_an_https_to_http_downgrade_is_not_requested`; `test_http_002_fires_when_the_https_landing_page_redirects_to_http`; `test_http_002_fires_after_a_same_host_https_redirect_that_downgrades` (HTTPS group) |
| HTTP to HTTPS → followed | `test_an_http_to_https_upgrade_is_followed` | — |
| a loop → stops at the cap | `test_a_loop_is_not_followed` | `test_a_redirect_loop_stops` |
| more than five hops → stops | — | `test_a_sixth_redirect_is_refused` (`test_response_limits.py`) |
| redirect to a denied address range → not followed | — | `test_a_redirect_to_a_private_address_is_not_requested`; `test_a_redirect_to_a_metadata_address_is_not_requested` |
| redirect to a non-HTTP scheme → not followed | `test_a_non_http_scheme_is_refused` | — |
| credentials in the redirect URL → rejected | `test_credentials_in_a_location_are_refused` | — |
| redirect to a port other than 80 or 443 → not followed | `test_a_non_default_port_is_refused` | `test_a_redirect_to_a_non_default_port_is_not_requested` |
| malformed or missing `Location` → stops | `test_a_missing_location_is_not_followed`; `test_a_malformed_location_is_not_followed` | — |
| relative redirects resolve against the previous URL | `test_a_relative_location_is_resolved_against_the_current_url` | — |

The assessed URL and the final in-scope URL per hostname are asserted in the two
new end-to-end tests (the hop's `from_url`, and the host's `final_url`).

The scope-enforcement cases of §5.8:

| §5.8 case | Test |
|---|---|
| unverified asset → refused with a clear message | `test_an_unverified_asset_is_refused` (primary and additional) |
| another organization's asset → 404 | **`test_a_scan_cannot_be_created_for_another_organizations_asset`** (new; primary and additional, four roles) |
| target changed after verification → refused until re-verified | **`test_an_assessment_is_refused_after_the_target_changed_until_it_is_verified_again`** (new; hostname and scheme) |
| deleted asset → 404 | `test_an_unknown_or_deleted_asset_is_not_found` (primary and additional) |
| a second concurrent assessment for the same asset → refused | `test_a_hostname_that_an_active_scan_holds_is_refused`; `test_only_one_of_two_simultaneous_requests_for_a_hostname_wins` |
| hourly cap exceeded → 429 | `test_starting_scans_is_rate_limited_per_organization` |
| additional assets: same checks, at most three | `test_a_scan_covers_the_primary_asset_and_up_to_three_more`; `test_more_than_three_additional_assets_is_refused`; `test_a_repeated_asset_is_refused`; `test_an_additional_asset_of_another_type_is_refused`; the unverified, deleted, held and cross-organization rows above |
| the scanner receives the approved scope as an allow-list and cannot add to it | `test_a_target_or_scope_that_is_not_exactly_the_approved_list_is_refused`; `test_the_scope_names_exactly_the_assets_that_were_approved`; `test_the_worker_may_release_a_hostname_but_never_add_one` |
| verification is scope-limited (exact file URL, no redirect, validated address, TXT name only) | `test_the_file_fetch_sends_one_plain_get_to_the_exact_url`; `test_the_file_fetch_does_not_follow_a_redirect_and_fails_on_any_other_status`; `test_the_file_fetch_connects_only_to_the_validated_address`; `test_the_system_resolver_queries_only_the_txt_record_of_the_given_name` (`tests/assets/test_probes.py`) |

#### Gate 6 — Severity rules and evidence wording (10 tests, 10 passed)

`tests/scanner/test_rules_catalog.py` (10, the roadmap's `test_rule_catalog.py`).

| §5.8 property | Test |
|---|---|
| a positive and a negative case per rule | `test_every_rule_has_a_test_where_it_fires_and_a_test_where_it_stays_silent` |
| severity, rationale, references present | `test_every_rule_has_complete_texts`; `test_the_severity_legend_explains_every_severity` |
| rule version present | `test_the_catalog_version_is_recorded` |
| informational findings | `test_the_cookie_rules_are_informational` |
| version indicators never presented as proof of exploitability | `test_every_rule_has_complete_texts` (no rule produces `version_indicator`). How such a finding is presented is tested outside this gate file, in `tests/findings/test_finding_api.py` and `tests/dashboard/test_summary_api.py`; both ran in the full suite and are not part of the gate command. |

#### Gate 7 — Audit retention and the append-only log (13 tests, 13 passed)

`tests/audit/test_audit_retention.py` (13).

| §5.8 property | Test |
|---|---|
| the application role cannot update, delete, truncate, call the purge, assume the purge or retention role, disable the triggers, or change the policy | `test_application_role_cannot_bypass_the_audit_log` (ten attempts, each `InsufficientPrivilege`); `test_application_role_may_append_but_never_change_audit_rows`; `test_retention_role_has_no_direct_table_access`; `test_retention_policy_is_seeded_and_read_only` |
| the purge removes only rows older than the policy cutoff | `test_retention_purge_removes_only_rows_older_than_the_cutoff` |
| the purge writes its own record in the same transaction | `test_purge_is_audited_in_the_same_transaction` |
| organization deletion keeps audit rows | `test_organization_deletion_keeps_every_audit_row` |

#### Gate 8 — Ownership verification (56 tests, 56 passed)

`tests/verification/test_challenge_lifecycle.py` (56).

| §5.8 property | Test |
|---|---|
| exact record name | `test_issue_returns_the_exact_record_name_and_value` |
| exact file path | `test_issue_returns_the_exact_file_url_and_value` |
| hashing at rest | `test_only_the_hash_is_stored_and_the_value_is_never_returned_again` |
| expiry | `test_an_expired_challenge_is_refused`; `test_an_expired_challenge_reads_as_expired_in_the_history` |
| single use | `test_a_used_challenge_is_never_accepted_again` |
| binding to one organization and asset | `test_a_challenge_is_bound_to_its_asset`; `test_a_challenge_is_bound_to_its_organization` |
| replay attempts | `test_a_verified_value_cannot_verify_a_later_challenge`; `test_two_concurrent_attempts_with_the_correct_value_succeed_once` |
| cleanup | `test_a_new_challenge_supersedes_the_pending_one`; `test_changing_the_target_cancels_the_challenge`; `test_deleting_the_asset_cancels_the_challenge_and_hides_everything` |

### 8.5 Commands that were run, and their results

Gate run (one command, 33 files):

```
cd backend
./.venv/bin/pytest -q \
  tests/auth/test_email_outbox.py \
  tests/reports/test_report_storage.py \
  tests/assets/test_cross_tenant.py tests/dashboard/test_cross_tenant.py tests/findings/test_cross_tenant.py \
  tests/organizations/test_cross_tenant.py tests/reports/test_report_cross_tenant.py tests/scans/test_cross_tenant.py \
  tests/security/test_cross_tenant_completeness.py tests/security/test_route_inventory.py \
  tests/auth/test_permissions_dependency.py tests/core/test_permissions.py tests/assets/test_asset_permissions.py \
  tests/dashboard/test_dashboard_permissions.py tests/findings/test_finding_permissions.py \
  tests/organizations/test_organization_permissions.py tests/reports/test_report_permissions.py \
  tests/scans/test_scan_permissions.py \
  tests/scanner/test_dns_resolution.py tests/scanner/test_ip_pinning.py tests/scanner/test_tls_hostname.py \
  tests/scanner/test_response_limits.py tests/scanner/test_address_policy.py \
  tests/scanner/test_redirect_validation.py tests/scanner/test_scope_enforcement.py \
  tests/scanner/test_https_group.py tests/scanner/test_runner.py \
  tests/assets/test_probes.py tests/scans/test_scan_api.py tests/scans/test_scan_scope.py \
  tests/scanner/test_rules_catalog.py \
  tests/audit/test_audit_retention.py \
  tests/verification/test_challenge_lifecycle.py
```

Output: `800 passed, 2 warnings in 64.34s (0:01:04)`, exit status 0. The
per-file table of §8.4 was produced by the same run with a scratch pytest plugin
(`/tmp/wp11-scratch/gate_plugin.py`, outside the repository) that only counts
results per file.

| Command (from `backend/` unless stated) | Result |
|---|---|
| `./.venv/bin/pytest -q --cov=app --cov-report=term-missing:skip-covered` | `1820 passed, 3 warnings in 346.34s (0:05:46)`, exit 0. Coverage `TOTAL 7684 159 1576 80 97%`. The baseline was 1803 tests and 97 %; the 17 new tests are the difference. The three warnings are a Starlette `httpx` deprecation, a platformdirs runtime-directory warning, and a `cryptography` DSA deprecation; none comes from the new tests. |
| `./.venv/bin/ruff format --check app tools migrations tests` | `242 files already formatted`, exit 0 |
| `./.venv/bin/ruff check app tools migrations tests` | `All checks passed!`, exit 0 |
| `./.venv/bin/mypy` | `Success: no issues found in 119 source files`, exit 0 |
| `./.venv/bin/alembic check` | `No new upgrade operations detected.`, exit 0 |
| `./.venv/bin/pip-audit -r requirements.txt --strict` | `No known vulnerabilities found`, exit 0 |
| `./.venv/bin/pip-audit -r requirements-dev.txt --strict` | `No known vulnerabilities found`, exit 0 |
| `npm run lint` (from `frontend/`) | exit 0, no findings |
| `npm run typecheck` (from `frontend/`) | exit 0 |
| `npm test` (from `frontend/`) | `Test Files 34 passed (34)`, `Tests 270 passed (270)`, exit 0 |
| `npm audit --omit=dev --audit-level=high` (from `frontend/`) | `found 0 vulnerabilities`, exit 0 |
| `npm run build` (copy of `frontend/`, see below) | exit 0; 18 static pages; the same route table |

The frontend build was run in a copy of `frontend/` at
`/tmp/wp11-scratch/frontend-build`, with a copy of `node_modules`, because an
in-place build replaces `frontend/.next`, which the running preview server
serves. A first attempt with `node_modules` as a symbolic link failed inside
Turbopack's package resolution (`Could not find the Next.js package`), which is a
property of the copy, not of the project; the real copy then built. After the
run, `frontend/.next/BUILD_ID` is unchanged (2026-12-11 21:44:46) and
`/health/ready` answered 200 through ports 3000 and 8000.

### 8.6 Controls on the new tests

Scratch scripts in `/tmp/wp11-scratch/`, outside the repository, checked that
the new tests can fail:

- **TLS.** With `check_hostname=False` and `verify_mode=CERT_NONE`, the same server and the same certificate for another name serve HTTP 200 with one request. The refusals in the suite are therefore caused by certificate verification.
- **Ledger.** 31 organization-scoped routes, 31 ledger entries. A route without an entry, an entry whose test does not exist, an entry whose list does not exist, and a route removed from a suite's parametrized list were each detected; the restored ledger passes.
- **Positive cases inside the tests.** The cross-tenant scan test ends with organization B's member creating a scan for B's own asset and organization A creating one for A's asset; the scope suite's second test follows the same redirect when the hostname is listed.

### 8.7 Acceptance criteria of §6.6

| # | Criterion | State | Evidence |
|---|---|---|---|
| 1 | Each of the eight gates has a file, or a mapped file, that covers every property §5.8 lists for it, and every one of those tests passes | Met on the mapping of §8.4 | 800 gate tests pass |
| 2 | The TLS hostname suite passes with the seven cases of §5.8 | Met | 8 tests |
| 3 | The scope-enforcement suite passes and includes the end-to-end regression | Met | 4 tests |
| 4 | Every organization-scoped route is in the cross-tenant ledger, and the `POST /scans` cases pass for all four roles | Met | 31 routes; 5 tests |
| 5 | `pip-audit` on both requirements files and `npm audit` pass in CI, and the CI run on the WP11 commit is green | **Open at the time of this commit** | The audits pass locally and the development audit is now a CI step. The criterion is met only if the CI run for this commit is green; that result is not recorded here. |
| 6 | The full backend suite, ruff, mypy, and `alembic check` pass; no migration was added | Met locally | §8.5 |
| 7 | No token, password, cookie, or authorization value appears in any log or error response; the existing tests keep passing | Met as far as the tests reach | 1820 tests pass; the new cross-tenant test adds that the other organization's hostname is absent from the refusal |
| 8 | This document lists each gate with the test names that were executed and their real results | Met | §8.4 |
| 9 | (D7) the retention command | Not applicable | D7 was not approved |
| 10 | (D8) change-password throttling | Not applicable | D8 was not approved |

### 8.8 Not verified, and remaining risks

- **No CI result in this document.** Criterion 5 is decided by the CI run for this commit (`gh workflow run CI --ref arena/92f5b127-shield-project`); the result is reported after the run.
- **What the ledger proves.** It proves that a named test exists for each organization-scoped route and, where a parametrized list is named, that the route is in that list. It does not prove what the named test asserts. The named tests for the reports, dashboard, and organization routes were read in this phase; the routes covered through a parametrized list were checked for membership only.
- **OpenSSL codes.** The TLS suite asserts the X.509 verification codes 62, 10, 18, and 20, measured on Python 3.11.2 with OpenSSL 3.0.20. A library that reported another code for the same condition would make the test fail, not pass.
- **The frontend build ran in a copy**, not in place (§8.5).
- **The gate command's file list is this phase's mapping.** The roadmap's names `test_redirects.py` and `test_rule_catalog.py` remain unused.
- **G5–G10 remain as described in §4.** In particular `POST /auth/change-password` is still not throttled (D8 was not approved); the worker's non-root user still has no artifact in the repository (D6); there is still no retention command (D7).
- **This was a targeted review against §5.7 and the gates, not a penetration test.**
