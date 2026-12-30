# Security

This is the summary for readers of the repository: what is protected, what the
main threats are, which controls answer them, and where those controls are
tested. The detailed hardening record of WP11 — every decision, the eight
acceptance gates with their test names, the commands and their results, and the
remaining risks — is `docs/08-wp11-security-hardening.md`. The gaps that are
known today are listed in Section 6 and in `docs/completion-report.md`.

The platform assesses the configuration of websites that their owners have
verified. It does not attempt exploitation, does not crawl, sends no injection
payloads, and makes no CVE claims. A finding is a configuration observation.

## 1. What is protected

- **Credentials and session tokens** of the platform's users.
- **Tenant data**: assets, verification records, assessments, findings and their
  evidence, report files, and audit rows.
- **The platform's ability to make outbound requests.** The scanner must not
  become a way to reach networks or hosts that the requesting user does not own.
- **The integrity of the audit log**, which has to survive the deletion of the
  data it describes.

## 2. Trust boundaries

| Boundary | What crosses it |
|---|---|
| Browser to application | Cookies, the CSRF token, and every request body. The application treats all of it as untrusted |
| Application to PostgreSQL and Redis | Queries and task messages. The application connects as a non-superuser role, so row-level security is effective |
| Worker to the public internet | Requests to customer targets. Every one goes through the guarded outbound path |
| Worker to the AI service | Only when the operator has set it up and a member asks: the rule texts of open findings, over HTTPS to Anthropic. The answer is untrusted text |
| Target to platform | Headers, HTML, certificate fields, and DNS text controlled by whoever runs the target. They are stored as evidence and shown in the interface and in PDFs |
| Operator to application data | The operator command line. Shell access alone is not authorization: the operator signs in and needs the permission for the change |

## 3. Threats and controls

The "Tested by" column names the acceptance gate of `docs/08` §8.4 where there
is one, and the test files otherwise. The gates are: 1 email outbox and token
safety, 2 PDF report storage, 3 tenant authorization, 4 scanner security, 5
scope enforcement, 6 severity rules and evidence wording, 7 audit retention and
the append-only log, 8 ownership verification.

| # | Threat | Controls | Implemented in | Tested by |
|---|---|---|---|---|
| T1 | A member of one organization reads or changes another organization's data | Organization-scoped queries; composite foreign keys that make a cross-tenant reference impossible; row-level security with a transaction-local tenant setting; one action per non-public route, checked against one role matrix; a record of another organization answers `404` whenever the caller's role allows the action, and `403` when it does not | `app/core/permissions.py`, `app/db/session.py`, migration `0001` | Gate 3: the six `tests/*/test_*cross_tenant.py` files, `tests/security/test_cross_tenant_completeness.py`, `tests/security/test_route_inventory.py`, the permission suites |
| T2 | Account takeover: guessed passwords, stolen sessions, cross-site requests | Argon2id hashing; a 12-character password policy; lockout for 15 minutes after 5 failed attempts; 5 sign-in attempts per minute per address; server-side sessions whose token is stored only as a SHA-256 hash; `HttpOnly`, `SameSite=Lax` cookies; a CSRF token on every state-changing request to an authenticated route; session rotation on sign-in; idle and absolute timeouts; revocation on sign-out and on password change; same-origin routing, with CORS off unless origins are listed | `app/modules/auth/`, `app/core/security.py`, `app/core/rate_limit.py` | `tests/auth/test_login.py`, `test_sessions.py`, `test_csrf.py`, `test_password.py`, `tests/core/test_security.py`, `tests/core/test_rate_limit.py` |
| T3 | Server-side request forgery and DNS rebinding: a user points an asset at an internal address | One guarded outbound client; the hostname is resolved by the platform and every address is classified; the socket is pinned to a validated address while TLS SNI and the `Host` header keep the hostname; denied ranges fail closed; ports 80 and 443 only; proxy environment variables are ignored | `app/scanner/egress/` | Gate 4: `tests/scanner/test_dns_resolution.py`, `test_ip_pinning.py`, `test_tls_hostname.py`, `test_response_limits.py`, `test_address_policy.py` |
| T4 | Scope escape: the scanner reaches a host the requester did not list | The approved scope is stored with the assessment and is the scanner's only allow-list; it is re-checked before the first request; a cross-host redirect is followed only to a hostname in that list; a database index allows one active assessment per hostname; the worker may release a hostname, never add one | `app/modules/scans/`, `app/scanner/egress/redirects.py`, `app/scanner/runner.py` | Gate 5: `tests/scanner/test_redirect_validation.py`, `test_scope_enforcement.py`, `test_https_group.py`, `test_runner.py`, `tests/assets/test_probes.py`, `tests/scans/test_scan_api.py`, `test_scan_scope.py` |
| T5 | The platform is used to send traffic to a third party | Ownership verification by DNS TXT record or HTTP file before any assessment; the challenge expires after 24 hours, allows 5 failed attempts, is consumed by a successful one, and is stored only as a hash; a small fixed request budget per host; no crawling and no injection; rate limits per organization; an audit trail | `app/modules/assets/verification.py`, `app/scanner/models.py` | Gate 8: `tests/verification/test_challenge_lifecycle.py`; `tests/assets/test_probes.py` |
| T6 | Attacker-controlled evidence is rendered as markup in the interface or the PDF | Evidence is redacted, stripped of control characters, and bounded before it is stored; it is rendered as text; the PDF generator does not interpret it; the frontend uses no `dangerouslySetInnerHTML` | `app/scanner/redact.py`, `app/modules/reports/pdf.py`, `frontend/src/lib/evidence.ts` | `tests/scanner/test_redact.py`, `tests/scanner/test_html.py`, `tests/reports/test_report_pdf.py`, `frontend/src/lib/evidence.test.ts` |
| T7 | Secrets leak through logs, error responses, or stored evidence | A redacting filter on every log handler; a generic `500` body with a request id; tokens and challenge values stored only as hashes; the challenge value is returned once and never again; sensitive header values and URL credentials are removed from evidence | `app/core/logging.py`, `app/core/redaction.py`, `app/core/middleware.py` | Gate 1: `tests/auth/test_email_outbox.py`; `tests/core/test_logging.py`; `tests/api/test_app.py` |
| T8 | The audit log is altered or deleted | Triggers refuse `UPDATE`, `TRUNCATE`, and every `DELETE` that is not made by the purge identity on a row older than the retention cutoff; the application role has no `UPDATE`, `DELETE`, or `TRUNCATE` on the table and cannot execute the purge function; the function is owned by a `NOLOGIN` role and executable only by the retention role; audit rows have no cascading foreign keys | migration `0001` | Gate 7: `tests/audit/test_audit_retention.py` |
| T9 | Data is left behind after an organization or an asset is deleted, or after its retention period | The retention command removes assessments, findings, and report files past their period; the purge command removes tenant rows in foreign-key order and the report files, and writes its own audit row; deleting an asset removes its report files; audit rows are kept | `app/modules/organizations/purge.py`, `app/modules/reports/deletion.py`, `app/modules/scans/retention.py` | `tests/organizations/test_organization_deletion.py`; `tests/scans/test_scan_retention.py`; Gate 2: `tests/reports/test_report_storage.py` |
| T10 | A report file is read by someone who should not read it | Files are stored outside any web root, under keys built from UUIDs only, with mode `0600` in a `0700` directory, written under a temporary name and renamed; nothing is served over HTTP; the API reads a file only for a report of the caller's organization and only when its size and SHA-256 match the row; the download is `Cache-Control: private, no-store` | `app/modules/reports/storage.py`, `app/modules/reports/service.py` | Gate 2; `tests/reports/test_reports_api.py`, `tests/reports/test_report_cross_tenant.py` |
| T11 | Denial of service against the API or the worker | A request body limit; rate limits per address, per member, and per organization; a page size capped at 100; scanner budgets for requests, time, and response size; soft and hard time limits on the assessment and report tasks; one task at a time per worker process by default; separate queues for assessments, maintenance, reports, and AI analyses | `app/core/middleware.py`, `app/core/rate_limit.py`, `app/worker/celery_app.py`, `app/scanner/models.py` | `tests/api/test_app.py`, `tests/core/test_rate_limit.py`, `tests/dashboard/test_rate_limits.py`, `tests/scanner/test_response_limits.py`, `tests/worker/test_scan_task.py` |
| T12 | A dependency is compromised | Pinned versions in the backend requirements files and the frontend lockfile; `pip-audit` on the runtime and the development requirements and `npm audit` on the production frontend dependencies, in CI | `backend/requirements.txt`, `backend/requirements-dev.txt`, `frontend/package-lock.json`, `.github/workflows/ci.yml` | The CI steps themselves |
| T13 | A production deployment is misconfigured | A production start refuses development and test settings, insecure cookies, a non-HTTPS base URL, the in-memory rate limiter, a missing worker database URL, and timing combinations that would redeliver or take over a healthy task | `app/core/config.py` | `tests/core/test_config.py` |
| T14 | An operator changes membership without authorization | No API route adds a member, changes a role, or removes a member; the operator command requires a signed-in operator with the permission in the target organization, shows the planned change, asks for confirmation, and writes an audit row for every add, role change, and removal | `app/cli.py`, `app/modules/organizations/membership.py`, `app/modules/auth/accounts.py` | `tests/organizations/test_members_cli.py`, `tests/auth/test_users_cli.py`, `tests/security/test_route_inventory.py` |
| T15 | The AI service receives more than it should, or its answer is taken for a fact | Only rule texts from the catalog are sent, so no hostname, evidence, note, or account data leaves the platform and no text of an assessed site can act as an instruction; an answer whose references do not match the findings is discarded; titles, severities, and hostnames come from the database; the answer is rendered as text, is marked as written by an AI model, and changes nothing; the key is held by one worker; requests are limited per organization and day, and audited with the model and the token counts | `app/modules/ai/provider.py`, `app/worker/ai_tasks.py` | `tests/ai/` |

## 4. Application hardening

- **Security headers** on every response, including error responses:
  `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, a
  `Permissions-Policy`, and `Strict-Transport-Security` in production.
  `Cache-Control: no-store` is added to every `/api/*` response.
- **Input validation** by strict Pydantic schemas that refuse unknown fields.
- **Errors** leave through one envelope. An unexpected error is logged with its
  request id and answered with a generic message.
- **Logs** are JSON, one object per line, with a request id, and pass through a
  redacting filter.
- **The service index** at `/` is a static page with its own restrictive content
  security policy, no scripts, no forms, and no cookies.

## 5. Deployment requirements

These are requirements for whoever deploys the platform. `deploy/compose.yaml`
satisfies items 2, 3, and 5; the others depend on the operator.

1. TLS is terminated by a reverse proxy in front of the API and the Next.js
   server. The application does not serve HTTPS itself.
2. Every process runs as a non-root user, and the workers run in containers of
   their own with only their own database credentials.
3. The report directory is a private volume, mounted into the API and the report
   worker only. Both run as the same user and need to write: files are created
   with mode `0600`, and the API removes the files of a deleted asset. (Earlier
   versions of this section asked for a different worker user and a read-only
   mount for the API. With those, no report could be downloaded and no asset
   with a report could be deleted.)
4. `TRUSTED_PROXY=true` only behind a proxy that overwrites `X-Forwarded-For`.
   Otherwise the address recorded in audit rows and rate-limit keys is the
   proxy's.
5. Secrets come from the environment or a secret manager. They are never baked
   into an image and never committed. `.env` files are git-ignored.
6. Backups contain tenant data and report files, so they are stored with the
   same access controls as the database. `docs/runbook.md` has the backup
   procedure; the rotation and the recovery objectives are for the owner to set.

## 6. Known gaps and residual risks

- **Retention depends on the operator.** `python -m app.cli retention run` removes
  old assessments, report files, and audit rows, but only when the host's
  scheduler runs it (`docs/runbook.md`, Section 8).
- **No network-level egress rule.** The assessment worker's container can open
  connections to any address; the egress guard in the application is what
  restricts them. A user who verifies a
  domain they control and points it at a third party's address can still make
  the platform send a small number of benign-looking requests there (roadmap
  risk R2).
- **The rate limiter fails closed.** When Redis is unavailable, sign-in and the
  other limited routes answer `503` instead of allowing unlimited attempts.
- **Supply chain.** Dependencies are pinned by version, not by hash; Actions are
  pinned by tag, not by commit SHA; there is no SBOM, no scheduled audit, and
  the npm development dependencies are not audited in CI.
- **Ownership verification by HTTP file** is unit-tested with an injected
  resolver and connection function, and the browser suite runs the whole flow
  with a local stand-in for the website. It has not been exercised against a
  real website.
- **The application role can write to `alembic_version`.** No code does. A
  migration that revokes the right is open (`docs/completion-report.md`,
  Section 6, item 26).
- **`pillow` 13.0.0, a dependency of ReportLab, has CVE-2026-137940**, for which
  no fixed release exists. It needs `ImageMath` to run on an untrusted TIFF
  image; the platform loads no images, so the code is not reachable.
  The owner accepted this one advisory on 2026-12-29, and CI ignores it by its
  identifier. Remove the exception when a fixed release exists.
- **No MFA** (Phase 4) and no invitations (Phase 4).
- **No security policy file** in the repository.

`docs/08` §8.8 lists what the WP11 review did not verify. The review was a
targeted check against the roadmap's security section and the eight gates, not a
penetration test.

## 7. Reporting a security issue

Report a suspected vulnerability privately to the repository owner rather than
in a public issue. The repository has no security policy file and no private
reporting channel configured; the owner has to name one. The
`ABUSE_CONTACT_EMAIL` setting is reserved for the abuse contact a deployment
publishes; no code reads it, and the value in `.env.example` is a placeholder.
