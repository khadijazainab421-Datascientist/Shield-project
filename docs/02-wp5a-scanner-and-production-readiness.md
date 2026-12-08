# WP5-A: the scanner package, and the production-readiness test

WP5-A delivered the pure scanner package (`backend/app/scanner/`) and the WP4
verification-probe fix. It added no database tables, no worker, and no scan
endpoints. WP5-B (the Celery worker, the scans module, the `scan.*` audit
events, and the endpoints) is complete; it is documented in
`03-wp5b-worker-and-scans.md`.

## What is in WP5-A

| Area | Where |
| --- | --- |
| Rule catalog: 40 rules in six groups | `app/scanner/rules/` |
| Check groups: https, tls, headers, cookies, content, metadata, dns | `app/scanner/checks/` |
| Assessment runner: scope validation, job order, budgets, cancellation, deadline | `app/scanner/runner.py` |
| Egress policy: address, hostname, URL, redirect validation; IP pinning | `app/scanner/egress/` |
| TLS probe: pinned address, SNI, certificate and chain reading, fixed protocol and cipher probes | `app/scanner/tls_probe.py` |
| WP4 verification probe fix: the HTTPS file fetch goes through the guarded client | `app/modules/assets/probes.py` |

The scanner makes no network call of its own. Every connection goes through the
guarded HTTP client or the TLS probe, both pinned to an address that the egress
policy validated for the hostname. The runner never widens the scope.

### Gate tests

```
cd backend
./.venv/bin/ruff format --check app tests tools migrations
./.venv/bin/ruff check app tests tools migrations
./.venv/bin/mypy
./.venv/bin/pytest -q                      # 1,275 at WP5-A, 1,418 after WP5-B
./.venv/bin/alembic check
./.venv/bin/pip-audit -r requirements.txt --strict
./.venv/bin/pip-audit -r requirements-dev.txt --strict
```

The scanner tests are in `backend/tests/scanner/`. Every one of the 40 rules has
a test where the rule fires and a test where it stays silent; the ledger that
proves it is `tests/scanner/test_rules_catalog.py`. The SSRF tests
(`test_address_policy.py`, `test_dns_resolution.py`, `test_ip_pinning.py`,
`test_redirect_validation.py`, `test_response_limits.py`, `test_tls_probe.py`)
cover private and loopback ranges, IPv4 and IPv6, DNS rebinding, metadata
hostnames, proxy environment variables, redirect scope and ports, and the
response, header, redirect, and time budgets.

## Limitation: public-domain ownership verification was not demonstrated

The sandbox has no outbound HTTPS. Public-domain ownership verification (the
WP4 path that fetches `https://<host>/.well-known/cybershield-verify.txt` or
reads the DNS TXT token for a real domain) could not be run here. What was
tested instead:

- the probe against local fixture servers, with an injected resolver and an
  injected connect function (`tests/assets/test_probes.py`);
- DNS against the sandbox resolver for `example.com` only, to confirm that the
  resolver reads A, SOA, TXT, CAA, DNSKEY, and DMARC records correctly.

No scan was run against any third-party domain, and none should be.

## Safe production-readiness test on a domain you control

Run this once, on a domain you own or are authorised to assess, from a
deployment that can reach the public internet. It is read-only: it sends GET
requests to `/`, `/robots.txt`, and `/.well-known/security.txt` over HTTPS, one
GET to `/` on port 80, fixed TLS handshakes, and DNS queries for the domain's
own zone. It never authenticates, never sends a request body, and never follows
a redirect outside the approved scope.

1. **Preconditions.** Choose a hostname you control. Confirm that you can
   publish a verification token for it (a file at
   `/.well-known/cybershield-verify.txt` or the DNS TXT token). Confirm that no
   other hostname is in the asset list. Use a staging deployment; do not run
   against production data.
2. **Ownership through the real path.** Create the asset and start
   verification. Before the token is published, confirm that a scan request is
   refused because the asset is not verified. Publish the token, let
   verification succeed, and confirm the asset's verified state.
3. **Private destinations are refused.** Point a test hostname in your control
   at `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, and `::1` in turn. Confirm
   that each attempt is refused with `denied_address_range` and that the
   origin's logs show no connection from the scanner.
4. **Scope is not widened.** Publish a redirect from your hostname to a
   hostname that is not in the asset list. Confirm that the redirect is recorded
   and not followed, and that the unlisted hostname's logs show no request.
5. **Budgets hold.** Run the assessment. Confirm at most four fetch chains per
   hostname (landing page over HTTPS, landing page on port 80, `/robots.txt`,
   `/.well-known/security.txt`), at most five validated redirects per chain,
   and the fixed TLS and DNS probe set. Compare with the origin's access log.
6. **Results are evidence-based.** Confirm that every finding carries its rule
   id, severity, and evidence; that a rule with no evidence is recorded as "not
   assessed" rather than as a finding; and that informational items (cookie
   attributes, components, robots.txt) are not presented as vulnerabilities.
7. **Cancellation and time budget.** Start an assessment and cancel it.
   Confirm that it stops between check groups and that every group that did not
   run is reported as skipped. Confirm that a hostname that exceeds the time
   budget is truncated and recorded as such.
8. **Audit and cleanup.** Confirm that the assessment and its cancellation are
   in the audit log. Delete the asset and confirm that it can no longer be
   scanned. Remove the test hostname's DNS records and the verification token.

WP5-B is complete, so steps 3 to 7 can be run through the scans API and the
assessment worker as well: create the asset, verify ownership, start a scan,
and read its findings. The scanner package can still be run directly from a
script on the staging host (for example `run_assessment([Target("your.host")],
scope=Scope(("your.host",)), resolver=DnsResolver())`).

## WP5-A decisions and known limits

- **SPF and DMARC are read at the zone apex only**, as decided for this phase.
  The zone is found by walking SOA records upward from the hostname (at most six
  queries, never above a single-label name). The catalog texts of DNS-001 and
  DNS-004 were aligned with this behaviour. CAA is read from the hostname up to
  the apex (at most four queries), which is how a certificate authority looks
  it up. DNSSEC is read at the apex.
- **TLS-005 (incomplete chain) is inferred.** Python 3.11 exposes only the leaf
  certificate, so the scanner cannot walk the chain. The finding states that it
  is inferred from the verification result and from the certificate's own issuer
  location, and the issuer URL is never fetched.
- **TLS-012 (3DES) has no live positive test.** The sandbox's OpenSSL cannot
  offer a 3DES suite, and `cryptography` cannot sign with SHA-1. The rule logic
  is tested with a stubbed handshake; the real probe reports "not assessed"
  (the client cannot offer the suite) instead of guessing.
- **A server that presents no certificate** (an anonymous suite, for example)
  is reported through the protocol and cipher probes; the certificate rules are
  recorded as not assessed.
- **`pip-audit` on the virtual environment itself** reports advisories for the
  environment's own `pip` and `setuptools`. They are not project dependencies:
  `pip-audit -r requirements.txt --strict` and
  `pip-audit -r requirements-dev.txt --strict` are clean.
- **The scanner is reachable through the WP5-B worker and the scans API.**
  WP5-A delivered the package with no endpoint, worker, or database table.
  WP5-B added the worker and the endpoints that run it. See
  `03-wp5b-worker-and-scans.md`.
