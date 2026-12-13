# Rule catalog

This is the Phase 1 rule catalog as the application uses it: **40 rules in 6 groups**, catalog version `1.0.0`. The tables and the rule texts were generated from `backend/app/scanner/rules/catalog.py` on 2026-12-12.

A finding is a **configuration observation**. Severity describes how serious the observed configuration is if it is misused or exploited; it is not proof of exploitability, and no exploitation is attempted.

## How a rule becomes a finding

A check never writes its own finding text. It emits a rule id and structured evidence, and the application takes the texts it stores from this catalog: title, description, remediation, verification steps, and references. The rule version is stored on every finding the rule produces, so a finding can be traced to the exact text that described it. The rationale is not stored on the finding.

The rule catalog is tested by `backend/tests/scanner/test_rules_catalog.py`: every rule has a case where it fires and a case where it stays silent, every rule has complete texts, and the catalog version is recorded.

## Severity levels

| Severity | Rules | Meaning |
|---|---:|---|
| `critical` | 3 | The observed configuration is expected to break the security guarantee for normal use or to expose all users. |
| `high` | 8 | The observed configuration removes an important protection or enables a practical attack under common conditions. |
| `medium` | 13 | The observed configuration weakens a protection; misuse requires additional conditions or has limited impact. |
| `low` | 8 | A hardening gap with limited direct impact. |
| `info` | 8 | An observation or hygiene item with no direct security impact. |

## Evidence statuses

| Status | Rules | Meaning |
|---|---:|---|
| `evidence_confirmed` | 34 | The observation was captured directly and is a deviation from a recommended configuration. It is not a claim that exploitation was demonstrated. |
| `version_indicator` | 0 | A version-based indicator. Not produced in Phase 1, because no version-to-vulnerability mapping exists yet. |
| `informational` | 6 | An observation that is not a deviation in itself. |

## Groups

| Group | Rules | What the group covers |
|---|---:|---|
| `https` | 3 | Whether HTTPS is available on port 443, and whether plain HTTP is redirected to it. |
| `tls` | 12 | The certificate, and the TLS protocol versions and cipher suites the server accepts. |
| `headers` | 13 | Security-related response headers of the landing page, including HSTS and mixed content. |
| `cookies` | 3 | Attributes of the cookies the landing page sets. Informational only (see the notes). |
| `dns` | 7 | The SPF, DMARC, CAA, and DNSSEC records of the domain. |
| `content` | 2 | The `security.txt` file and directory listing. |

## Provisional posture score

Phase 1 shows a provisional posture score, labeled as provisional in the interface and in reports. It is computed from severity counts; it is not a risk score, and the Phase 3 multi-factor model replaces it.

```
100 − 25 × critical (cap 50) − 10 × high (cap 30) − 4 × medium (cap 16) − 1 × low (cap 4); informational findings and false positives are excluded
```

| Severity | Points per finding | Maximum deduction |
|---|---:|---:|
| `critical` | 25 | 50 |
| `high` | 10 | 30 |
| `medium` | 4 | 16 |
| `low` | 1 | 4 |

The score starts at 100, never goes below 0, and ignores informational findings and findings marked as false positives. Two different numbers exist:

- **The score stored with an assessment** is computed when the assessment completes and is never recalculated.
- **The current score** (`GET /api/v1/findings/summary`, and the dashboard) is computed from the findings detected in the latest assessment of their asset whose triage status is `open` or `in_progress`. Findings that are `false_positive`, `resolved`, or `accepted` are not open risk.

## Rules at a glance

| ID | Group | Severity | Evidence status | Title |
|---|---|---|---|---|
| [TLS-001](#tls-001) | `https` | `critical` | `evidence_confirmed` | HTTPS is not available on port 443 |
| [TLS-002](#tls-002) | `tls` | `critical` | `evidence_confirmed` | The TLS certificate is expired or not yet valid |
| [TLS-003](#tls-003) | `tls` | `critical` | `evidence_confirmed` | The certificate does not match the hostname |
| [TLS-004](#tls-004) | `tls` | `high` | `evidence_confirmed` | The certificate chain is not trusted |
| [TLS-005](#tls-005) | `tls` | `medium` | `evidence_confirmed` | The certificate chain is incomplete |
| [TLS-006](#tls-006) | `tls` | `high` | `evidence_confirmed` | The certificate expires within 14 days |
| [TLS-007](#tls-007) | `tls` | `medium` | `evidence_confirmed` | The certificate expires within 30 days |
| [TLS-008](#tls-008) | `tls` | `high` | `evidence_confirmed` | The certificate uses a weak key or signature |
| [TLS-009](#tls-009) | `tls` | `high` | `evidence_confirmed` | TLS 1.0 is accepted |
| [TLS-010](#tls-010) | `tls` | `medium` | `evidence_confirmed` | TLS 1.1 is accepted |
| [TLS-011](#tls-011) | `tls` | `high` | `evidence_confirmed` | A broken cipher suite is accepted |
| [TLS-012](#tls-012) | `tls` | `medium` | `evidence_confirmed` | The 3DES cipher suite is accepted |
| [TLS-013](#tls-013) | `tls` | `low` | `evidence_confirmed` | TLS 1.3 is not offered |
| [HTTP-001](#http-001) | `https` | `high` | `evidence_confirmed` | Port 80 serves content without redirecting to HTTPS |
| [HTTP-002](#http-002) | `https` | `high` | `evidence_confirmed` | A redirect chain downgrades from HTTPS to HTTP |
| [HTTP-003](#http-003) | `headers` | `medium` | `evidence_confirmed` | The Strict-Transport-Security header is missing |
| [HTTP-004](#http-004) | `headers` | `low` | `evidence_confirmed` | The HSTS max-age is shorter than 18 weeks |
| [HTTP-005](#http-005) | `headers` | `high` | `evidence_confirmed` | Active mixed content on the landing page |
| [HTTP-006](#http-006) | `headers` | `medium` | `evidence_confirmed` | Passive mixed content on the landing page |
| [HDR-001](#hdr-001) | `headers` | `medium` | `evidence_confirmed` | The Content-Security-Policy header is missing |
| [HDR-002](#hdr-002) | `headers` | `medium` | `evidence_confirmed` | The Content-Security-Policy contains unsafe directives |
| [HDR-003](#hdr-003) | `headers` | `low` | `evidence_confirmed` | The Content-Security-Policy is report-only |
| [HDR-004](#hdr-004) | `headers` | `low` | `evidence_confirmed` | X-Content-Type-Options is missing or is not nosniff |
| [HDR-005](#hdr-005) | `headers` | `medium` | `evidence_confirmed` | No clickjacking protection |
| [HDR-006](#hdr-006) | `headers` | `low` | `evidence_confirmed` | The Referrer-Policy header is missing |
| [HDR-007](#hdr-007) | `headers` | `low` | `evidence_confirmed` | The Permissions-Policy header is missing |
| [HDR-008](#hdr-008) | `headers` | `info` | `evidence_confirmed` | The Cross-Origin-Opener-Policy header is missing |
| [HDR-009](#hdr-009) | `headers` | `low` | `evidence_confirmed` | A server or technology version is disclosed in headers |
| [CKI-001](#cki-001) | `cookies` | `info` | `informational` | A cookie is set without the Secure attribute |
| [CKI-002](#cki-002) | `cookies` | `info` | `informational` | A cookie is set without the HttpOnly attribute |
| [CKI-003](#cki-003) | `cookies` | `info` | `informational` | A cookie is set without the SameSite attribute |
| [DNS-001](#dns-001) | `dns` | `medium` | `evidence_confirmed` | No SPF record was found |
| [DNS-002](#dns-002) | `dns` | `medium` | `evidence_confirmed` | The SPF policy authorizes everyone |
| [DNS-003](#dns-003) | `dns` | `info` | `informational` | The SPF policy is a soft fail |
| [DNS-004](#dns-004) | `dns` | `medium` | `evidence_confirmed` | No DMARC record was found |
| [DNS-005](#dns-005) | `dns` | `low` | `evidence_confirmed` | The DMARC policy is p=none |
| [DNS-006](#dns-006) | `dns` | `info` | `informational` | No CAA record was found |
| [DNS-007](#dns-007) | `dns` | `info` | `informational` | DNSSEC is not enabled |
| [CFG-001](#cfg-001) | `content` | `info` | `evidence_confirmed` | The security.txt file is missing |
| [CFG-002](#cfg-002) | `content` | `medium` | `evidence_confirmed` | Directory listing is enabled on the landing page |

## Rules

### TLS-001

**HTTPS is not available on port 443**

- Group: `https`
- Severity: `critical`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** No TLS handshake could be completed with the host on port 443, so the site is not reachable over HTTPS. Any traffic that reaches it is not encrypted and the server is not authenticated; browsers warn users or block access.

**Why it matters.** Traffic is not encrypted and the server is not authenticated; browsers warn users.

**Remediation.** Enable HTTPS on port 443 with a valid certificate from a publicly trusted certificate authority, and redirect HTTP requests to HTTPS.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that the request succeeds. Then run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null` and confirm `Verify return code: 0 (ok)`.

**References.**

- [OWASP Transport Layer Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html)
- [Mozilla TLS Configuration Guide](https://wiki.mozilla.org/Security/Server_Side_TLS)

### TLS-002

**The TLS certificate is expired or not yet valid**

- Group: `tls`
- Severity: `critical`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The certificate presented by the host is outside its validity period. Browsers block access with a full-page warning, and users who click through lose the guarantee that they are talking to the intended server.

**Why it matters.** Browsers block access with a full-page warning; users who click through lose server authentication.

**Remediation.** Renew the certificate, configure automatic renewal (for example with ACME), replace the certificate on the server, and reload the service.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null | openssl x509 -noout -dates` and confirm that `notBefore` is in the past and `notAfter` in the future.

**References.**

- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)
- [CA/Browser Forum Baseline Requirements](https://cabforum.org/baseline-requirements-documents/)

### TLS-003

**The certificate does not match the hostname**

- Group: `tls`
- Severity: `critical`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The certificate presented by the host does not list this hostname. A browser cannot confirm that the server is the intended host and shows a full-page warning.

**Why it matters.** Same effect as an expired certificate: the server cannot prove it is the intended host.

**Remediation.** Issue a certificate that includes this hostname in its Subject Alternative Name extension and configure the server to present it.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null | openssl x509 -noout -ext subjectAltName` and confirm that the hostname is listed.

**References.**

- [RFC 6125](https://www.rfc-editor.org/rfc/rfc6125)
- [RFC 5280 §4.2.1.6](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6)

### TLS-004

**The certificate chain is not trusted**

- Group: `tls`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The chain presented by the host could not be verified against the trust store: the certificate is self-signed or was issued by an authority that is not publicly trusted. The connection is encrypted, but the server's identity is not vouched for by a trusted authority.

**Why it matters.** The connection is encrypted, but the server's identity is not vouched for by a trusted authority.

**Remediation.** Replace the certificate with one issued by a publicly trusted certificate authority and configure the server to send the full chain (leaf and intermediates).

**How to verify.** Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null` and confirm `Verify return code: 0 (ok)`.

**References.**

- [RFC 5280 §6.1](https://www.rfc-editor.org/rfc/rfc5280#section-6.1)
- [Mozilla TLS Configuration Guide](https://wiki.mozilla.org/Security/Server_Side_TLS)

### TLS-005

**The certificate chain is incomplete**

- Group: `tls`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The server sent a chain that cannot be completed from the trust store: the issuer certificate was not sent, and clients normally obtain it from the address in the certificate's Authority Information Access extension. Some clients connect because they have cached the missing certificate; others fail.

**Why it matters.** Some clients connect (desktop browsers with cached intermediates); others fail (mobile, API clients). An interoperability and availability risk.

**Remediation.** Configure the server to send the full chain: the leaf certificate followed by every intermediate certificate, in order.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -servername <hostname> -showcerts </dev/null`; it should print more than one certificate and end with `Verify return code: 0 (ok)`.

**References.**

- [RFC 8446 §4.4.2](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.2)
- [Mozilla TLS Configuration Guide](https://wiki.mozilla.org/Security/Server_Side_TLS)

### TLS-006

**The certificate expires within 14 days**

- Group: `tls`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The certificate's `notAfter` date is less than 14 days away. When it passes, browsers will block access until the certificate is replaced.

**Why it matters.** Imminent loss of service and of the trust signal; a sign that renewal is not automated.

**Remediation.** Renew the certificate now and automate renewal so that it is replaced well before expiry.

**How to verify.** Check the `notAfter` date; it should be more than 14 days away.

**References.**

- [CA/Browser Forum Baseline Requirements](https://cabforum.org/baseline-requirements-documents/)

### TLS-007

**The certificate expires within 30 days**

- Group: `tls`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The certificate's `notAfter` date is between 15 and 30 days away. There is no immediate impact, but the renewal window is closing.

**Why it matters.** The renewal window is closing; no immediate impact.

**Remediation.** Schedule renewal and automate it.

**How to verify.** Check the `notAfter` date; it should be more than 30 days away.

**References.**

- [CA/Browser Forum Baseline Requirements](https://cabforum.org/baseline-requirements-documents/)

### TLS-008

**The certificate uses a weak key or signature**

- Group: `tls`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The certificate's public key or signature algorithm is below current minimums: RSA under 2048 bits, an elliptic curve under 256 bits, or a SHA-1 signature.

**Why it matters.** Key sizes and signatures below current minimums.

**Remediation.** Reissue the certificate with an RSA key of at least 2048 bits (3072 or more preferred), an elliptic-curve key of at least 256 bits, and a SHA-256 or stronger signature.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null | openssl x509 -noout -text` and read the public key size and signature algorithm.

**References.**

- [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [CA/Browser Forum Baseline Requirements](https://cabforum.org/baseline-requirements-documents/)

### TLS-009

**TLS 1.0 is accepted**

- Group: `tls`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The server completed a handshake using TLS 1.0, a protocol deprecated because of known weaknesses and prohibited by current standards.

**Why it matters.** Deprecated protocol with known weaknesses; prohibited by current standards.

**Remediation.** Disable TLS 1.0 on the server and allow only TLS 1.2 and TLS 1.3.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -tls1`; the handshake should fail.

**References.**

- [RFC 8996 (BCP 195)](https://www.rfc-editor.org/rfc/rfc8996)

### TLS-010

**TLS 1.1 is accepted**

- Group: `tls`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The server completed a handshake using TLS 1.1, a deprecated protocol. There is no practical attack of the same severity as for TLS 1.0, but the protocol is still prohibited by current standards.

**Why it matters.** Deprecated protocol; no practical attack of the same severity as TLS 1.0, but still prohibited.

**Remediation.** Disable TLS 1.1 on the server and allow only TLS 1.2 and TLS 1.3.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -tls1_1`; the handshake should fail.

**References.**

- [RFC 8996 (BCP 195)](https://www.rfc-editor.org/rfc/rfc8996)

### TLS-011

**A broken cipher suite is accepted**

- Group: `tls`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The server completed a handshake using a cipher suite that provides no confidentiality, no authentication, or is broken (RC4, DES, NULL, EXPORT, or anonymous suites).

**Why it matters.** These suites provide no confidentiality, no authentication, or are broken.

**Remediation.** Disable these cipher suites and allow only suites with forward secrecy and authenticated encryption, for example ECDHE with AES-GCM or ChaCha20-Poly1305.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -cipher <suite>` for each suite; the handshake should fail.

**References.**

- [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465)
- [RFC 8996 (BCP 195)](https://www.rfc-editor.org/rfc/rfc8996)

### TLS-012

**The 3DES cipher suite is accepted**

- Group: `tls`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The server completed a handshake using a 3DES cipher suite. 3DES is a deprecated block cipher with a known birthday attack on long sessions.

**Why it matters.** Deprecated block cipher with a known birthday attack on long sessions.

**Remediation.** Disable 3DES cipher suites.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -cipher 3DES`; the handshake should fail.

**References.**

- [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)

### TLS-013

**TLS 1.3 is not offered**

- Group: `tls`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The server did not complete a TLS 1.3 handshake. This is not a vulnerability: TLS 1.3 improves security and handshake speed.

**Why it matters.** Not a vulnerability; TLS 1.3 improves security and handshake speed.

**Remediation.** Enable TLS 1.3 on the server if the software supports it.

**How to verify.** Run `openssl s_client -connect <hostname>:443 -tls1_3`; it should report `Protocol  : TLSv1.3`.

**References.**

- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)
- [Mozilla TLS Configuration Guide](https://wiki.mozilla.org/Security/Server_Side_TLS)

### HTTP-001

**Port 80 serves content without redirecting to HTTPS**

- Group: `https`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** A request to port 80 returned content instead of redirecting to HTTPS. Visitors who type the domain without a scheme send their first request in clear text, where it can be intercepted or modified.

**Why it matters.** Visitors who type the domain without a scheme get a clear-text first request that can be intercepted.

**Remediation.** Redirect every request on port 80 to the same URL on HTTPS with a 301 status, and send HSTS.

**How to verify.** Run `curl -I http://<hostname>/`; it should return `301` with a `Location` that starts with `https://`.

**References.**

- [OWASP Transport Layer Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html)
- [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797)

### HTTP-002

**A redirect chain downgrades from HTTPS to HTTP**

- Group: `https`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** A redirect from an HTTPS URL pointed at an HTTP URL. A secure entry point ends in clear text; the redirect was not followed.

**Why it matters.** A secure entry point ends in clear text.

**Remediation.** Remove the redirect from HTTPS to HTTP; redirect to the HTTPS URL instead.

**How to verify.** Run `curl -IL https://<hostname>/` and confirm that no hop goes from an `https://` URL to an `http://` URL.

**References.**

- [OWASP Transport Layer Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html)

### HTTP-003

**The Strict-Transport-Security header is missing**

- Group: `headers`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The HTTPS response did not carry a valid `Strict-Transport-Security` header, or the header was malformed and would be ignored by browsers. Without HSTS the browser does not enforce HTTPS, so stripping attacks remain possible.

**Why it matters.** Without HSTS the browser does not enforce HTTPS, so stripping attacks remain possible.

**Remediation.** Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response. Start with a short max-age and raise it in stages if the site has HTTP-only subdomains.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that the header is present with a numeric `max-age`.

**References.**

- [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797)
- [OWASP HTTP Strict Transport Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)

### HTTP-004

**The HSTS max-age is shorter than 18 weeks**

- Group: `headers`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** RFC 6797 sets no minimum: `max-age` is how long the browser keeps enforcing HTTPS after it receives the header, and zero removes the policy. A short value means the protection lapses sooner after the last visit. This is a hardening gap, not a vulnerability. The 18-week benchmark (10886400 seconds) comes from the HSTS preload program's historical eligibility criterion, not from the RFC; the current preload requirement is one year (31536000 seconds) with `includeSubDomains` and `preload`. This rule does not assess preload eligibility and does not recommend preloading.

**Why it matters.** A short value means the protection lapses sooner after the last visit; a hardening gap with limited direct impact.

**Remediation.** Use a longer `max-age`, for example 31536000 (one year), once all subdomains support HTTPS. The preload program's own deployment guidance is to raise `max-age` in stages (5 minutes, 1 week, 1 month) while testing.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that `max-age` is at least 10886400.

**References.**

- [RFC 6797 §6.1.1](https://www.rfc-editor.org/rfc/rfc6797#section-6.1.1)
- [RFC 6797 §8.1](https://www.rfc-editor.org/rfc/rfc6797#section-8.1)
- [RFC 6797 §11.2 (non-normative)](https://www.rfc-editor.org/rfc/rfc6797#section-11.2)
- [HSTS Preload List Submission](https://hstspreload.org/)

### HTTP-005

**Active mixed content on the landing page**

- Group: `headers`
- Severity: `high`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The landing page, served over HTTPS, loads a script, stylesheet, frame, or object over clear-text HTTP. An attacker who can modify that subresource can run code inside the secure page.

**Why it matters.** An attacker who can modify the clear-text subresource can run code inside the secure page.

**Remediation.** Load scripts, stylesheets, frames, and objects over HTTPS only, or from the same origin.

**How to verify.** Open the page in a browser with the developer console and confirm that there are no mixed-content warnings.

**References.**

- [W3C Mixed Content](https://www.w3.org/TR/mixed-content/)
- [MDN Mixed Content](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content)

### HTTP-006

**Passive mixed content on the landing page**

- Group: `headers`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The landing page, served over HTTPS, loads an image, video, or audio file over clear-text HTTP. Those subresources can be replaced or observed; there is no code execution.

**Why it matters.** Clear-text subresources can be replaced or observed; no code execution.

**Remediation.** Load images, video, and audio over HTTPS.

**How to verify.** Open the page in a browser with the developer console and confirm that there are no mixed-content warnings.

**References.**

- [W3C Mixed Content](https://www.w3.org/TR/mixed-content/)
- [MDN Mixed Content](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content)

### HDR-001

**The Content-Security-Policy header is missing**

- Group: `headers`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The response did not carry a `Content-Security-Policy` header. CSP is defense in depth against script injection; its absence does not mean that injection is possible.

**Why it matters.** CSP is defense in depth against script injection; its absence does not mean injection is possible.

**Remediation.** Send a `Content-Security-Policy` header that restricts script sources, for example `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that `Content-Security-Policy` is present.

**References.**

- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)

### HDR-002

**The Content-Security-Policy contains unsafe directives**

- Group: `headers`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** A directive that governs scripts in the enforcing policy allows `unsafe-inline`, `unsafe-eval`, `data:` sources, or a wildcard source. That weakens the policy's protection against injected scripts.

**Why it matters.** `unsafe-inline`, `unsafe-eval`, `data:`, or wildcard script sources weaken the policy.

**Remediation.** Remove `unsafe-inline`, `unsafe-eval`, `data:` sources, and wildcards from the directives that govern scripts; use nonces or hashes for inline scripts.

**How to verify.** Run `curl -sI https://<hostname>/ | grep -i content-security-policy` and read `script-src` and `default-src`.

**References.**

- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)

### HDR-003

**The Content-Security-Policy is report-only**

- Group: `headers`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The response carried a `Content-Security-Policy-Report-Only` header and no enforcing policy. The policy is not enforced; it only collects reports.

**Why it matters.** The policy is not enforced; it only collects reports.

**Remediation.** After reviewing the reports, send the policy in the enforcing `Content-Security-Policy` header.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that `Content-Security-Policy` (not only the report-only variant) is present.

**References.**

- [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)

### HDR-004

**X-Content-Type-Options is missing or is not nosniff**

- Group: `headers`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The response did not carry `X-Content-Type-Options: nosniff`. MIME sniffing can turn uploads into executable content in limited cases.

**Why it matters.** MIME sniffing can turn uploads into executable content in limited cases.

**Remediation.** Send `X-Content-Type-Options: nosniff` on every response.

**How to verify.** Run `curl -I https://<hostname>/` and confirm the header value is `nosniff`.

**References.**

- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [MDN X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options)

### HDR-005

**No clickjacking protection**

- Group: `headers`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The response has neither an `X-Frame-Options` header nor a `frame-ancestors` directive in an enforcing Content-Security-Policy, so the page can be framed by another site. The impact depends on what the page lets users do.

**Why it matters.** The page can be framed by another site; impact depends on what the page lets users do.

**Remediation.** Send `Content-Security-Policy: frame-ancestors 'none'` (or the origins that may frame the page) and `X-Frame-Options: DENY` for older browsers.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that `X-Frame-Options` or a CSP `frame-ancestors` directive is present.

**References.**

- [RFC 7034](https://www.rfc-editor.org/rfc/rfc7034)
- [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)

### HDR-006

**The Referrer-Policy header is missing**

- Group: `headers`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The response did not carry a `Referrer-Policy` header, so full URLs, including paths and query strings, may be sent to other sites.

**Why it matters.** Full URLs, including paths and query strings, may be sent to other sites.

**Remediation.** Send `Referrer-Policy: strict-origin-when-cross-origin` or a stricter value.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that the header is present.

**References.**

- [W3C Referrer Policy](https://www.w3.org/TR/referrer-policy/)
- [MDN Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy)

### HDR-007

**The Permissions-Policy header is missing**

- Group: `headers`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The response did not carry a `Permissions-Policy` header, so browser features are not restricted. This is defense in depth.

**Why it matters.** Browser features are not restricted; defense in depth.

**Remediation.** Send a `Permissions-Policy` header that disables the features the site does not use, for example `Permissions-Policy: camera=(), microphone=(), geolocation=()`.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that the header is present.

**References.**

- [MDN Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy)

### HDR-008

**The Cross-Origin-Opener-Policy header is missing**

- Group: `headers`
- Severity: `info`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The response did not carry a `Cross-Origin-Opener-Policy` header, so cross-origin window isolation is not enabled.

**Why it matters.** Cross-origin window isolation is not enabled.

**Remediation.** Send `Cross-Origin-Opener-Policy: same-origin`.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that the header is present.

**References.**

- [MDN Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy)

### HDR-009

**A server or technology version is disclosed in headers**

- Group: `headers`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** A response header such as `Server` or `X-Powered-By` contains a software version. This aids reconnaissance; it is not a vulnerability by itself.

**Why it matters.** Aids reconnaissance; not a vulnerability by itself.

**Remediation.** Remove version numbers from the `Server` header and disable headers such as `X-Powered-By`.

**How to verify.** Run `curl -I https://<hostname>/` and confirm that no header contains a version number.

**References.**

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

### CKI-001

**A cookie is set without the Secure attribute**

- Group: `cookies`
- Severity: `info`
- Evidence status: `informational`
- Rule version: `1.0.0`

**Description.** The landing page set a cookie without the `Secure` attribute. The cookie is also sent over clear text when the site is reachable over HTTP. The purpose of the cookie was not verified by this assessment, so this is an observation for the asset owner to confirm.

**Why it matters.** The cookie is also sent over clear text when the site is reachable over HTTP. The impact depends on what the cookie holds, which Phase 1 does not verify.

**Remediation.** If the cookie is meant to be confidential, add the `Secure` attribute, together with `HttpOnly` and `SameSite`.

**How to verify.** Run `curl -sI https://<hostname>/ | grep -i set-cookie` and check each cookie.

**References.**

- [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

### CKI-002

**A cookie is set without the HttpOnly attribute**

- Group: `cookies`
- Severity: `info`
- Evidence status: `informational`
- Rule version: `1.0.0`

**Description.** The landing page set a cookie without the `HttpOnly` attribute, so a script can read it if injection occurs. Analytics and preference cookies are commonly readable by design. The purpose of the cookie was not verified by this assessment.

**Why it matters.** Script can read the cookie if injection occurs. Analytics and preference cookies are commonly readable by design, and Phase 1 does not verify the cookie's purpose.

**Remediation.** If the cookie is meant to be confidential, add the `HttpOnly` attribute.

**How to verify.** Run `curl -sI https://<hostname>/ | grep -i set-cookie` and check each cookie.

**References.**

- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

### CKI-003

**A cookie is set without the SameSite attribute**

- Group: `cookies`
- Severity: `info`
- Evidence status: `informational`
- Rule version: `1.0.0`

**Description.** The landing page set a cookie without the `SameSite` attribute. Modern browsers default to `Lax`; the exposure depends on what the cookie is used for. The purpose of the cookie was not verified by this assessment.

**Why it matters.** Cross-site request forgery exposure; modern browsers default to `Lax`, and the exposure depends on what the cookie is used for.

**Remediation.** Set `SameSite=Lax` or `SameSite=Strict` on the cookie.

**How to verify.** Run `curl -sI https://<hostname>/ | grep -i set-cookie` and check each cookie.

**References.**

- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

### DNS-001

**No SPF record was found**

- Group: `dns`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** No TXT record starting with `v=spf1` was found at the zone apex. Anyone can send mail that appears to come from the domain.

**Why it matters.** Anyone can send mail that appears to come from the domain.

**Remediation.** Publish a TXT record at the domain that starts with `v=spf1`, lists the servers allowed to send mail, and ends with `-all`.

**How to verify.** Run `dig TXT <domain> +short`; it should print a record starting with `v=spf1`.

**References.**

- [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208)

### DNS-002

**The SPF policy authorizes everyone**

- Group: `dns`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The SPF record ends with `+all` or `?all`, or has no `all` mechanism (which RFC 7208 treats as `?all`). The record therefore permits all senders.

**Why it matters.** The SPF record explicitly permits all senders.

**Remediation.** Replace `+all` or `?all` with `-all` once every legitimate sender is listed.

**How to verify.** Run `dig TXT <domain> +short` and confirm that the record ends with `-all`.

**References.**

- [RFC 7208 §5.1](https://www.rfc-editor.org/rfc/rfc7208#section-5.1)

### DNS-003

**The SPF policy is a soft fail**

- Group: `dns`
- Severity: `info`
- Evidence status: `informational`
- Rule version: `1.0.0`

**Description.** The SPF record ends with `~all`. This is common and is not a misconfiguration; `-all` is stricter once all senders are known.

**Why it matters.** Common and not a misconfiguration; `-all` is stricter once all senders are known.

**Remediation.** Consider `-all` once all senders are known; keep `~all` while migrating.

**How to verify.** Run `dig TXT <domain> +short` and read the final mechanism.

**References.**

- [RFC 7208 §5.1](https://www.rfc-editor.org/rfc/rfc7208#section-5.1)

### DNS-004

**No DMARC record was found**

- Group: `dns`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** No TXT record starting with `v=DMARC1` was found at `_dmarc.<zone apex>`. Receivers have no policy for mail that fails SPF or DKIM.

**Why it matters.** Receivers have no policy for mail that fails SPF or DKIM.

**Remediation.** Publish a TXT record at `_dmarc.<domain>` that starts with `v=DMARC1;` and contains a `p=` policy.

**How to verify.** Run `dig TXT _dmarc.<domain> +short`; it should print a record starting with `v=DMARC1`.

**References.**

- [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489)

### DNS-005

**The DMARC policy is p=none**

- Group: `dns`
- Severity: `low`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The DMARC record sets `p=none`, which is monitoring only; receivers take no action on mail that fails authentication.

**Why it matters.** Monitoring only; no enforcement.

**Remediation.** Move to `p=quarantine` and then `p=reject` after reviewing aggregate reports.

**How to verify.** Run `dig TXT _dmarc.<domain> +short` and confirm that `p=` is `quarantine` or `reject`.

**References.**

- [RFC 7489 §6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.3)

### DNS-006

**No CAA record was found**

- Group: `dns`
- Severity: `info`
- Evidence status: `informational`
- Rule version: `1.0.0`

**Description.** No CAA record was found for the host or any of its parent domains up to the zone apex. Any public certificate authority may issue for the domain; absence is not a vulnerability.

**Why it matters.** Any public CA may issue for the domain; absence is not a vulnerability.

**Remediation.** Publish a CAA record that lists the certificate authorities allowed to issue for the domain, for example `0 issue "letsencrypt.org"`.

**How to verify.** Run `dig CAA <domain> +short`; it should print at least one record.

**References.**

- [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659)

### DNS-007

**DNSSEC is not enabled**

- Group: `dns`
- Severity: `info`
- Evidence status: `informational`
- Rule version: `1.0.0`

**Description.** No DNSKEY record was found for the host's zone, so DNS answers are not cryptographically validated. This is common and is not a vulnerability.

**Why it matters.** DNS answers are not cryptographically validated; common and not a vulnerability.

**Remediation.** Enable DNSSEC for the zone with the DNS provider.

**How to verify.** Run `dig DNSKEY <domain> +dnssec +short`; it should print at least one key.

**References.**

- [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033)
- [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034)
- [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035)

### CFG-001

**The security.txt file is missing**

- Group: `content`
- Severity: `info`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The path `/.well-known/security.txt` returned 404, so the site publishes no contact for vulnerability reports.

**Why it matters.** No published contact for vulnerability reports.

**Remediation.** Publish `/.well-known/security.txt` with at least a `Contact:` field, as described in RFC 9116.

**How to verify.** Run `curl -s https://<hostname>/.well-known/security.txt`; it should return the file.

**References.**

- [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)

### CFG-002

**Directory listing is enabled on the landing page**

- Group: `content`
- Severity: `medium`
- Evidence status: `evidence_confirmed`
- Rule version: `1.0.0`

**Description.** The landing page looks like an automatically generated directory index: it carries an index marker and a listing-like structure. The server lists its files; the exposure depends on what is present.

**Why it matters.** The server lists its files; exposure depends on what is present.

**Remediation.** Disable directory listing in the web server configuration.

**How to verify.** Open the landing page in a browser and confirm that it no longer shows an index of files.

**References.**

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

## Notes on the catalog

- **Cookie rules are informational.** The three `CKI` rules describe the attribute that was observed and say that the purpose of the cookie was not verified. A cookie name alone is never treated as proof that a cookie is a session cookie.
- **`version_indicator` is not produced in Phase 1.** No version-to-vulnerability mapping exists yet, so no rule emits that status.
- **HTTP-004 and the 18-week value.** RFC 6797 sets no minimum `max-age`. The benchmark of 10886400 seconds (18 weeks) is the HSTS preload program's historical eligibility criterion; the rule says so and does not assess preload eligibility.
- **Where the DNS records are read.** SPF and DMARC are read at the zone apex only. CAA is read from the hostname up to the apex, as a certificate authority would. DNSSEC is read at the apex.
- **TLS-005 is inferred.** The scanner sees the leaf certificate only, so an incomplete chain is inferred from the verification result and from the certificate's own issuer location. The issuer URL is never fetched.
- **TLS-012 has no live positive test.** When the client cannot offer a 3DES suite, the probe records the check as not assessed instead of guessing.
- **A server that presents no certificate** has its certificate rules recorded as not assessed; the protocol and cipher rules still apply.
- **How findings are shown.** The interface and the PDF report show the title, description, severity, evidence status, the evidence, the remediation, the verification steps, and the references. The interface prints the description under "What it means" and the report under "Why this matters". The separate rationale in this document is not stored on the finding and is shown in neither. The report's sections are the executive summary, asset information, assessment scope and coverage, findings, the severity legend, and detected technologies.

## Regenerating this document

The tables and the rule sections were produced by a script outside the repository (decision D5(a) of `docs/09-wp12-documentation-runbook-and-acceptance.md`). The catalog itself can be exported from `backend/` without a database or any setting:

```bash
cd backend
./.venv/bin/python -c \
  "import dataclasses, json; from app.scanner.rules.catalog import _RULES; \
   print(json.dumps([dataclasses.asdict(rule) for rule in _RULES], indent=1))"
```

The document is a copy of the catalog at the commit that introduced it. When the catalog changes, regenerate it; nothing in the test suite compares the two.
