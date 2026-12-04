"""The Phase 1 rule catalog: forty rules in six groups (plan Section 5.3).

Every rule carries its id, severity, evidence status, plain-language texts,
remediation, verification steps, references, and a rule version that is stored
on every finding it produces. Checks never write their own finding text; they
emit a rule id and evidence, and the texts come from here.

Severity describes how serious the observed configuration is if it is misused
or exploited. It is not proof of exploitability: no exploitation is attempted.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.constants import RULE_CATALOG_VERSION

CATALOG_VERSION = RULE_CATALOG_VERSION

# Plain-language statement shown next to the severity legend in the UI and reports.
SEVERITY_MEANING = {
    "critical": "The observed configuration is expected to break the security guarantee for normal use or to expose all users.",
    "high": "The observed configuration removes an important protection or enables a practical attack under common conditions.",
    "medium": "The observed configuration weakens a protection; misuse requires additional conditions or has limited impact.",
    "low": "A hardening gap with limited direct impact.",
    "info": "An observation or hygiene item with no direct security impact.",
}

EVIDENCE_MEANING = {
    "evidence_confirmed": "The observation was captured directly and is a deviation from a recommended configuration. It is not a claim that exploitation was demonstrated.",
    "informational": "An observation that is not a deviation in itself.",
    "version_indicator": "A version-based indicator. Not produced in Phase 1, because no version-to-vulnerability mapping exists yet.",
}

OWASP_TLS = (
    "OWASP Transport Layer Protection Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
)
OWASP_HSTS = (
    "OWASP HTTP Strict Transport Security Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
)
OWASP_CSP = (
    "OWASP Content Security Policy Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
)
OWASP_CLICK = (
    "OWASP Clickjacking Defense Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
)
OWASP_SESSION = (
    "OWASP Session Management Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
)
OWASP_HEADERS = ("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/")
OWASP_WSTG = ("OWASP Web Security Testing Guide", "https://owasp.org/www-project-web-security-testing-guide/")
MOZILLA_TLS = ("Mozilla TLS Configuration Guide", "https://wiki.mozilla.org/Security/Server_Side_TLS")
CABF_BR = ("CA/Browser Forum Baseline Requirements", "https://cabforum.org/baseline-requirements-documents/")
RFC_5280 = ("RFC 5280", "https://www.rfc-editor.org/rfc/rfc5280")
RFC_6797 = ("RFC 6797", "https://www.rfc-editor.org/rfc/rfc6797")
RFC_8996 = ("RFC 8996 (BCP 195)", "https://www.rfc-editor.org/rfc/rfc8996")
RFC_8446 = ("RFC 8446", "https://www.rfc-editor.org/rfc/rfc8446")
RFC_7208 = ("RFC 7208", "https://www.rfc-editor.org/rfc/rfc7208")
RFC_7489 = ("RFC 7489", "https://www.rfc-editor.org/rfc/rfc7489")
W3C_MIXED = ("W3C Mixed Content", "https://www.w3.org/TR/mixed-content/")
MDN_MIXED = ("MDN Mixed Content", "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content")


@dataclass(frozen=True)
class Reference:
    name: str
    url: str


@dataclass(frozen=True)
class Rule:
    id: str
    group: str
    severity: str
    evidence_status: str
    title: str
    description: str
    rationale: str
    remediation: str
    verification_steps: str
    references: tuple[Reference, ...]
    version: str = CATALOG_VERSION


def _rule(
    rule_id: str,
    group: str,
    severity: str,
    title: str,
    description: str,
    rationale: str,
    remediation: str,
    verification_steps: str,
    references: tuple[tuple[str, str], ...],
    evidence_status: str = "evidence_confirmed",
) -> Rule:
    return Rule(
        id=rule_id,
        group=group,
        severity=severity,
        evidence_status=evidence_status,
        title=title,
        description=description,
        rationale=rationale,
        remediation=remediation,
        verification_steps=verification_steps,
        references=tuple(Reference(name, url) for name, url in references),
    )


_RULES: tuple[Rule, ...] = (
    # ------------------------------------------------------------------ TLS
    _rule(
        "TLS-001",
        "https",
        "critical",
        "HTTPS is not available on port 443",
        "No TLS handshake could be completed with the host on port 443, so the site is not reachable over HTTPS. "
        "Any traffic that reaches it is not encrypted and the server is not authenticated; browsers warn users or block access.",
        "Traffic is not encrypted and the server is not authenticated; browsers warn users.",
        "Enable HTTPS on port 443 with a valid certificate from a publicly trusted certificate authority, and redirect HTTP requests to HTTPS.",
        "Run `curl -I https://<hostname>/` and confirm that the request succeeds. Then run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null` and confirm `Verify return code: 0 (ok)`.",
        (OWASP_TLS, MOZILLA_TLS),
    ),
    _rule(
        "TLS-002",
        "tls",
        "critical",
        "The TLS certificate is expired or not yet valid",
        "The certificate presented by the host is outside its validity period. Browsers block access with a full-page warning, and users who click through lose the guarantee that they are talking to the intended server.",
        "Browsers block access with a full-page warning; users who click through lose server authentication.",
        "Renew the certificate, configure automatic renewal (for example with ACME), replace the certificate on the server, and reload the service.",
        "Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null | openssl x509 -noout -dates` and confirm that `notBefore` is in the past and `notAfter` in the future.",
        (RFC_5280, CABF_BR),
    ),
    _rule(
        "TLS-003",
        "tls",
        "critical",
        "The certificate does not match the hostname",
        "The certificate presented by the host does not list this hostname. A browser cannot confirm that the server is the intended host and shows a full-page warning.",
        "Same effect as an expired certificate: the server cannot prove it is the intended host.",
        "Issue a certificate that includes this hostname in its Subject Alternative Name extension and configure the server to present it.",
        "Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null | openssl x509 -noout -ext subjectAltName` and confirm that the hostname is listed.",
        (
            ("RFC 6125", "https://www.rfc-editor.org/rfc/rfc6125"),
            ("RFC 5280 §4.2.1.6", "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6"),
        ),
    ),
    _rule(
        "TLS-004",
        "tls",
        "high",
        "The certificate chain is not trusted",
        "The chain presented by the host could not be verified against the trust store: the certificate is self-signed or was issued by an authority that is not publicly trusted. The connection is encrypted, but the server's identity is not vouched for by a trusted authority.",
        "The connection is encrypted, but the server's identity is not vouched for by a trusted authority.",
        "Replace the certificate with one issued by a publicly trusted certificate authority and configure the server to send the full chain (leaf and intermediates).",
        "Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null` and confirm `Verify return code: 0 (ok)`.",
        (("RFC 5280 §6.1", "https://www.rfc-editor.org/rfc/rfc5280#section-6.1"), MOZILLA_TLS),
    ),
    _rule(
        "TLS-005",
        "tls",
        "medium",
        "The certificate chain is incomplete",
        "The server sent a chain that cannot be completed from the trust store: the issuer certificate was not sent, and clients normally obtain it from the address in the certificate's Authority Information Access extension. Some clients connect because they have cached the missing certificate; others fail.",
        "Some clients connect (desktop browsers with cached intermediates); others fail (mobile, API clients). An interoperability and availability risk.",
        "Configure the server to send the full chain: the leaf certificate followed by every intermediate certificate, in order.",
        "Run `openssl s_client -connect <hostname>:443 -servername <hostname> -showcerts </dev/null`; it should print more than one certificate and end with `Verify return code: 0 (ok)`.",
        (("RFC 8446 §4.4.2", "https://www.rfc-editor.org/rfc/rfc8446#section-4.4.2"), MOZILLA_TLS),
    ),
    _rule(
        "TLS-006",
        "tls",
        "high",
        "The certificate expires within 14 days",
        "The certificate's `notAfter` date is less than 14 days away. When it passes, browsers will block access until the certificate is replaced.",
        "Imminent loss of service and of the trust signal; a sign that renewal is not automated.",
        "Renew the certificate now and automate renewal so that it is replaced well before expiry.",
        "Check the `notAfter` date; it should be more than 14 days away.",
        (CABF_BR,),
    ),
    _rule(
        "TLS-007",
        "tls",
        "medium",
        "The certificate expires within 30 days",
        "The certificate's `notAfter` date is between 15 and 30 days away. There is no immediate impact, but the renewal window is closing.",
        "The renewal window is closing; no immediate impact.",
        "Schedule renewal and automate it.",
        "Check the `notAfter` date; it should be more than 30 days away.",
        (CABF_BR,),
    ),
    _rule(
        "TLS-008",
        "tls",
        "high",
        "The certificate uses a weak key or signature",
        "The certificate's public key or signature algorithm is below current minimums: RSA under 2048 bits, an elliptic curve under 256 bits, or a SHA-1 signature.",
        "Key sizes and signatures below current minimums.",
        "Reissue the certificate with an RSA key of at least 2048 bits (3072 or more preferred), an elliptic-curve key of at least 256 bits, and a SHA-256 or stronger signature.",
        "Run `openssl s_client -connect <hostname>:443 -servername <hostname> </dev/null | openssl x509 -noout -text` and read the public key size and signature algorithm.",
        (("NIST SP 800-57 Part 1 Rev. 5", "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"), CABF_BR),
    ),
    _rule(
        "TLS-009",
        "tls",
        "high",
        "TLS 1.0 is accepted",
        "The server completed a handshake using TLS 1.0, a protocol deprecated because of known weaknesses and prohibited by current standards.",
        "Deprecated protocol with known weaknesses; prohibited by current standards.",
        "Disable TLS 1.0 on the server and allow only TLS 1.2 and TLS 1.3.",
        "Run `openssl s_client -connect <hostname>:443 -tls1`; the handshake should fail.",
        (RFC_8996,),
    ),
    _rule(
        "TLS-010",
        "tls",
        "medium",
        "TLS 1.1 is accepted",
        "The server completed a handshake using TLS 1.1, a deprecated protocol. There is no practical attack of the same severity as for TLS 1.0, but the protocol is still prohibited by current standards.",
        "Deprecated protocol; no practical attack of the same severity as TLS 1.0, but still prohibited.",
        "Disable TLS 1.1 on the server and allow only TLS 1.2 and TLS 1.3.",
        "Run `openssl s_client -connect <hostname>:443 -tls1_1`; the handshake should fail.",
        (RFC_8996,),
    ),
    _rule(
        "TLS-011",
        "tls",
        "high",
        "A broken cipher suite is accepted",
        "The server completed a handshake using a cipher suite that provides no confidentiality, no authentication, or is broken (RC4, DES, NULL, EXPORT, or anonymous suites).",
        "These suites provide no confidentiality, no authentication, or are broken.",
        "Disable these cipher suites and allow only suites with forward secrecy and authenticated encryption, for example ECDHE with AES-GCM or ChaCha20-Poly1305.",
        "Run `openssl s_client -connect <hostname>:443 -cipher <suite>` for each suite; the handshake should fail.",
        (("RFC 7465", "https://www.rfc-editor.org/rfc/rfc7465"), RFC_8996),
    ),
    _rule(
        "TLS-012",
        "tls",
        "medium",
        "The 3DES cipher suite is accepted",
        "The server completed a handshake using a 3DES cipher suite. 3DES is a deprecated block cipher with a known birthday attack on long sessions.",
        "Deprecated block cipher with a known birthday attack on long sessions.",
        "Disable 3DES cipher suites.",
        "Run `openssl s_client -connect <hostname>:443 -cipher 3DES`; the handshake should fail.",
        (("NIST SP 800-131A Rev. 2", "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"),),
    ),
    _rule(
        "TLS-013",
        "tls",
        "low",
        "TLS 1.3 is not offered",
        "The server did not complete a TLS 1.3 handshake. This is not a vulnerability: TLS 1.3 improves security and handshake speed.",
        "Not a vulnerability; TLS 1.3 improves security and handshake speed.",
        "Enable TLS 1.3 on the server if the software supports it.",
        "Run `openssl s_client -connect <hostname>:443 -tls1_3`; it should report `Protocol  : TLSv1.3`.",
        (RFC_8446, MOZILLA_TLS),
    ),
    # ----------------------------------------------------------------- HTTP
    _rule(
        "HTTP-001",
        "https",
        "high",
        "Port 80 serves content without redirecting to HTTPS",
        "A request to port 80 returned content instead of redirecting to HTTPS. Visitors who type the domain without a scheme send their first request in clear text, where it can be intercepted or modified.",
        "Visitors who type the domain without a scheme get a clear-text first request that can be intercepted.",
        "Redirect every request on port 80 to the same URL on HTTPS with a 301 status, and send HSTS.",
        "Run `curl -I http://<hostname>/`; it should return `301` with a `Location` that starts with `https://`.",
        (OWASP_TLS, RFC_6797),
    ),
    _rule(
        "HTTP-002",
        "https",
        "high",
        "A redirect chain downgrades from HTTPS to HTTP",
        "A redirect from an HTTPS URL pointed at an HTTP URL. A secure entry point ends in clear text; the redirect was not followed.",
        "A secure entry point ends in clear text.",
        "Remove the redirect from HTTPS to HTTP; redirect to the HTTPS URL instead.",
        "Run `curl -IL https://<hostname>/` and confirm that no hop goes from an `https://` URL to an `http://` URL.",
        (OWASP_TLS,),
    ),
    _rule(
        "HTTP-003",
        "headers",
        "medium",
        "The Strict-Transport-Security header is missing",
        "The HTTPS response did not carry a valid `Strict-Transport-Security` header, or the header was malformed and would be ignored by browsers. Without HSTS the browser does not enforce HTTPS, so stripping attacks remain possible.",
        "Without HSTS the browser does not enforce HTTPS, so stripping attacks remain possible.",
        "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response. Start with a short max-age and raise it in stages if the site has HTTP-only subdomains.",
        "Run `curl -I https://<hostname>/` and confirm that the header is present with a numeric `max-age`.",
        (RFC_6797, OWASP_HSTS),
    ),
    _rule(
        "HTTP-004",
        "headers",
        "low",
        "The HSTS max-age is shorter than 18 weeks",
        "RFC 6797 sets no minimum: `max-age` is how long the browser keeps enforcing HTTPS after it receives the header, and zero removes the policy. A short value means the protection lapses sooner after the last visit. "
        "This is a hardening gap, not a vulnerability. The 18-week benchmark (10886400 seconds) comes from the HSTS preload program's historical eligibility criterion, not from the RFC; the current preload requirement is one year (31536000 seconds) with `includeSubDomains` and `preload`. This rule does not assess preload eligibility and does not recommend preloading.",
        "A short value means the protection lapses sooner after the last visit; a hardening gap with limited direct impact.",
        "Use a longer `max-age`, for example 31536000 (one year), once all subdomains support HTTPS. The preload program's own deployment guidance is to raise `max-age` in stages (5 minutes, 1 week, 1 month) while testing.",
        "Run `curl -I https://<hostname>/` and confirm that `max-age` is at least 10886400.",
        (
            ("RFC 6797 §6.1.1", "https://www.rfc-editor.org/rfc/rfc6797#section-6.1.1"),
            ("RFC 6797 §8.1", "https://www.rfc-editor.org/rfc/rfc6797#section-8.1"),
            ("RFC 6797 §11.2 (non-normative)", "https://www.rfc-editor.org/rfc/rfc6797#section-11.2"),
            ("HSTS Preload List Submission", "https://hstspreload.org/"),
        ),
    ),
    _rule(
        "HTTP-005",
        "headers",
        "high",
        "Active mixed content on the landing page",
        "The landing page, served over HTTPS, loads a script, stylesheet, frame, or object over clear-text HTTP. An attacker who can modify that subresource can run code inside the secure page.",
        "An attacker who can modify the clear-text subresource can run code inside the secure page.",
        "Load scripts, stylesheets, frames, and objects over HTTPS only, or from the same origin.",
        "Open the page in a browser with the developer console and confirm that there are no mixed-content warnings.",
        (W3C_MIXED, MDN_MIXED),
    ),
    _rule(
        "HTTP-006",
        "headers",
        "medium",
        "Passive mixed content on the landing page",
        "The landing page, served over HTTPS, loads an image, video, or audio file over clear-text HTTP. Those subresources can be replaced or observed; there is no code execution.",
        "Clear-text subresources can be replaced or observed; no code execution.",
        "Load images, video, and audio over HTTPS.",
        "Open the page in a browser with the developer console and confirm that there are no mixed-content warnings.",
        (W3C_MIXED, MDN_MIXED),
    ),
    # -------------------------------------------------------------- headers
    _rule(
        "HDR-001",
        "headers",
        "medium",
        "The Content-Security-Policy header is missing",
        "The response did not carry a `Content-Security-Policy` header. CSP is defense in depth against script injection; its absence does not mean that injection is possible.",
        "CSP is defense in depth against script injection; its absence does not mean injection is possible.",
        "Send a `Content-Security-Policy` header that restricts script sources, for example `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.",
        "Run `curl -I https://<hostname>/` and confirm that `Content-Security-Policy` is present.",
        (OWASP_CSP,),
    ),
    _rule(
        "HDR-002",
        "headers",
        "medium",
        "The Content-Security-Policy contains unsafe directives",
        "A directive that governs scripts in the enforcing policy allows `unsafe-inline`, `unsafe-eval`, `data:` sources, or a wildcard source. That weakens the policy's protection against injected scripts.",
        "`unsafe-inline`, `unsafe-eval`, `data:`, or wildcard script sources weaken the policy.",
        "Remove `unsafe-inline`, `unsafe-eval`, `data:` sources, and wildcards from the directives that govern scripts; use nonces or hashes for inline scripts.",
        "Run `curl -sI https://<hostname>/ | grep -i content-security-policy` and read `script-src` and `default-src`.",
        (OWASP_CSP,),
    ),
    _rule(
        "HDR-003",
        "headers",
        "low",
        "The Content-Security-Policy is report-only",
        "The response carried a `Content-Security-Policy-Report-Only` header and no enforcing policy. The policy is not enforced; it only collects reports.",
        "The policy is not enforced; it only collects reports.",
        "After reviewing the reports, send the policy in the enforcing `Content-Security-Policy` header.",
        "Run `curl -I https://<hostname>/` and confirm that `Content-Security-Policy` (not only the report-only variant) is present.",
        (("W3C Content Security Policy Level 3", "https://www.w3.org/TR/CSP3/"),),
    ),
    _rule(
        "HDR-004",
        "headers",
        "low",
        "X-Content-Type-Options is missing or is not nosniff",
        "The response did not carry `X-Content-Type-Options: nosniff`. MIME sniffing can turn uploads into executable content in limited cases.",
        "MIME sniffing can turn uploads into executable content in limited cases.",
        "Send `X-Content-Type-Options: nosniff` on every response.",
        "Run `curl -I https://<hostname>/` and confirm the header value is `nosniff`.",
        (
            OWASP_HEADERS,
            (
                "MDN X-Content-Type-Options",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
            ),
        ),
    ),
    _rule(
        "HDR-005",
        "headers",
        "medium",
        "No clickjacking protection",
        "The response has neither an `X-Frame-Options` header nor a `frame-ancestors` directive in an enforcing Content-Security-Policy, so the page can be framed by another site. The impact depends on what the page lets users do.",
        "The page can be framed by another site; impact depends on what the page lets users do.",
        "Send `Content-Security-Policy: frame-ancestors 'none'` (or the origins that may frame the page) and `X-Frame-Options: DENY` for older browsers.",
        "Run `curl -I https://<hostname>/` and confirm that `X-Frame-Options` or a CSP `frame-ancestors` directive is present.",
        (("RFC 7034", "https://www.rfc-editor.org/rfc/rfc7034"), OWASP_CLICK),
    ),
    _rule(
        "HDR-006",
        "headers",
        "low",
        "The Referrer-Policy header is missing",
        "The response did not carry a `Referrer-Policy` header, so full URLs, including paths and query strings, may be sent to other sites.",
        "Full URLs, including paths and query strings, may be sent to other sites.",
        "Send `Referrer-Policy: strict-origin-when-cross-origin` or a stricter value.",
        "Run `curl -I https://<hostname>/` and confirm that the header is present.",
        (
            ("W3C Referrer Policy", "https://www.w3.org/TR/referrer-policy/"),
            ("MDN Referrer-Policy", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"),
        ),
    ),
    _rule(
        "HDR-007",
        "headers",
        "low",
        "The Permissions-Policy header is missing",
        "The response did not carry a `Permissions-Policy` header, so browser features are not restricted. This is defense in depth.",
        "Browser features are not restricted; defense in depth.",
        "Send a `Permissions-Policy` header that disables the features the site does not use, for example `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
        "Run `curl -I https://<hostname>/` and confirm that the header is present.",
        (("MDN Permissions-Policy", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"),),
    ),
    _rule(
        "HDR-008",
        "headers",
        "info",
        "The Cross-Origin-Opener-Policy header is missing",
        "The response did not carry a `Cross-Origin-Opener-Policy` header, so cross-origin window isolation is not enabled.",
        "Cross-origin window isolation is not enabled.",
        "Send `Cross-Origin-Opener-Policy: same-origin`.",
        "Run `curl -I https://<hostname>/` and confirm that the header is present.",
        (
            (
                "MDN Cross-Origin-Opener-Policy",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
            ),
        ),
    ),
    _rule(
        "HDR-009",
        "headers",
        "low",
        "A server or technology version is disclosed in headers",
        "A response header such as `Server` or `X-Powered-By` contains a software version. This aids reconnaissance; it is not a vulnerability by itself.",
        "Aids reconnaissance; not a vulnerability by itself.",
        "Remove version numbers from the `Server` header and disable headers such as `X-Powered-By`.",
        "Run `curl -I https://<hostname>/` and confirm that no header contains a version number.",
        (OWASP_WSTG,),
    ),
    # -------------------------------------------------------------- cookies
    _rule(
        "CKI-001",
        "cookies",
        "info",
        "A cookie is set without the Secure attribute",
        "The landing page set a cookie without the `Secure` attribute. The cookie is also sent over clear text when the site is reachable over HTTP. The purpose of the cookie was not verified by this assessment, so this is an observation for the asset owner to confirm.",
        "The cookie is also sent over clear text when the site is reachable over HTTP. The impact depends on what the cookie holds, which Phase 1 does not verify.",
        "If the cookie is meant to be confidential, add the `Secure` attribute, together with `HttpOnly` and `SameSite`.",
        "Run `curl -sI https://<hostname>/ | grep -i set-cookie` and check each cookie.",
        (("RFC 6265", "https://www.rfc-editor.org/rfc/rfc6265"), OWASP_SESSION),
        evidence_status="informational",
    ),
    _rule(
        "CKI-002",
        "cookies",
        "info",
        "A cookie is set without the HttpOnly attribute",
        "The landing page set a cookie without the `HttpOnly` attribute, so a script can read it if injection occurs. Analytics and preference cookies are commonly readable by design. The purpose of the cookie was not verified by this assessment.",
        "Script can read the cookie if injection occurs. Analytics and preference cookies are commonly readable by design, and Phase 1 does not verify the cookie's purpose.",
        "If the cookie is meant to be confidential, add the `HttpOnly` attribute.",
        "Run `curl -sI https://<hostname>/ | grep -i set-cookie` and check each cookie.",
        (OWASP_SESSION,),
        evidence_status="informational",
    ),
    _rule(
        "CKI-003",
        "cookies",
        "info",
        "A cookie is set without the SameSite attribute",
        "The landing page set a cookie without the `SameSite` attribute. Modern browsers default to `Lax`; the exposure depends on what the cookie is used for. The purpose of the cookie was not verified by this assessment.",
        "Cross-site request forgery exposure; modern browsers default to `Lax`, and the exposure depends on what the cookie is used for.",
        "Set `SameSite=Lax` or `SameSite=Strict` on the cookie.",
        "Run `curl -sI https://<hostname>/ | grep -i set-cookie` and check each cookie.",
        (OWASP_SESSION,),
        evidence_status="informational",
    ),
    # ------------------------------------------------------------------ DNS
    _rule(
        "DNS-001",
        "dns",
        "medium",
        "No SPF record was found",
        "No TXT record starting with `v=spf1` was found for the host or any of its parent domains up to the zone apex. Anyone can send mail that appears to come from the domain.",
        "Anyone can send mail that appears to come from the domain.",
        "Publish a TXT record at the domain that starts with `v=spf1`, lists the servers allowed to send mail, and ends with `-all`.",
        "Run `dig TXT <domain> +short`; it should print a record starting with `v=spf1`.",
        (RFC_7208,),
    ),
    _rule(
        "DNS-002",
        "dns",
        "medium",
        "The SPF policy authorizes everyone",
        "The SPF record ends with `+all` or `?all`, or has no `all` mechanism (which RFC 7208 treats as `?all`). The record therefore permits all senders.",
        "The SPF record explicitly permits all senders.",
        "Replace `+all` or `?all` with `-all` once every legitimate sender is listed.",
        "Run `dig TXT <domain> +short` and confirm that the record ends with `-all`.",
        (("RFC 7208 §5.1", "https://www.rfc-editor.org/rfc/rfc7208#section-5.1"),),
    ),
    _rule(
        "DNS-003",
        "dns",
        "info",
        "The SPF policy is a soft fail",
        "The SPF record ends with `~all`. This is common and is not a misconfiguration; `-all` is stricter once all senders are known.",
        "Common and not a misconfiguration; `-all` is stricter once all senders are known.",
        "Consider `-all` once all senders are known; keep `~all` while migrating.",
        "Run `dig TXT <domain> +short` and read the final mechanism.",
        (("RFC 7208 §5.1", "https://www.rfc-editor.org/rfc/rfc7208#section-5.1"),),
        evidence_status="informational",
    ),
    _rule(
        "DNS-004",
        "dns",
        "medium",
        "No DMARC record was found",
        "No TXT record starting with `v=DMARC1` was found at `_dmarc.<host>` or at any parent domain up to the zone apex. Receivers have no policy for mail that fails SPF or DKIM.",
        "Receivers have no policy for mail that fails SPF or DKIM.",
        "Publish a TXT record at `_dmarc.<domain>` that starts with `v=DMARC1;` and contains a `p=` policy.",
        "Run `dig TXT _dmarc.<domain> +short`; it should print a record starting with `v=DMARC1`.",
        (RFC_7489,),
    ),
    _rule(
        "DNS-005",
        "dns",
        "low",
        "The DMARC policy is p=none",
        "The DMARC record sets `p=none`, which is monitoring only; receivers take no action on mail that fails authentication.",
        "Monitoring only; no enforcement.",
        "Move to `p=quarantine` and then `p=reject` after reviewing aggregate reports.",
        "Run `dig TXT _dmarc.<domain> +short` and confirm that `p=` is `quarantine` or `reject`.",
        (("RFC 7489 §6.3", "https://www.rfc-editor.org/rfc/rfc7489#section-6.3"),),
    ),
    _rule(
        "DNS-006",
        "dns",
        "info",
        "No CAA record was found",
        "No CAA record was found for the host or any of its parent domains up to the zone apex. Any public certificate authority may issue for the domain; absence is not a vulnerability.",
        "Any public CA may issue for the domain; absence is not a vulnerability.",
        'Publish a CAA record that lists the certificate authorities allowed to issue for the domain, for example `0 issue "letsencrypt.org"`.',
        "Run `dig CAA <domain> +short`; it should print at least one record.",
        (("RFC 8659", "https://www.rfc-editor.org/rfc/rfc8659"),),
        evidence_status="informational",
    ),
    _rule(
        "DNS-007",
        "dns",
        "info",
        "DNSSEC is not enabled",
        "No DNSKEY record was found for the host's zone, so DNS answers are not cryptographically validated. This is common and is not a vulnerability.",
        "DNS answers are not cryptographically validated; common and not a vulnerability.",
        "Enable DNSSEC for the zone with the DNS provider.",
        "Run `dig DNSKEY <domain> +dnssec +short`; it should print at least one key.",
        (
            ("RFC 4033", "https://www.rfc-editor.org/rfc/rfc4033"),
            ("RFC 4034", "https://www.rfc-editor.org/rfc/rfc4034"),
            ("RFC 4035", "https://www.rfc-editor.org/rfc/rfc4035"),
        ),
        evidence_status="informational",
    ),
    # --------------------------------------------------------------- config
    _rule(
        "CFG-001",
        "content",
        "info",
        "The security.txt file is missing",
        "The path `/.well-known/security.txt` returned 404, so the site publishes no contact for vulnerability reports.",
        "No published contact for vulnerability reports.",
        "Publish `/.well-known/security.txt` with at least a `Contact:` field, as described in RFC 9116.",
        "Run `curl -s https://<hostname>/.well-known/security.txt`; it should return the file.",
        (("RFC 9116", "https://www.rfc-editor.org/rfc/rfc9116"),),
    ),
    _rule(
        "CFG-002",
        "content",
        "medium",
        "Directory listing is enabled on the landing page",
        "The landing page looks like an automatically generated directory index: it carries an index marker and a listing-like structure. The server lists its files; the exposure depends on what is present.",
        "The server lists its files; exposure depends on what is present.",
        "Disable directory listing in the web server configuration.",
        "Open the landing page in a browser and confirm that it no longer shows an index of files.",
        (OWASP_WSTG,),
    ),
)

RULES: dict[str, Rule] = {rule.id: rule for rule in _RULES}

RULES_BY_GROUP: dict[str, tuple[Rule, ...]] = {}
for _rule_item in _RULES:
    RULES_BY_GROUP[_rule_item.group] = (*RULES_BY_GROUP.get(_rule_item.group, ()), _rule_item)


def get_rule(rule_id: str) -> Rule:
    try:
        return RULES[rule_id]
    except KeyError as exc:  # pragma: no cover - a check must never emit an unknown rule
        raise KeyError(f"unknown rule id: {rule_id}") from exc


def all_rules() -> tuple[Rule, ...]:
    return _RULES
