"""The TLS group: the certificate, the chain, the protocol versions, and the cipher suites.

Rules: TLS-002 to TLS-013.

The certificate is read from the inspection handshake, so an expired,
mismatched, or untrusted certificate can still be described. The chain is
assessed by a separate verifying handshake. A result that cannot be obtained is
recorded as not assessed: a rule never fires on the absence of evidence.
"""

from __future__ import annotations

from app.core.constants import CERTIFICATE_EXPIRY_CRITICAL_DAYS, CERTIFICATE_EXPIRY_WARNING_DAYS
from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.models import NotAssessed
from app.scanner.redact import redact_url, truncate
from app.scanner.tls_probe import (
    BROKEN_CIPHER_SELECTORS,
    THREE_DES_CIPHER_SELECTORS,
    CertificateInfo,
    Handshake,
    cipher_category,
    matches_hostname,
)

RULES = (
    "TLS-002",
    "TLS-003",
    "TLS-004",
    "TLS-005",
    "TLS-006",
    "TLS-007",
    "TLS-008",
    "TLS-009",
    "TLS-010",
    "TLS-011",
    "TLS-012",
    "TLS-013",
)

# OpenSSL X509_V_ERR codes used to tell the chain results apart.
_DEPTH_ZERO_SELF_SIGNED = 18
_SELF_SIGNED_IN_CHAIN = 19
_UNABLE_TO_GET_ISSUER_LOCALLY = 20
_UNABLE_TO_VERIFY_LEAF_SIGNATURE = 21
_ISSUER_NOT_AVAILABLE = frozenset({_UNABLE_TO_GET_ISSUER_LOCALLY, _UNABLE_TO_VERIFY_LEAF_SIGNATURE})
_UNTRUSTED = frozenset({_DEPTH_ZERO_SELF_SIGNED, _SELF_SIGNED_IN_CHAIN})

_WEAK_SIGNATURE_HASHES = frozenset({"sha1", "md5"})
_MINIMUM_RSA_BITS = 2048
_MINIMUM_EC_BITS = 256


# Rules that can only be judged from a certificate.
CERTIFICATE_RULES = (
    "TLS-002",
    "TLS-003",
    "TLS-004",
    "TLS-005",
    "TLS-006",
    "TLS-007",
    "TLS-008",
)


def run(ctx: CheckContext) -> GroupResult:
    result = GroupResult()
    host = ctx.host
    inspection = ctx.tls.inspect()
    if not inspection.ok:
        result.add_not_assessed(host, "tls", f"handshake_{inspection.error}", RULES)
        return result
    certificate = inspection.certificate
    if certificate is None:
        # The handshake completed without a certificate (an anonymous suite,
        # for example). The certificate rules have no evidence; the protocol
        # and cipher probes still do, and are what explains the absence.
        result.add_not_assessed(host, "tls", "no_certificate_presented", CERTIFICATE_RULES)
        if inspection.detail:
            result.add_observation(host, "certificate_not_read", {"detail": truncate(inspection.detail, 200)})
    else:
        _validity(ctx, result, certificate)
        _hostname(ctx, result, certificate)
        _key_strength(ctx, result, certificate)
        _chain(ctx, result, certificate)
    _protocols(ctx, result)
    _ciphers(ctx, result)
    return result


def certificate_evidence(certificate: CertificateInfo) -> dict[str, object]:
    return {
        "subject": truncate(certificate.subject, 300),
        "issuer": truncate(certificate.issuer, 300),
        "not_before": certificate.not_before.isoformat(),
        "not_after": certificate.not_after.isoformat(),
        "fingerprint_sha256": certificate.fingerprint_sha256,
    }


def _validity(ctx: CheckContext, result: GroupResult, certificate: CertificateInfo) -> None:
    now = ctx.now
    evidence = certificate_evidence(certificate)
    evidence["checked_at"] = now.isoformat()
    if now < certificate.not_before:
        result.add_finding("TLS-002", ctx.host, "", {**evidence, "state": "not_yet_valid"})
        return
    if now > certificate.not_after:
        result.add_finding("TLS-002", ctx.host, "", {**evidence, "state": "expired"})
        return
    days_remaining = (certificate.not_after - now).total_seconds() / 86400
    if days_remaining < CERTIFICATE_EXPIRY_CRITICAL_DAYS:
        result.add_finding("TLS-006", ctx.host, "", {**evidence, "days_remaining": round(days_remaining, 2)})
    elif days_remaining <= CERTIFICATE_EXPIRY_WARNING_DAYS:
        result.add_finding("TLS-007", ctx.host, "", {**evidence, "days_remaining": round(days_remaining, 2)})


def _hostname(ctx: CheckContext, result: GroupResult, certificate: CertificateInfo) -> None:
    if matches_hostname(certificate, ctx.host):
        return
    result.add_finding(
        "TLS-003",
        ctx.host,
        "",
        {
            "expected": ctx.host,
            "dns_names": [truncate(name, 253) for name in certificate.dns_names[:20]],
            "common_names": [truncate(name, 253) for name in certificate.common_names[:5]],
            "fingerprint_sha256": certificate.fingerprint_sha256,
        },
    )


def _key_strength(ctx: CheckContext, result: GroupResult, certificate: CertificateInfo) -> None:
    key_type = certificate.public_key_type
    bits = certificate.public_key_bits
    evidence: dict[str, object] = {
        "public_key_type": key_type,
        "public_key_bits": bits,
        "signature_hash": certificate.signature_hash,
        "fingerprint_sha256": certificate.fingerprint_sha256,
    }
    if key_type == "unknown":
        result.add_not_assessed(ctx.host, "tls", "unknown_public_key_type", ("TLS-008",))
        return
    weak: list[str] = []
    if key_type == "RSA" and (bits or 0) < _MINIMUM_RSA_BITS:
        weak.append(f"rsa_key_below_{_MINIMUM_RSA_BITS}_bits")
    elif key_type == "EC" and (bits or 0) < _MINIMUM_EC_BITS:
        weak.append(f"ec_key_below_{_MINIMUM_EC_BITS}_bits")
    elif key_type == "DSA":
        weak.append("dsa_key")
    if certificate.signature_hash in _WEAK_SIGNATURE_HASHES:
        weak.append(f"signature_hash_{certificate.signature_hash}")
    if weak:
        result.add_finding("TLS-008", ctx.host, "", {**evidence, "weak": weak})


def _chain(ctx: CheckContext, result: GroupResult, certificate: CertificateInfo) -> None:
    chain = ctx.tls.verify_chain()
    if chain.ok:
        return
    if chain.error != "verification_failed":
        result.add_not_assessed(ctx.host, "tls", f"chain_{chain.error}", ("TLS-004", "TLS-005"))
        return
    code = chain.verify_code
    evidence: dict[str, object] = {
        **certificate_evidence(certificate),
        "verify_code": code,
        "verify_message": truncate(chain.verify_message or "", 200),
        "self_signed": certificate.is_self_signed,
    }
    if code in _UNTRUSTED:
        result.add_finding("TLS-004", ctx.host, "", evidence)
        return
    if code in _ISSUER_NOT_AVAILABLE:
        if not certificate.is_self_signed and certificate.ca_issuers_urls:
            # The issuer was not sent. Python 3.11 exposes only the leaf
            # certificate, so the chain cannot be walked; the finding states
            # that it is inferred from the verification result and the
            # certificate's own issuer location, which is never fetched.
            result.add_finding(
                "TLS-005",
                ctx.host,
                "",
                {
                    **evidence,
                    "inferred": True,
                    "basis": "the issuer certificate was not sent and the certificate names where to obtain it",
                    "ca_issuers": [redact_url(url) for url in certificate.ca_issuers_urls[:3]],
                },
            )
            return
        result.add_finding("TLS-004", ctx.host, "", evidence)
        result.not_assessed.append(
            NotAssessed(host=ctx.host, check_group="tls", reason="chain_completeness_unknown", rules=("TLS-005",))
        )
        return
    result.add_not_assessed(
        ctx.host,
        "tls",
        f"chain_verification_stopped:{truncate(chain.verify_message or str(code), 100)}",
        ("TLS-004", "TLS-005"),
    )


def _protocols(ctx: CheckContext, result: GroupResult) -> None:
    for rule_id, version in (("TLS-009", "TLSv1"), ("TLS-010", "TLSv1.1"), ("TLS-013", "TLSv1.3")):
        outcome = ctx.tls.protocol(version)
        ctx.tls_versions[version] = True if outcome.ok else False if outcome.error == "handshake_failed" else None
        if outcome.ok:
            if rule_id != "TLS-013":
                result.add_finding(rule_id, ctx.host, "", {"protocol": version, "cipher": outcome.cipher})
            continue
        if outcome.error == "handshake_failed":
            if rule_id == "TLS-013":
                result.add_finding(
                    rule_id,
                    ctx.host,
                    "",
                    {"protocol": version, "reason": "handshake_failed", "detail": truncate(outcome.detail, 200)},
                )
            continue
        reason = "client_cannot_offer" if outcome.error == "unsupported_by_client" else f"probe_{outcome.error}"
        result.add_not_assessed(ctx.host, "tls", reason, (rule_id,))


def _ciphers(ctx: CheckContext, result: GroupResult) -> None:
    for rule_id, selectors, category in (
        ("TLS-011", BROKEN_CIPHER_SELECTORS, "broken"),
        ("TLS-012", THREE_DES_CIPHER_SELECTORS, "3des"),
    ):
        offered = False
        accepted: Handshake | None = None
        inconclusive: Handshake | None = None
        selector_used = ""
        for selector in selectors:
            outcome = ctx.tls.cipher(selector, category)
            if outcome.error == "unsupported_by_client":
                continue
            offered = True
            if outcome.ok:
                if outcome.cipher and cipher_category(outcome.cipher) == category:
                    accepted = outcome
                    selector_used = selector
                    break
                inconclusive = outcome
                continue
            if outcome.error != "handshake_failed":
                inconclusive = outcome
        if accepted is not None:
            result.add_finding(
                rule_id,
                ctx.host,
                "",
                {"cipher": accepted.cipher, "protocol": accepted.version, "selector": selector_used},
            )
        elif not offered:
            result.add_not_assessed(ctx.host, "tls", "client_cannot_offer", (rule_id,))
        elif inconclusive is not None:
            result.add_not_assessed(ctx.host, "tls", f"probe_{inconclusive.error}", (rule_id,))
