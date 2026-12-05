"""The TLS group: TLS-002 to TLS-013.

Every rule is exercised once where it fires and once where it stays silent.
Where the sandbox's OpenSSL cannot produce the condition (it cannot offer 3DES,
and `cryptography` cannot sign with SHA-1), the rule's logic is exercised with
a stubbed handshake and the real probe is checked to report "not assessed"
instead of guessing.
"""

from __future__ import annotations

import ssl
import time
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest

from app.scanner.checks import tls
from app.scanner.checks.base import CheckContext, GroupResult
from app.scanner.errors import TlsProbeError
from app.scanner.models import Budgets, Scope, Target
from app.scanner.tls_probe import CertificateInfo, Handshake, TlsProbe
from tests.support.certs import (
    CertificateAuthority,
    Issued,
    default_leaf,
    new_key,
    pinned_server_context,
    self_signed_leaf,
    server_context,
    shared_ca,
)
from tests.support.fixture_server import FixtureServer
from tests.support.scanner import (
    FakeResolver,
    assert_fires,
    assert_silent,
    covers,
    make_context,
    not_assessed_rules,
    refusing_connect,
    resolver_for,
    rule_ids,
)

StartServer = Callable[..., FixtureServer]
HOST = "example.com"
BASE = datetime.now(UTC).replace(microsecond=0)
LEGACY_CIPHERS = "ALL:COMPLEMENTOFALL:@SECLEVEL=0"


def _days(days: float) -> datetime:
    return BASE + timedelta(days=days)


def _leaf(
    *names: str, not_after: datetime | None = None, not_before: datetime | None = None, **kwargs: object
) -> Issued:
    """A leaf of the shared authority, valid from one day before `BASE` unless a test says otherwise."""
    return shared_ca().issue(
        *names,
        not_before=not_before or _days(-1),
        not_after=not_after or _days(365),
        **kwargs,  # type: ignore[arg-type]
    )


def _run(
    start_server: StartServer,
    chain: list[Issued],
    *,
    host: str = HOST,
    context: ssl.SSLContext | None = None,
    **kwargs: object,
) -> GroupResult:
    server = start_server(ssl_context=context or server_context(chain))
    ctx = make_context(host, server, resolver_for(host), now=BASE, **kwargs)  # type: ignore[arg-type]
    return tls.run(ctx)


# ------------------------------------------------------------------- TLS-002


@covers("TLS-002", "fires")
def test_tls_002_fires_for_an_expired_certificate(start_server: StartServer) -> None:
    result = _run(start_server, [_leaf(HOST, not_before=_days(-400), not_after=_days(-30))])

    finding = assert_fires(result, "TLS-002")
    assert finding.evidence["state"] == "expired"
    assert finding.evidence["not_after"] == _days(-30).isoformat()
    assert finding.evidence["checked_at"] == BASE.isoformat()
    # The chain check stopped at the expiry; it is not turned into a second finding.
    assert not_assessed_rules(result)["TLS-004"].startswith("chain_verification_stopped")
    assert_silent(result, "TLS-004")
    assert_silent(result, "TLS-006")
    assert_silent(result, "TLS-007")


@covers("TLS-002", "fires")
def test_tls_002_fires_for_a_certificate_that_is_not_yet_valid(start_server: StartServer) -> None:
    result = _run(start_server, [_leaf(HOST, not_before=_days(30), not_after=_days(400))])

    assert assert_fires(result, "TLS-002").evidence["state"] == "not_yet_valid"


@covers("TLS-002", "silent")
def test_tls_002_is_silent_for_a_valid_certificate(start_server: StartServer) -> None:
    result = _run(start_server, [default_leaf()])

    assert_silent(result, "TLS-002")
    assert_silent(result, "TLS-006")
    assert_silent(result, "TLS-007")


# ------------------------------------------------------------------- TLS-003


@covers("TLS-003", "fires")
def test_tls_003_fires_for_a_certificate_of_another_hostname(start_server: StartServer) -> None:
    result = _run(start_server, [_leaf("other.example")])

    finding = assert_fires(result, "TLS-003")
    assert finding.evidence["expected"] == HOST
    assert finding.evidence["dns_names"] == ["other.example"]
    assert_silent(result, "TLS-004")  # the chain itself is fine


@covers("TLS-003", "fires")
def test_tls_003_fires_for_a_wildcard_that_does_not_cover_the_apex(start_server: StartServer) -> None:
    result = _run(start_server, [_leaf("*.example.com")])

    assert_fires(result, "TLS-003")


@covers("TLS-003", "silent")
def test_tls_003_is_silent_for_a_certificate_that_names_the_host(start_server: StartServer) -> None:
    assert_silent(_run(start_server, [default_leaf()]), "TLS-003")


@covers("TLS-003", "silent")
def test_tls_003_is_silent_for_a_wildcard_that_covers_one_label(start_server: StartServer) -> None:
    result = _run(start_server, [_leaf("*.example.com")], host="www.example.com")

    assert_silent(result, "TLS-003")


# ------------------------------------------------------------- TLS-004, TLS-005


@covers("TLS-004", "fires")
def test_tls_004_fires_for_an_unknown_issuer(start_server: StartServer) -> None:
    other_root = CertificateAuthority("Untrusted Root")
    result = _run(start_server, [other_root.issue(HOST)])

    finding = assert_fires(result, "TLS-004")
    assert finding.evidence["verify_code"] in {19, 20, 21}
    assert finding.evidence["self_signed"] is False
    # Without the issuer certificate the scanner cannot say whether the chain is complete.
    assert not_assessed_rules(result)["TLS-005"] == "chain_completeness_unknown"


@covers("TLS-004", "fires")
def test_tls_004_fires_for_a_self_signed_certificate(start_server: StartServer) -> None:
    result = _run(start_server, [self_signed_leaf(HOST)])

    finding = assert_fires(result, "TLS-004")
    assert finding.evidence["self_signed"] is True
    assert finding.evidence["verify_code"] == 18


@covers("TLS-004", "silent")
def test_tls_004_is_silent_for_a_trusted_chain(start_server: StartServer) -> None:
    result = _run(start_server, [default_leaf()])

    assert_silent(result, "TLS-004")
    assert_silent(result, "TLS-005")


@covers("TLS-005", "fires")
def test_tls_005_fires_when_the_intermediate_is_not_sent(start_server: StartServer) -> None:
    intermediate = shared_ca().issue_intermediate()
    leaf = shared_ca().issue(HOST, issuer=intermediate, ca_issuers_url="http://ca.example/intermediate.cer")

    result = _run(start_server, [leaf])  # the server sends the leaf only

    finding = assert_fires(result, "TLS-005")
    assert finding.evidence["inferred"] is True
    assert finding.evidence["ca_issuers"] == ["http://ca.example/intermediate.cer"]
    assert_silent(result, "TLS-004")


@covers("TLS-005", "silent")
def test_tls_005_is_silent_when_the_intermediate_is_sent(start_server: StartServer) -> None:
    intermediate = shared_ca().issue_intermediate()
    leaf = shared_ca().issue(HOST, issuer=intermediate)

    result = _run(start_server, [leaf, intermediate])

    assert_silent(result, "TLS-005")
    assert_silent(result, "TLS-004")


def test_an_unknown_issuer_without_an_issuer_location_is_not_called_incomplete(start_server: StartServer) -> None:
    intermediate = shared_ca().issue_intermediate()
    leaf = shared_ca().issue(HOST, issuer=intermediate)  # no ca_issuers URL

    result = _run(start_server, [leaf])

    assert_fires(result, "TLS-004")
    assert_silent(result, "TLS-005")
    assert not_assessed_rules(result)["TLS-005"] == "chain_completeness_unknown"


# ------------------------------------------------------------- TLS-006, TLS-007


@covers("TLS-006", "fires")
def test_tls_006_fires_when_the_certificate_expires_within_14_days(start_server: StartServer) -> None:
    result = _run(start_server, [_leaf(HOST, not_after=_days(5))])

    finding = assert_fires(result, "TLS-006")
    assert finding.evidence["days_remaining"] == 5.0
    assert_silent(result, "TLS-007")  # only the more severe of the two fires


@covers("TLS-006", "silent")
def test_tls_006_is_silent_at_14_days_and_beyond(start_server: StartServer) -> None:
    for days in (14, 20, 31, 100):
        result = _run(start_server, [_leaf(HOST, not_after=_days(days))])
        assert_silent(result, "TLS-006")


@covers("TLS-007", "fires")
def test_tls_007_fires_when_the_certificate_expires_within_30_days(start_server: StartServer) -> None:
    for days in (14, 20, 30):
        result = _run(start_server, [_leaf(HOST, not_after=_days(days))])
        assert assert_fires(result, "TLS-007").evidence["days_remaining"] == float(days)


@covers("TLS-007", "silent")
def test_tls_007_is_silent_below_14_days_and_above_30_days(start_server: StartServer) -> None:
    for days in (5, 31, 100):
        result = _run(start_server, [_leaf(HOST, not_after=_days(days))])
        assert_silent(result, "TLS-007")


# ------------------------------------------------------------------- TLS-008


@covers("TLS-008", "fires")
def test_tls_008_fires_for_a_1024_bit_rsa_key(start_server: StartServer) -> None:
    leaf = _leaf(HOST, key=new_key(1024))
    # The fixture server lowers its own security level so that it may present the small key.
    context = pinned_server_context([leaf], version=ssl.TLSVersion.TLSv1_2, ciphers=LEGACY_CIPHERS)
    result = _run(start_server, [leaf], context=context)

    finding = assert_fires(result, "TLS-008")
    assert finding.evidence["public_key_type"] == "RSA"
    assert finding.evidence["public_key_bits"] == 1024
    assert finding.evidence["weak"] == ["rsa_key_below_2048_bits"]


@covers("TLS-008", "silent")
def test_tls_008_is_silent_for_a_2048_bit_rsa_key_and_for_a_p256_key(start_server: StartServer) -> None:
    assert_silent(_run(start_server, [_leaf(HOST, key=new_key(2048))]), "TLS-008")
    assert_silent(_run(start_server, [default_leaf()]), "TLS-008")


# ----------------------------------------------------- stubbed handshakes


class StubProbe:
    """A TLS probe with fixed answers, for conditions this OpenSSL build cannot produce."""

    def __init__(
        self,
        certificate: CertificateInfo | None,
        *,
        chain: Handshake | None = None,
        protocols: Mapping[str, Handshake] | None = None,
        ciphers: Mapping[str, Handshake] | None = None,
    ) -> None:
        self._certificate = certificate
        self._chain = chain or Handshake(ok=True, version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384")
        self._protocols = protocols or {}
        self._ciphers = ciphers or {}
        self.handshake_count = 0

    def inspect(self) -> Handshake:
        self.handshake_count += 1
        if self._certificate is None:
            return Handshake.failed("handshake_failed", "no certificate")
        return Handshake(ok=True, version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", certificate=self._certificate)

    def verify_chain(self) -> Handshake:
        self.handshake_count += 1
        return self._chain

    def protocol(self, version: str) -> Handshake:
        self.handshake_count += 1
        return self._protocols.get(version, Handshake.failed("handshake_failed", "protocol not offered"))

    def cipher(self, selector: str, category: str) -> Handshake:
        self.handshake_count += 1
        if selector not in self._ciphers:
            return Handshake.failed("unsupported_by_client", f"no {category} suite can be offered")
        return self._ciphers[selector]


def _stub_context(probe: StubProbe) -> CheckContext:
    return CheckContext(
        target=Target(HOST),
        scope=Scope((HOST,)),
        client=cast(object, None),
        resolver=FakeResolver(),
        tls=cast(TlsProbe, probe),
        budgets=Budgets(),
        deadline=time.monotonic() + 60.0,
        now=BASE,
        cancelled=lambda: False,
    )


def _real_certificate(start_server: StartServer) -> CertificateInfo:
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = make_context(HOST, server, resolver_for(HOST))
    certificate = ctx.tls.inspect().certificate
    assert certificate is not None
    return certificate


@covers("TLS-008", "fires")
def test_tls_008_fires_for_a_sha1_signature(start_server: StartServer) -> None:
    certificate = replace(_real_certificate(start_server), signature_hash="sha1")

    result = tls.run(_stub_context(StubProbe(certificate)))

    finding = assert_fires(result, "TLS-008")
    assert finding.evidence["weak"] == ["signature_hash_sha1"]


@covers("TLS-008", "silent")
def test_tls_008_is_silent_for_a_sha256_signature(start_server: StartServer) -> None:
    certificate = replace(_real_certificate(start_server), signature_hash="sha256")

    assert_silent(tls.run(_stub_context(StubProbe(certificate))), "TLS-008")


def test_tls_008_is_not_assessed_for_a_key_type_the_scanner_does_not_know(start_server: StartServer) -> None:
    certificate = replace(_real_certificate(start_server), public_key_type="unknown", public_key_bits=None)

    result = tls.run(_stub_context(StubProbe(certificate)))

    assert_silent(result, "TLS-008")
    assert not_assessed_rules(result)["TLS-008"] == "unknown_public_key_type"


# ---------------------------------------------------- TLS-009, TLS-010, TLS-013


def _legacy(start_server: StartServer, version: ssl.TLSVersion) -> GroupResult:
    leaf = _leaf(HOST, key=new_key(2048))
    context = pinned_server_context([leaf], version=version, ciphers=LEGACY_CIPHERS)
    return _run(start_server, [leaf], context=context)


@covers("TLS-009", "fires")
def test_tls_009_fires_when_tls_1_0_is_accepted(start_server: StartServer) -> None:
    result = _legacy(start_server, ssl.TLSVersion.TLSv1)

    finding = assert_fires(result, "TLS-009")
    assert finding.evidence["protocol"] == "TLSv1"
    assert_silent(result, "TLS-010")
    assert_fires(result, "TLS-013")  # a TLS 1.0-only server does not offer TLS 1.3 either


@covers("TLS-009", "silent")
def test_tls_009_is_silent_on_a_modern_server(start_server: StartServer) -> None:
    result = _run(start_server, [default_leaf()])

    assert_silent(result, "TLS-009")
    assert_silent(result, "TLS-010")
    assert_silent(result, "TLS-013")


@covers("TLS-010", "fires")
def test_tls_010_fires_when_tls_1_1_is_accepted(start_server: StartServer) -> None:
    result = _legacy(start_server, ssl.TLSVersion.TLSv1_1)

    finding = assert_fires(result, "TLS-010")
    assert finding.evidence["protocol"] == "TLSv1.1"
    assert_silent(result, "TLS-009")
    assert_fires(result, "TLS-013")


@covers("TLS-010", "silent")
def test_tls_010_is_silent_on_a_modern_server(start_server: StartServer) -> None:
    assert_silent(_run(start_server, [default_leaf()]), "TLS-010")


@covers("TLS-013", "fires")
def test_tls_013_fires_when_tls_1_3_is_not_offered(start_server: StartServer) -> None:
    context = pinned_server_context([default_leaf()], version=ssl.TLSVersion.TLSv1_2)

    result = _run(start_server, [default_leaf()], context=context)

    finding = assert_fires(result, "TLS-013")
    assert finding.evidence["protocol"] == "TLSv1.3"
    assert finding.evidence["reason"] == "handshake_failed"


@covers("TLS-013", "silent")
def test_tls_013_is_silent_when_tls_1_3_is_offered(start_server: StartServer) -> None:
    assert_silent(_run(start_server, [default_leaf()]), "TLS-013")


# ------------------------------------------------------------ TLS-011, TLS-012


@covers("TLS-011", "fires")
def test_tls_011_fires_when_a_null_cipher_suite_is_accepted(start_server: StartServer) -> None:
    leaf = _leaf(HOST, key=new_key(2048))
    context = pinned_server_context([leaf], version=ssl.TLSVersion.TLSv1_2, ciphers="AECDH-NULL-SHA:@SECLEVEL=0")

    result = _run(start_server, [leaf], context=context)

    finding = assert_fires(result, "TLS-011")
    assert finding.evidence["cipher"] == "AECDH-NULL-SHA"
    assert finding.evidence["protocol"] == "TLSv1.2"
    # An anonymous suite carries no certificate: the certificate rules have no evidence.
    assert not_assessed_rules(result) == {
        **dict.fromkeys(tls.CERTIFICATE_RULES, "no_certificate_presented"),
        "TLS-012": "client_cannot_offer",
    }


@covers("TLS-011", "silent")
def test_tls_011_is_silent_on_a_modern_server(start_server: StartServer) -> None:
    result = _run(start_server, [default_leaf()])

    assert_silent(result, "TLS-011")
    assert "TLS-011" not in not_assessed_rules(result)


@covers("TLS-012", "fires")
def test_tls_012_fires_when_3des_is_accepted(start_server: StartServer) -> None:
    """The rule logic; this OpenSSL build cannot offer 3DES, so the handshake is stubbed."""
    certificate = _real_certificate(start_server)
    probe = StubProbe(
        certificate,
        ciphers={"DES-CBC3": Handshake(ok=True, version="TLSv1.2", cipher="DES-CBC3-SHA")},
    )

    result = tls.run(_stub_context(probe))

    finding = assert_fires(result, "TLS-012")
    assert finding.evidence["cipher"] == "DES-CBC3-SHA"
    assert finding.evidence["selector"] == "DES-CBC3"


@covers("TLS-012", "silent")
def test_tls_012_is_silent_when_3des_is_refused(start_server: StartServer) -> None:
    certificate = _real_certificate(start_server)
    probe = StubProbe(certificate, ciphers={"DES-CBC3": Handshake.failed("handshake_failed", "no shared cipher")})

    result = tls.run(_stub_context(probe))

    assert_silent(result, "TLS-012")
    assert "TLS-012" not in not_assessed_rules(result)


def test_tls_012_is_not_assessed_when_the_client_cannot_offer_3des(start_server: StartServer) -> None:
    result = _run(start_server, [default_leaf()])

    assert_silent(result, "TLS-012")
    assert not_assessed_rules(result)["TLS-012"] == "client_cannot_offer"


def test_a_cipher_probe_that_is_inconclusive_is_not_assessed(start_server: StartServer) -> None:
    certificate = _real_certificate(start_server)
    probe = StubProbe(certificate, ciphers={"NULL": Handshake.failed("timeout", "the handshake timed out")})

    result = tls.run(_stub_context(probe))

    assert_silent(result, "TLS-011")
    assert not_assessed_rules(result)["TLS-011"] == "probe_timeout"


def test_a_suite_outside_the_category_is_not_reported(start_server: StartServer) -> None:
    certificate = _real_certificate(start_server)
    probe = StubProbe(
        certificate,
        ciphers={"NULL": Handshake(ok=True, version="TLSv1.2", cipher="ECDHE-RSA-AES256-GCM-SHA384")},
    )

    result = tls.run(_stub_context(probe))

    assert_silent(result, "TLS-011")


# --------------------------------------------------------------- no evidence


def test_no_certificate_means_every_tls_rule_is_not_assessed(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = make_context(HOST, server, resolver_for(HOST), connect=refusing_connect("connection_refused"), now=BASE)

    result = tls.run(ctx)

    assert rule_ids(result) == set()
    reasons = not_assessed_rules(result)
    assert set(reasons) == set(tls.RULES)
    assert set(reasons.values()) == {"handshake_connection_refused"}


def test_a_chain_handshake_that_cannot_be_made_is_not_assessed(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    calls = {"n": 0}

    def once(address: str, port: int, timeout: float | None) -> object:
        calls["n"] += 1
        if calls["n"] > 1:
            raise ConnectionRefusedError("the connection was refused")
        return server.connect(address, port, timeout)

    ctx = make_context(HOST, server, resolver_for(HOST), connect=once, now=BASE)  # type: ignore[arg-type]

    result = tls.run(ctx)

    assert_silent(result, "TLS-004")
    assert_silent(result, "TLS-005")
    reasons = not_assessed_rules(result)
    assert reasons["TLS-004"] == "chain_connection_refused"
    assert reasons["TLS-005"] == "chain_connection_refused"
    assert reasons["TLS-009"] == "probe_connection_refused"
    assert reasons["TLS-013"] == "probe_connection_refused"


def test_the_handshake_budget_stops_further_probes(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    ctx = make_context(
        HOST,
        server,
        resolver_for(HOST),
        budgets=Budgets(max_tls_handshakes_per_host=2),
        now=BASE,
    )

    with pytest.raises(TlsProbeError) as raised:
        tls.run(ctx)
    assert raised.value.reason == "budget_exhausted"
    assert ctx.tls.handshake_count == 2


def test_a_valid_host_raises_nothing_and_reports_no_tls_finding(start_server: StartServer) -> None:
    result = _run(start_server, [default_leaf()])

    assert rule_ids(result) == set()
    assert not_assessed_rules(result) == {"TLS-012": "client_cannot_offer"}
