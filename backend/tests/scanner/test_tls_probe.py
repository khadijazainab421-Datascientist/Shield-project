"""The TLS probe: one pinned address, the hostname as SNI, and nothing sent after the handshake.

These are the probe's security properties and its pure functions. The handshakes
run against a local fixture server through an injected connect function; no
test resolves a name or reaches the network.
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization

from app.scanner.errors import TlsProbeError
from app.scanner.models import Budgets
from app.scanner.tls_probe import (
    BROKEN_CIPHER_SELECTORS,
    PROTOCOL_VERSIONS,
    THREE_DES_CIPHER_SELECTORS,
    TlsProbe,
    cipher_category,
    matches_hostname,
    parse_certificate,
)
from tests.support.certs import CertificateAuthority, default_leaf, new_key, server_context, shared_ca
from tests.support.fixture_server import FixtureServer
from tests.support.scanner import LOOPBACK, refusing_connect

StartServer = Callable[..., FixtureServer]
HOST = "example.com"


def _probe(
    server: FixtureServer | None = None,
    *,
    connect: Callable[[str, int, float | None], socket.socket] | None = None,
    ca_data: str | None = None,
    **kwargs: object,
) -> TlsProbe:
    return TlsProbe(
        hostname=HOST,
        address=LOOPBACK,
        budgets=Budgets(**kwargs),  # type: ignore[arg-type]
        connect=connect or (server.connect if server is not None else refusing_connect()),
        ca_data=shared_ca().pem if ca_data is None else ca_data,
    )


# ------------------------------------------------------------ security properties


def test_the_socket_goes_to_the_pinned_address_and_the_sni_is_the_hostname(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    connected: list[tuple[str, int]] = []

    def spy(address: str, port: int, timeout: float | None) -> socket.socket:
        connected.append((address, port))
        return server.connect(address, port, timeout)

    probe = _probe(server, connect=spy)
    handshake = probe.inspect()

    assert handshake.ok is True
    assert connected == [(LOOPBACK, 443)]  # the address the policy validated, never a name
    assert server.handshakes == [HOST]  # while the handshake carried the hostname as SNI


def test_nothing_is_sent_after_the_handshake(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    probe = _probe(server)

    probe.inspect()
    probe.verify_chain()
    probe.protocol("TLSv1.3")

    assert server.requests == []  # no HTTP request was made; the probe only reads the handshake
    assert len(server.handshakes) == 3


def test_the_probe_never_resolves_a_name(start_server: StartServer) -> None:
    """A probe is constructed with an address; it has no resolver to ask."""
    server = start_server(ssl_context=server_context([default_leaf()]))
    probe = _probe(server)

    assert not hasattr(probe, "resolver")
    assert not hasattr(probe, "_resolver")
    assert probe.inspect().ok is True


def test_the_inspection_handshake_reads_a_certificate_it_does_not_trust(start_server: StartServer) -> None:
    other_root = CertificateAuthority("Untrusted Root")
    server = start_server(ssl_context=server_context([other_root.issue(HOST)]))
    probe = _probe(server)

    inspection = probe.inspect()
    chain = probe.verify_chain()

    assert inspection.ok is True
    assert inspection.certificate is not None
    assert chain.ok is False
    assert chain.error == "verification_failed"
    assert chain.verify_code in {19, 20, 21}


def test_the_chain_handshake_checks_the_chain_but_not_the_hostname(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([shared_ca().issue("other.example")]))
    probe = _probe(server)

    assert probe.verify_chain().ok is True  # the hostname is matched separately, by the TLS group


def test_a_refused_connection_and_a_timeout_are_told_apart(start_server: StartServer) -> None:
    refused = _probe(connect=refusing_connect("connection_refused"))
    assert refused.inspect().error == "connection_refused"

    timed_out = _probe(connect=refusing_connect("timeout"))
    assert timed_out.inspect().error == "timeout"

    failed = _probe(connect=refusing_connect("unreachable"))
    assert failed.inspect().error == "connection_failed"


def test_a_peer_that_closes_during_the_handshake_is_a_connection_failure(start_server: StartServer) -> None:
    plain = start_server()  # a clear-text port: it answers the ClientHello with HTTP 400 and closes

    outcome = _probe(plain).inspect()

    assert outcome.ok is False
    assert outcome.error in {"handshake_failed", "connection_failed"}


def test_an_expired_assessment_deadline_stops_the_handshake(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    probe = TlsProbe(
        hostname=HOST,
        address=LOOPBACK,
        connect=server.connect,
        deadline=0.0,  # a monotonic time long past
    )

    outcome = probe.inspect()

    assert outcome.error == "timeout"
    assert probe.handshake_count == 1


def test_the_handshake_budget_is_enforced(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    probe = _probe(server, max_tls_handshakes_per_host=1)

    assert probe.inspect().ok is True
    with pytest.raises(TlsProbeError) as raised:
        probe.verify_chain()
    assert raised.value.reason == "budget_exhausted"
    assert probe.handshake_count == 1


def test_the_inspection_result_is_reused(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))
    probe = _probe(server)

    first = probe.inspect()
    second = probe.inspect()

    assert first is second
    assert probe.handshake_count == 1


def test_the_inspection_handshake_offers_every_version_so_an_old_server_is_still_reachable(
    start_server: StartServer,
) -> None:
    from tests.support.certs import pinned_server_context

    leaf = shared_ca().issue(HOST, key=new_key(2048))
    context = pinned_server_context([leaf], version=ssl.TLSVersion.TLSv1, ciphers="ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    server = start_server(ssl_context=context)

    outcome = _probe(server).inspect()

    assert outcome.ok is True
    assert outcome.version == "TLSv1"


# -------------------------------------------------------------- parse_certificate


def test_parse_certificate_reads_the_fields_the_checks_need() -> None:
    leaf = shared_ca().issue(
        "example.com",
        "*.example.com",
        not_before=datetime(2026, 1, 1, tzinfo=UTC),
        not_after=datetime(2027, 1, 1, tzinfo=UTC),
        ca_issuers_url="http://ca.example/intermediate.cer",
    )

    info = parse_certificate(leaf.certificate.public_bytes(serialization.Encoding.DER))

    assert info.subject == "CN=example.com"
    assert info.issuer == "CN=CyberShield Test Root"
    assert info.dns_names == ("example.com", "*.example.com")
    assert info.common_names == ("example.com",)
    assert info.not_before == datetime(2026, 1, 1, tzinfo=UTC)
    assert info.not_after == datetime(2027, 1, 1, tzinfo=UTC)
    assert info.public_key_type == "EC"
    assert info.public_key_bits == 256
    assert info.signature_hash == "sha256"
    assert info.is_self_signed is False
    assert info.ca_issuers_urls == ("http://ca.example/intermediate.cer",)
    assert len(info.fingerprint_sha256) == 64


def test_parse_certificate_reads_an_rsa_key_and_a_self_signed_issuer() -> None:
    from tests.support.certs import self_signed_leaf

    info = parse_certificate(self_signed_leaf("example.com").certificate.public_bytes(serialization.Encoding.DER))

    assert info.public_key_type == "EC"
    assert info.is_self_signed is True
    assert info.ca_issuers_urls == ()

    rsa = parse_certificate(
        shared_ca().issue("example.com", key=new_key(2048)).certificate.public_bytes(serialization.Encoding.DER)
    )
    assert rsa.public_key_type == "RSA"
    assert rsa.public_key_bits == 2048


def test_parse_certificate_reads_an_ed25519_certificate() -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, HOST)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .sign(key, None)
    )

    info = parse_certificate(certificate.public_bytes(serialization.Encoding.DER))

    assert info.public_key_type == "Ed25519"
    assert info.public_key_bits == 256
    assert info.signature_hash is None  # Ed25519 signs without a separate hash
    assert info.is_self_signed is True


def test_a_key_type_the_scanner_does_not_know_is_reported_as_unknown() -> None:
    from app.scanner.tls_probe import _public_key

    assert _public_key(object()) == ("unknown", None)


def test_parse_certificate_rejects_bytes_that_are_not_a_certificate() -> None:
    with pytest.raises(ValueError):
        parse_certificate(b"not a certificate")


# -------------------------------------------------------------- matches_hostname


def _certificate(*dns_names: str, common_name: str | None = None) -> object:
    from app.scanner.tls_probe import CertificateInfo

    return CertificateInfo(
        subject="",
        issuer="",
        not_before=datetime.now(UTC),
        not_after=datetime.now(UTC) + timedelta(days=1),
        dns_names=dns_names,
        common_names=(common_name,) if common_name else (),
        public_key_type="EC",
        public_key_bits=256,
        signature_hash="sha256",
        is_self_signed=False,
        ca_issuers_urls=(),
        fingerprint_sha256="",
    )


@pytest.mark.parametrize(
    ("names", "hostname", "expected"),
    [
        (("example.com",), "example.com", True),
        (("example.com",), "EXAMPLE.COM", True),
        (("example.com",), "example.com.", True),
        (("example.com", "www.example.com"), "www.example.com", True),
        (("example.com",), "other.example", False),
        (("*.example.com",), "www.example.com", True),
        (("*.example.com",), "example.com", False),  # a wildcard never covers the apex
        (("*.example.com",), "a.b.example.com", False),  # nor more than one label
        (("*.example.com",), "example.com.evil.example", False),
        (("www.*.example.com",), "www.a.example.com", False),  # only a whole leftmost label may be a wildcard
        (("*.com",), "example.com", False),  # too short to be a wildcard
        (("xn--mnchen-3ya.de",), "münchen.de", True),
        (("münchen.de",), "xn--mnchen-3ya.de", True),
        ((), "example.com", False),
        (("example.com",), "", False),
        (("",), "example.com", False),
    ],
)
def test_matches_hostname(names: tuple[str, ...], hostname: str, expected: bool) -> None:
    assert matches_hostname(_certificate(*names), hostname) is expected  # type: ignore[arg-type]


def test_the_common_name_is_used_only_without_a_subject_alternative_name() -> None:
    assert matches_hostname(_certificate(common_name="example.com"), HOST) is True  # type: ignore[arg-type]
    assert matches_hostname(_certificate(common_name="example.com"), "other.example") is False  # type: ignore[arg-type]
    assert matches_hostname(_certificate("other.example", common_name="example.com"), HOST) is False  # type: ignore[arg-type]


# --------------------------------------------------------------- cipher_category


@pytest.mark.parametrize(
    ("cipher", "category"),
    [
        ("DES-CBC3-SHA", "3des"),
        ("ECDHE-RSA-DES-CBC3-SHA", "3des"),
        ("NULL-SHA256", "broken"),
        ("AECDH-NULL-SHA", "broken"),
        ("ECDHE-RSA-NULL-SHA", "broken"),
        ("ADH-AES256-SHA", "broken"),
        ("RC4-SHA", "broken"),
        ("EXP-RC2-CBC-MD5", "broken"),
        ("DES-CBC-SHA", "broken"),
        ("ECDHE-RSA-AES256-GCM-SHA384", None),
        ("AES256-SHA", None),
        ("TLS_AES_256_GCM_SHA384", None),
        ("TLS_CHACHA20_POLY1305_SHA256", None),
    ],
)
def test_cipher_category(cipher: str, category: str | None) -> None:
    assert cipher_category(cipher) == category


def test_the_probe_selectors_and_versions_are_the_documented_ones() -> None:
    assert BROKEN_CIPHER_SELECTORS == ("RC4", "DES-CBC-SHA", "NULL", "aNULL", "EXPORT")
    assert THREE_DES_CIPHER_SELECTORS == ("DES-CBC3",)
    assert set(PROTOCOL_VERSIONS) == {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}


def test_a_trust_store_that_cannot_be_loaded_is_a_client_context_error(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))

    outcome = _probe(server, ca_data="not a certificate").verify_chain()

    assert outcome.ok is False
    assert outcome.error == "client_context_error"
    assert server.handshakes == []  # no handshake was attempted


def test_a_cipher_selector_without_a_suite_of_the_category_cannot_be_offered(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))

    outcome = _probe(server).cipher("AES128-GCM-SHA256", "broken")

    assert outcome.error == "unsupported_by_client"
    assert "no broken suite" in outcome.detail
    assert server.handshakes == []


def test_an_unknown_protocol_name_is_unsupported_by_the_client(start_server: StartServer) -> None:
    server = start_server(ssl_context=server_context([default_leaf()]))

    assert _probe(server).protocol("SSLv3").error == "unsupported_by_client"
