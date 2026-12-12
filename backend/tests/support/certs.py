"""Certificates for the local fixture servers.

A throwaway certificate authority mints leaf certificates with exactly the
properties a test needs: validity window, key type and size, names, issuer,
and issuer-location extension. Nothing is read from or written to the
repository; keys and certificates live in a temporary directory that is
removed when the test session ends.
"""

from __future__ import annotations

import atexit
import datetime as dt
import functools
import ipaddress
import itertools
import shutil
import ssl
import tempfile
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

UTC = dt.UTC
PrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey

_DIRECTORY = Path(tempfile.mkdtemp(prefix="cybershield-test-certs-"))
atexit.register(shutil.rmtree, _DIRECTORY, True)
_STEMS = itertools.count(1)


@dataclass(frozen=True)
class Issued:
    certificate: x509.Certificate
    private_key: PrivateKey

    @property
    def pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def key_pem(self) -> bytes:
        return self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    @property
    def subject(self) -> str:
        return self.certificate.subject.rfc4514_string()


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def new_key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


class CertificateAuthority:
    """A root that signs test certificates. It is trusted by the test clients only."""

    def __init__(self, common_name: str = "CyberShield Test Root") -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(UTC)
        subject = _name(common_name)
        self._certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(self._key, hashes.SHA256())
        )

    @property
    def pem(self) -> str:
        return self._certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")

    @property
    def certificate(self) -> x509.Certificate:
        return self._certificate

    def issue(
        self,
        *dns_names: str,
        common_name: str | None = None,
        not_before: dt.datetime | None = None,
        not_after: dt.datetime | None = None,
        key: PrivateKey | None = None,
        issuer: Issued | None = None,
        ca: bool = False,
        ca_issuers_url: str | None = None,
        subject: x509.Name | None = None,
    ) -> Issued:
        """Mint one certificate. With `issuer`, the certificate is signed by an intermediate."""
        now = dt.datetime.now(UTC)
        private_key = key or ec.generate_private_key(ec.SECP256R1())
        name = subject or _name(common_name or (dns_names[0] if dns_names else "test"))
        issuer_name = issuer.certificate.subject if issuer is not None else self._certificate.subject
        signing_key = issuer.private_key if issuer is not None else self._key
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer_name)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before or now - dt.timedelta(days=1))
            .not_valid_after(not_after or now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if dns_names:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]), critical=False
            )
        if ca_issuers_url:
            builder = builder.add_extension(
                x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(
                            AuthorityInformationAccessOID.CA_ISSUERS,
                            x509.UniformResourceIdentifier(ca_issuers_url),
                        )
                    ]
                ),
                critical=False,
            )
        return Issued(certificate=builder.sign(signing_key, hashes.SHA256()), private_key=private_key)

    def issue_ip_only(self, ip: str) -> Issued:
        """Mint a leaf whose only subject alternative name is an IP address.

        The chain is valid and the name is well formed, so a client that
        verifies a hostname against this certificate fails on the name alone.
        """
        now = dt.datetime.now(UTC)
        private_key = ec.generate_private_key(ec.SECP256R1())
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(ip))
            .issuer_name(self._certificate.subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
        )
        return Issued(certificate=builder.sign(self._key, hashes.SHA256()), private_key=private_key)

    def issue_intermediate(self, common_name: str = "CyberShield Test Intermediate") -> Issued:
        return self.issue(common_name=common_name, ca=True)


def write_chain(chain: Sequence[Issued], stem: str) -> tuple[str, str]:
    """Write the leaf and its intermediates (not the root) plus the leaf key. Returns the paths."""
    _DIRECTORY.mkdir(parents=True, exist_ok=True)
    unique = f"{stem}-{next(_STEMS)}"
    certificate_path = _DIRECTORY / f"{unique}.crt.pem"
    key_path = _DIRECTORY / f"{unique}.key.pem"
    certificate_path.write_bytes(b"".join(issued.pem for issued in chain))
    key_path.write_bytes(chain[0].key_pem)
    return str(certificate_path), str(key_path)


@functools.lru_cache(maxsize=1)
def shared_ca() -> CertificateAuthority:
    """The certificate authority shared by every test."""
    return CertificateAuthority()


@functools.lru_cache(maxsize=1)
def default_leaf() -> Issued:
    """A valid certificate for the two hostnames most tests use."""
    return shared_ca().issue("example.com", "www.example.com")


def self_signed_leaf(*dns_names: str, **kwargs: dt.datetime | None) -> Issued:
    """A leaf that signs itself: its issuer name is its own subject name."""
    now = dt.datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = _name(dns_names[0] if dns_names else "self-signed")
    not_before = kwargs.get("not_before") or now - dt.timedelta(days=1)
    not_after = kwargs.get("not_after") or now + dt.timedelta(days=365)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)  # type: ignore[arg-type]
        .not_valid_after(not_after)  # type: ignore[arg-type]
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in dns_names]), critical=False
        )
    return Issued(certificate=builder.sign(key, hashes.SHA256()), private_key=key)


def pinned_server_context(
    chain: Sequence[Issued],
    *,
    version: ssl.TLSVersion,
    ciphers: str | None = None,
) -> ssl.SSLContext:
    """A server context restricted to exactly one protocol version and, optionally, one cipher list.

    Test-only: a fixture server is pinned to a version or a suite so that the
    probe's fixed handshakes have a known outcome.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = version
        context.maximum_version = version
    if ciphers is not None:
        # Set before the certificate is loaded: a cipher string with a security
        # level is what lets the server present a deliberately weak key.
        context.set_ciphers(ciphers)
    certificate_path, key_path = write_chain(chain, "pinned")
    context.load_cert_chain(certificate_path, key_path)
    return context


def trusted_context(ca: CertificateAuthority | None = None) -> ssl.SSLContext:
    """A client context that trusts the test authority and nothing else."""
    context = ssl.create_default_context(cadata=(ca or shared_ca()).pem)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def server_context(chain: Sequence[Issued], stem: str = "server") -> ssl.SSLContext:
    """A server context that presents `chain[0]` followed by the intermediates in `chain[1:]`."""
    certificate_path, key_path = write_chain(chain, stem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate_path, key_path)
    return context
