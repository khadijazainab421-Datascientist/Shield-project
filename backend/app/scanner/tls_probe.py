"""TLS handshakes against one validated address.

The probe never resolves a name. It connects to the address the egress policy
validated for the hostname, sends the hostname as SNI, and reports what the
server presented. Four kinds of handshake are made:

- an inspection handshake without certificate verification, so that an expired,
  mismatched, or untrusted certificate can still be read and reported;
- a chain handshake with full verification against the trust store but without
  the hostname check (the hostname is matched separately, so that a mismatch
  does not hide the rest of the chain result);
- fixed protocol probes for TLS 1.0, TLS 1.1, and TLS 1.3;
- fixed cipher probes for suites that are broken or deprecated.

Nothing is sent after the handshake: the probe reads the negotiated version,
the cipher, and the leaf certificate, and closes the connection. No data is
exchanged with the application, and nothing is bypassed: the probe observes
what a normal client would be offered.
"""

from __future__ import annotations

import hashlib
import re
import ssl
import time
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

import idna
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from app.scanner.egress.client import ConnectFn, default_connect
from app.scanner.errors import TlsProbeError
from app.scanner.models import Budgets

PROTOCOL_VERSIONS: dict[str, ssl.TLSVersion] = {
    "TLSv1": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

# Cipher-string selectors for the weak-cipher probes. Each selector is offered
# only when this client can actually offer a suite of the category.
BROKEN_CIPHER_SELECTORS: tuple[str, ...] = ("RC4", "DES-CBC-SHA", "NULL", "aNULL", "EXPORT")
THREE_DES_CIPHER_SELECTORS: tuple[str, ...] = ("DES-CBC3",)

# Reasons a handshake did not complete.
HANDSHAKE_ERRORS = frozenset(
    {
        "connection_refused",
        "timeout",
        "connection_failed",
        "handshake_failed",
        "verification_failed",
        "unsupported_by_client",
        "client_context_error",
    }
)

_THREE_DES = re.compile(r"(^|[-_])3DES([-_]|$)|DES-CBC3")
_SINGLE_DES = re.compile(r"(^|[-_])DES([-_]|$)")


def cipher_category(name: str) -> str | None:
    """`"3des"`, `"broken"`, or None when the suite is neither.

    Broken means no confidentiality (NULL), no authentication (anonymous),
    RC4, single DES, or an export-grade suite (rule TLS-011).
    """
    upper = name.upper()
    if _THREE_DES.search(upper):
        return "3des"
    if (
        "NULL" in upper
        or "ANON" in upper
        or "RC4" in upper
        or "EXPORT" in upper
        or upper.startswith("EXP-")  # OpenSSL names export-grade suites EXP-..., not EXPORT-...
        or "-EXP-" in upper
        or upper.startswith(("ADH", "AECDH"))
        or _SINGLE_DES.search(upper)
    ):
        return "broken"
    return None


@dataclass(frozen=True)
class CertificateInfo:
    """The leaf certificate in the fields the checks need."""

    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    dns_names: tuple[str, ...]
    common_names: tuple[str, ...]
    public_key_type: str
    public_key_bits: int | None
    signature_hash: str | None
    is_self_signed: bool
    ca_issuers_urls: tuple[str, ...]
    fingerprint_sha256: str


@dataclass(frozen=True)
class Handshake:
    """The outcome of one handshake."""

    ok: bool
    version: str | None = None
    cipher: str | None = None
    certificate: CertificateInfo | None = None
    error: str | None = None
    detail: str = ""
    verify_code: int | None = None
    verify_message: str | None = None
    elapsed_ms: int = 0

    @classmethod
    def failed(cls, error: str, detail: str = "") -> Handshake:
        return cls(ok=False, error=error, detail=detail)


def parse_certificate(der: bytes) -> CertificateInfo:
    """Read the leaf certificate from its DER form."""
    certificate = x509.load_der_x509_certificate(der)
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = tuple(san.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        dns_names = ()
    common_names = tuple(
        str(attribute.value) for attribute in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    )
    try:
        authority = certificate.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        ca_issuers = tuple(
            str(description.access_location.value)
            for description in authority
            if description.access_method == AuthorityInformationAccessOID.CA_ISSUERS
        )
    except x509.ExtensionNotFound:
        ca_issuers = ()
    public_key = certificate.public_key()
    key_type, key_bits = _public_key(public_key)
    try:
        algorithm = certificate.signature_hash_algorithm
        signature_hash = algorithm.name if algorithm is not None else None
    except UnsupportedAlgorithm:
        signature_hash = None
    return CertificateInfo(
        subject=certificate.subject.rfc4514_string(),
        issuer=certificate.issuer.rfc4514_string(),
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
        dns_names=dns_names,
        common_names=common_names,
        public_key_type=key_type,
        public_key_bits=key_bits,
        signature_hash=signature_hash,
        is_self_signed=certificate.issuer == certificate.subject,
        ca_issuers_urls=ca_issuers,
        fingerprint_sha256=hashlib.sha256(der).hexdigest(),
    )


def _public_key(public_key: object) -> tuple[str, int | None]:
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA", public_key.key_size
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC", public_key.key_size
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA", public_key.key_size
    return "unknown", None


def _ascii_name(name: str) -> str:
    candidate = name.strip().rstrip(".").lower()
    if not candidate:
        return ""
    try:
        return idna.encode(candidate, uts46=True).decode("ascii")
    except idna.IDNAError:
        if candidate.startswith("*."):
            try:
                return "*." + idna.encode(candidate[2:], uts46=True).decode("ascii")
            except idna.IDNAError:
                return ""
        return candidate


def _matches_pattern(pattern: str, hostname: str) -> bool:
    """RFC 6125 name matching: exact, or a wildcard as the whole leftmost label."""
    if not pattern or not hostname:
        return False
    if "*" not in pattern:
        return pattern == hostname
    labels = pattern.split(".")
    if labels[0] != "*" or len(labels) < 3:
        return False
    host_labels = hostname.split(".")
    return len(host_labels) == len(labels) and host_labels[1:] == labels[1:]


def matches_hostname(certificate: CertificateInfo, hostname: str) -> bool:
    """True when the certificate is valid for the hostname.

    Subject Alternative Name entries are authoritative; the common name is used
    only when the certificate has no SAN extension.
    """
    host = _ascii_name(hostname)
    names = certificate.dns_names or certificate.common_names
    return any(_matches_pattern(_ascii_name(name), host) for name in names)


class TlsProbe:
    """Fixed TLS handshakes to one validated address, within the host's budget."""

    def __init__(
        self,
        *,
        hostname: str,
        address: str,
        port: int = 443,
        budgets: Budgets | None = None,
        deadline: float | None = None,
        connect: ConnectFn = default_connect,
        ca_data: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._hostname = hostname
        self._address = address
        self._port = port
        self._budgets = budgets or Budgets()
        self._deadline = deadline
        self._connect = connect
        self._ca_data = ca_data
        self._clock = clock
        self._count = 0
        self._inspection: Handshake | None = None
        self._chain: Handshake | None = None

    @property
    def handshake_count(self) -> int:
        return self._count

    def inspect(self) -> Handshake:
        """One permissive handshake: is TLS available, and what certificate is presented?"""
        if self._inspection is None:
            self._inspection = self._handshake(self._inspection_context())
        return self._inspection

    def verify_chain(self) -> Handshake:
        """One verifying handshake without the hostname check: is the chain trusted and complete?"""
        if self._chain is None:
            try:
                context = self._chain_context()
            except (ssl.SSLError, OSError, ValueError) as exc:
                self._chain = Handshake.failed("client_context_error", str(exc))
            else:
                self._chain = self._handshake(context)
        return self._chain

    def protocol(self, version: str) -> Handshake:
        """One handshake restricted to `version`."""
        try:
            context = self._protocol_context(version)
        except (ssl.SSLError, ValueError, KeyError) as exc:
            return Handshake.failed("unsupported_by_client", str(exc))
        return self._handshake(context)

    def cipher(self, selector: str, category: str) -> Handshake:
        """One TLS 1.2 handshake restricted to the suites of `category` that `selector` selects."""
        try:
            context = self._cipher_context(selector, category)
        except (ssl.SSLError, ValueError) as exc:
            return Handshake.failed("unsupported_by_client", str(exc))
        if context is None:
            return Handshake.failed("unsupported_by_client", f"no {category} suite can be offered")
        return self._handshake(context)

    # ----------------------------------------------------------------- contexts

    def _inspection_context(self) -> ssl.SSLContext:
        """Offer every version and suite this client knows, so that a server is never
        reported as lacking HTTPS merely because it is old. The server still
        chooses the highest version and strongest suite it supports."""
        context = _permissive_context()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
        return context

    def _chain_context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if self._ca_data:
            context.load_verify_locations(cadata=self._ca_data)
        else:
            context.load_default_certs()
        return context

    def _protocol_context(self, version: str) -> ssl.SSLContext:
        wanted = PROTOCOL_VERSIONS[version]
        context = _permissive_context()
        _allow_legacy_versions(context, wanted)
        if wanted in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
        return context

    def _cipher_context(self, selector: str, category: str) -> ssl.SSLContext | None:
        context = _permissive_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(f"{selector}:@SECLEVEL=0")
        names = [
            str(suite["name"])
            for suite in context.get_ciphers()
            if not str(suite["name"]).startswith("TLS_") and cipher_category(str(suite["name"])) == category
        ]
        if not names:
            return None
        context.set_ciphers(":".join(names) + ":@SECLEVEL=0")
        return context

    # ---------------------------------------------------------------- handshakes

    def _spend(self) -> None:
        if self._count >= self._budgets.max_tls_handshakes_per_host:
            raise TlsProbeError("budget_exhausted", f"{self._hostname} already used {self._count} handshakes")
        self._count += 1

    def _remaining(self) -> float:
        if self._deadline is None:
            return self._budgets.tls_timeout
        return min(self._budgets.tls_timeout, self._deadline - self._clock())

    def _handshake(self, context: ssl.SSLContext) -> Handshake:
        self._spend()
        started = self._clock()
        remaining = self._remaining()
        if remaining <= 0:
            return Handshake.failed("timeout", "the assessment deadline passed before the handshake")
        try:
            raw = self._connect(self._address, self._port, remaining)
        except TimeoutError:
            return Handshake.failed("timeout", "the connection timed out")
        except ConnectionRefusedError:
            return Handshake.failed("connection_refused", "the connection was refused")
        except OSError as exc:
            return Handshake.failed("connection_failed", str(exc) or type(exc).__name__)
        try:
            raw.settimeout(remaining)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                tls = context.wrap_socket(raw, server_hostname=self._hostname)
        except ssl.SSLCertVerificationError as exc:
            raw.close()
            return Handshake(
                ok=False,
                error="verification_failed",
                detail=str(exc),
                verify_code=exc.verify_code,
                verify_message=exc.verify_message,
                elapsed_ms=self._elapsed(started),
            )
        except ssl.SSLEOFError:
            raw.close()
            return Handshake.failed("connection_failed", "the peer closed the connection during the handshake")
        except ssl.SSLError as exc:
            raw.close()
            return Handshake.failed("handshake_failed", str(exc) or type(exc).__name__)
        except TimeoutError:
            raw.close()
            return Handshake.failed("timeout", "the handshake timed out")
        except OSError as exc:
            raw.close()
            return Handshake.failed("connection_failed", str(exc) or type(exc).__name__)
        try:
            cipher = tls.cipher()
            der = tls.getpeercert(binary_form=True)
            certificate: CertificateInfo | None = None
            detail = ""
            if der:
                try:
                    certificate = parse_certificate(der)
                except (ValueError, UnsupportedAlgorithm) as exc:
                    detail = f"the certificate could not be parsed: {exc}"
            return Handshake(
                ok=True,
                version=tls.version(),
                cipher=cipher[0] if cipher else None,
                certificate=certificate,
                detail=detail,
                elapsed_ms=self._elapsed(started),
            )
        finally:
            tls.close()

    def _elapsed(self, started: float) -> int:
        return int((self._clock() - started) * 1000)


def _permissive_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _allow_legacy_versions(context: ssl.SSLContext, version: ssl.TLSVersion) -> None:
    """Pin the context to exactly `version`, including the deprecated TLS 1.0 and 1.1."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = version
        context.maximum_version = version
