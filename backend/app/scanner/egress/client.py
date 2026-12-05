"""SafeHttpClient: the only way the platform contacts a target (plan D2).

For every hop the client resolves the hostname itself, classifies every
address, and connects to one validated address through a pinned network
backend. The URL keeps the original hostname, so TLS SNI and the Host header
carry that hostname while the socket goes to the validated IP. Redirects are
handled here, never by the HTTP library, so that each hop is re-validated.

No cookies are stored or sent, no credentials are sent, the User-Agent is
fixed, the response body is capped before and after decompression, and the
connection is closed when the cap is reached.

The client never reads proxy environment variables and never resolves a name
itself: the only name resolution is the one whose result the policy validated
for this fetch, and the socket goes to that address.
"""

from __future__ import annotations

import contextlib
import socket
import ssl
import time
import zlib
from collections.abc import Callable, Iterable
from dataclasses import replace
from typing import cast

import httpcore

from app.scanner.egress.policy import EgressPolicy, NormalizedUrl, normalize_url
from app.scanner.egress.redirects import REDIRECT_STATUSES, evaluate_redirect
from app.scanner.egress.resolver import Resolver
from app.scanner.errors import EgressDenied, FetchError
from app.scanner.models import Budgets, HttpResponse, RedirectHop, Scope
from app.scanner.redact import redact_url, truncate

ConnectFn = Callable[[str, int, "float | None"], socket.socket]

DEFAULT_USER_AGENT = "CyberShield-Assessment/1.0"


def default_connect(address: str, port: int, timeout: float | None) -> socket.socket:
    """Production transport: a plain TCP connection to the validated address."""
    return socket.create_connection((address, port), timeout=timeout)


def default_ssl_context() -> ssl.SSLContext:
    """The context for guarded HTTPS requests: system trust store, TLS 1.2 or later."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class PinnedNetworkBackend(httpcore.NetworkBackend):
    """Connects to one validated address, whatever hostname the URL carries."""

    def __init__(self, connect: ConnectFn, address: str, port: int) -> None:
        self._connect = connect
        self._address = address
        self._port = port

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> httpcore.NetworkStream:
        from httpcore._backends.sync import SyncStream

        try:
            sock = self._connect(self._address, self._port, timeout)
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout(str(exc) or "connect timed out") from exc
        except OSError as exc:
            raise httpcore.ConnectError(str(exc) or "connection failed") from exc
        with contextlib.suppress(OSError):  # pragma: no cover - platform dependent
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return SyncStream(sock)

    def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: object = None
    ) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("unix sockets are not supported")

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def decode_body(raw: bytes, encoding: str | None, cap: int) -> tuple[bytes, bool, bool]:
    """Decode gzip or deflate with a cap on the decompressed size.

    Returns (body, truncated, decoded). `decoded` is False when the response
    used an encoding the scanner does not decode; the caller then treats the
    body as unavailable instead of guessing.
    """
    if encoding is None or encoding.strip().lower() in {"", "identity"}:
        return raw, False, True
    encoding = encoding.strip().lower()
    candidates: tuple[int, ...]
    if encoding in {"gzip", "x-gzip"}:
        candidates = (16 + zlib.MAX_WBITS,)
    elif encoding == "deflate":
        candidates = (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    else:
        return b"", False, False
    for wbits in candidates:
        decompressor = zlib.decompressobj(wbits)
        out = bytearray()
        try:
            out.extend(decompressor.decompress(raw, cap + 1 - len(out)))
            while decompressor.unconsumed_tail and len(out) <= cap:
                out.extend(decompressor.decompress(decompressor.unconsumed_tail, cap + 1 - len(out)))
            if not decompressor.unconsumed_tail:
                out.extend(decompressor.flush())
        except zlib.error:
            continue
        truncated = len(out) > cap
        return bytes(out[:cap]), truncated, True
    return b"", False, False


class SafeHttpClient:
    def __init__(
        self,
        *,
        resolver: Resolver,
        policy: EgressPolicy | None = None,
        budgets: Budgets | None = None,
        connect: ConnectFn = default_connect,
        ssl_context: ssl.SSLContext | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        self._policy = policy or EgressPolicy()
        self._resolver = resolver
        self._budgets = budgets or Budgets()
        self._connect = connect
        self._ssl_context = ssl_context or default_ssl_context()
        self._user_agent = user_agent
        self.request_count = 0
        self._chains: dict[str, int] = {}

    # ------------------------------------------------------------------ public

    @property
    def policy(self) -> EgressPolicy:
        return self._policy

    def fetch(
        self,
        url: str,
        *,
        scope: Scope,
        follow_redirects: bool = True,
        deadline: float | None = None,
    ) -> HttpResponse:
        """Fetch one URL with at most `budgets.max_redirects` validated redirect hops.

        The first URL must itself be inside the approved scope and on the
        default port of its scheme. `deadline` is an optional monotonic time by
        which the whole chain must be finished; the fetch's own deadline applies
        when it is earlier.
        """
        current = normalize_url(url, self._policy)
        if not scope.allows(current.host):
            raise EgressDenied("out_of_scope", current.host)
        if current.port != current.default_port:
            raise EgressDenied("port_not_allowed", f"{current.scheme} on port {current.port}")
        used = self._chains.get(current.host, 0)
        if used >= self._budgets.max_requests_per_host:
            raise FetchError("request_budget_exhausted", f"{current.host} already used {used} fetch chains")
        self._chains[current.host] = used + 1
        visited: set[str] = {current.url}
        hops: list[RedirectHop] = []
        started = time.monotonic()
        limit = started + self._budgets.fetch_deadline
        if deadline is not None:
            limit = min(limit, deadline)
        for index in range(self._budgets.max_redirects + 1):
            addresses = self._resolver.addresses(current.host, self._budgets.dns_timeout)
            address = self._policy.addresses.check(current.host, addresses)
            response = self._send(current, address, limit)
            if follow_redirects and response.status_code in REDIRECT_STATUSES:
                location = response.header("location")
                decision = evaluate_redirect(current, response.status_code, location, scope, visited, self._policy)
                hops.append(
                    RedirectHop(
                        index=index + 1,
                        from_url=redact_url(current.url),
                        status_code=response.status_code,
                        location=_safe_location(location),
                        resolved_url=redact_url(decision.resolved) if decision.resolved else None,
                        followed=decision.follow,
                        reason=decision.reason,
                    )
                )
                if not decision.follow:
                    return replace(response, hops=tuple(hops))
                assert decision.url is not None
                current = decision.url
                visited.add(current.url)
                continue
            return replace(response, hops=tuple(hops))
        raise FetchError("too_many_redirects", f"more than {self._budgets.max_redirects} redirects")

    # ----------------------------------------------------------------- private

    def _send(self, url: NormalizedUrl, address: str, deadline: float) -> HttpResponse:
        self.request_count += 1
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchError("timeout", "the fetch exceeded its total deadline")
        backend = PinnedNetworkBackend(self._connect, address, url.port)
        # One connection per request, used once. A connection pool would strip
        # the cause from a failed connection, and the cause is what tells a
        # refused connection, a timeout, and a certificate failure apart.
        connection = httpcore.HTTPConnection(
            origin=httpcore.Origin(
                scheme=url.scheme.encode("ascii"),
                host=url.host.encode("ascii"),
                port=url.port,
            ),
            ssl_context=self._ssl_context if url.scheme == "https" else None,
            network_backend=backend,
            keepalive_expiry=0.0,
            http1=True,
            http2=False,
            retries=0,
        )
        timeouts = {
            "connect": self._budgets.connect_timeout,
            "read": max(0.1, min(self._budgets.read_timeout, remaining)),
            "write": max(0.1, min(self._budgets.read_timeout, remaining)),
            "pool": self._budgets.connect_timeout,
        }
        headers = [
            # The Host header is built from the validated URL, never from input.
            (b"Host", url.authority.encode("ascii")),
            (b"User-Agent", self._user_agent.encode("ascii", "replace")),
            (b"Accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            (b"Accept-Encoding", b"gzip, deflate"),
            (b"Connection", b"close"),
        ]
        started = time.monotonic()
        try:
            response = connection.handle_request(
                httpcore.Request(
                    method=b"GET",
                    url=httpcore.URL(
                        scheme=url.scheme.encode("ascii"),
                        host=url.host.encode("ascii"),
                        port=url.port,
                        target=url.request_target.encode("ascii"),
                    ),
                    headers=headers,
                    extensions={"timeout": timeouts},
                )
            )
            try:
                raw = bytearray()
                truncated = False
                for chunk in cast("Iterable[bytes]", response.stream):
                    if time.monotonic() > deadline:
                        raise FetchError("timeout", "the fetch exceeded its total deadline")
                    raw.extend(chunk)
                    if len(raw) > self._budgets.max_body_bytes:
                        truncated = True
                        del raw[self._budgets.max_body_bytes :]
                        break
                status = int(response.status)
                header_pairs = tuple(
                    (key.decode("latin-1"), value.decode("latin-1")) for key, value in response.headers
                )
                header_bytes = sum(len(key) + len(value) for key, value in header_pairs)
                if header_bytes > self._budgets.max_response_header_bytes:
                    raise FetchError(
                        "response_headers_too_large",
                        f"{header_bytes} bytes of response headers exceed the limit",
                    )
                reason = response.extensions.get("reason_phrase", b"")
                reason_text = reason.decode("latin-1") if isinstance(reason, bytes) else str(reason)
            finally:
                response.close()
        except httpcore.TimeoutException as exc:
            raise FetchError("timeout", str(exc) or type(exc).__name__) from exc
        except httpcore.ConnectError as exc:
            raise _connect_error(exc) from exc
        except httpcore.ProtocolError as exc:
            raise FetchError("protocol_error", str(exc) or type(exc).__name__) from exc
        except httpcore.NetworkError as exc:
            raise FetchError("connection_failed", str(exc) or type(exc).__name__) from exc
        finally:
            connection.close()

        encoding = None
        for key, value in header_pairs:
            if key.lower() == "content-encoding":
                encoding = value
                break
        body, decompressed_truncated, decoded = decode_body(bytes(raw), encoding, self._budgets.max_decompressed_bytes)
        return HttpResponse(
            url=url.url,
            final_url=url.url,
            status_code=status,
            reason_phrase=reason_text,
            headers=header_pairs,
            body=body,
            body_truncated=truncated or decompressed_truncated,
            peer_ip=address,
            elapsed_ms=int((time.monotonic() - started) * 1000),
            body_decoded=decoded,
        )


def _connect_error(exc: httpcore.ConnectError) -> FetchError:
    cause = exc.__cause__
    if isinstance(cause, ssl.SSLCertVerificationError):
        return FetchError("tls_verification_failed", str(cause))
    if isinstance(cause, ssl.SSLError):
        return FetchError("tls_error", str(cause))
    if isinstance(cause, (TimeoutError, socket.timeout)):
        return FetchError("timeout", str(cause) or "connect timed out")
    if isinstance(cause, ConnectionRefusedError):
        return FetchError("connection_refused", str(cause) or "connection refused")
    return FetchError("connection_failed", str(cause or exc) or "connection failed")


def _safe_location(location: str | None) -> str:
    if not location:
        return ""
    stripped = location.strip()
    if "://" in stripped:
        return redact_url(stripped)
    return truncate(stripped, 300)
