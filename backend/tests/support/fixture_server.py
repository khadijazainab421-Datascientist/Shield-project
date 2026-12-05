"""A local HTTP or HTTPS server for tests: fixed replies and recorded requests.

The server listens on 127.0.0.1 on an ephemeral port. A test injects its
`connect` function into the guarded client and the TLS probe, so a URL such as
`https://example.com/` is validated by the egress policy and then connected to
this server, exactly as a public address would be. No test reaches the network.
"""

from __future__ import annotations

import socket
import socketserver
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

Handler = Callable[["RecordedRequest"], "Reply"]

_MAX_HEAD_BYTES = 64 * 1024
_SOCKET_TIMEOUT = 15.0


@dataclass(frozen=True)
class RecordedRequest:
    method: str
    target: str
    version: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    tls: bool
    sni: str | None

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None

    def has(self, name: str) -> bool:
        return any(key.lower() == name.lower() for key, _ in self.headers)

    @property
    def path(self) -> str:
        return self.target.split("?", 1)[0]

    @property
    def host(self) -> str:
        raw = self.header("host") or ""
        if raw.startswith("["):  # IPv6 literal
            return raw.split("]", 1)[0] + "]"
        return raw.rsplit(":", 1)[0] if ":" in raw else raw


@dataclass(frozen=True)
class Reply:
    status: int = 200
    reason: str = "OK"
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    delay: float = 0.0
    body_delay: float = 0.0
    raw: bytes | None = None
    drop: bool = False
    chunked: bool = False
    content_length: bool = True

    @classmethod
    def html(cls, body: str, status: int = 200, **headers: str) -> Reply:
        return cls(
            status=status,
            reason="OK" if status == 200 else "Error",
            headers=(("Content-Type", "text/html; charset=utf-8"), *headers.items()),
            body=body.encode("utf-8"),
        )

    @classmethod
    def text(cls, body: str | bytes, status: int = 200, **headers: str) -> Reply:
        return cls(
            status=status,
            reason="OK" if status == 200 else "Not Found" if status == 404 else "Error",
            headers=(("Content-Type", "text/plain; charset=utf-8"), *headers.items()),
            body=body.encode("utf-8") if isinstance(body, str) else body,
        )

    @classmethod
    def redirect(cls, location: str, status: int = 301) -> Reply:
        return cls(status=status, reason="Moved", headers=(("Location", location),), body=b"")

    @classmethod
    def not_found(cls) -> Reply:
        return cls(status=404, reason="Not Found", headers=(("Content-Type", "text/plain"),), body=b"not found")


@dataclass
class _Routes:
    routes: dict[tuple[str | None, str], Reply | Handler] = field(default_factory=dict)
    fallback: Reply | Handler = field(default_factory=Reply.not_found)

    def resolve(self, host: str, path: str, request: RecordedRequest) -> Reply:
        for key in ((host, path), (host, "*"), (None, path)):
            entry = self.routes.get(key)
            if entry is not None:
                return entry(request) if callable(entry) else entry
        return self.fallback(request) if callable(self.fallback) else self.fallback


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        routes: _Routes,
        record: Callable[[RecordedRequest], None],
    ) -> None:
        super().__init__(address, _RequestHandler)
        self.routes = routes
        self.record = record

    def handle_error(self, request: object, client_address: object) -> None:
        # Failed TLS probes and dropped connections are expected here; nothing is printed.
        return


class _RequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        connection: socket.socket = self.request
        server: _Server = self.server  # type: ignore[assignment]
        try:
            connection.settimeout(_SOCKET_TIMEOUT)
            if isinstance(connection, ssl.SSLSocket):
                connection.do_handshake()
            elif connection.recv(1, socket.MSG_PEEK) == b"\x16":
                # A TLS ClientHello reached a clear-text port: answer the way a
                # web server does, so the client fails at once instead of waiting.
                connection.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            head, rest = self._read_head(connection)
            if head is None:
                return
            method, target, version, headers = self._parse_head(head)
            body = self._read_body(connection, headers, rest)
            request = RecordedRequest(
                method=method,
                target=target,
                version=version,
                headers=headers,
                body=body,
                tls=isinstance(connection, ssl.SSLSocket),
                sni=getattr(connection, "fixture_sni", None),
            )
            server.record(request)
            self._respond(connection, server.routes.resolve(request.host.lower(), request.path, request))
        except (OSError, ssl.SSLError, ValueError, IndexError):
            return

    @staticmethod
    def _read_head(connection: socket.socket) -> tuple[bytes | None, bytes]:
        data = bytearray()
        while b"\r\n\r\n" not in data:
            if len(data) > _MAX_HEAD_BYTES:
                return None, b""
            chunk = connection.recv(65536)
            if not chunk:
                return None, b""
            data.extend(chunk)
        head, _, rest = bytes(data).partition(b"\r\n\r\n")
        return head, rest

    @staticmethod
    def _parse_head(head: bytes) -> tuple[str, str, str, tuple[tuple[str, str], ...]]:
        lines = head.decode("latin-1").split("\r\n")
        method, target, version = lines[0].split(" ", 2)
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers.append((name.strip(), value.strip()))
        return method, target, version, tuple(headers)

    @staticmethod
    def _read_body(connection: socket.socket, headers: tuple[tuple[str, str], ...], rest: bytes) -> bytes:
        length = 0
        for name, value in headers:
            if name.lower() == "content-length" and value.isdigit():
                length = int(value)
        body = bytearray(rest)
        while len(body) < length:
            chunk = connection.recv(min(65536, length - len(body)))
            if not chunk:
                break
            body.extend(chunk)
        return bytes(body)

    @staticmethod
    def _respond(connection: socket.socket, reply: Reply) -> None:
        if reply.delay:
            time.sleep(reply.delay)
        if reply.drop:
            return
        if reply.raw is not None:
            connection.sendall(reply.raw)
            return
        lines = [f"HTTP/1.1 {reply.status} {reply.reason}\r\n"]
        declared = {name.lower() for name, _ in reply.headers}
        for name, value in reply.headers:
            lines.append(f"{name}: {value}\r\n")
        if reply.chunked:
            lines.append("Transfer-Encoding: chunked\r\n")
        elif reply.content_length and "content-length" not in declared:
            lines.append(f"Content-Length: {len(reply.body)}\r\n")
        lines.append("Connection: close\r\n\r\n")
        connection.sendall("".join(lines).encode("latin-1"))
        if reply.body_delay:
            time.sleep(reply.body_delay)
        if reply.chunked:
            for start in range(0, len(reply.body), 1024):
                chunk = reply.body[start : start + 1024]
                connection.sendall(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
            connection.sendall(b"0\r\n\r\n")
        elif reply.body:
            connection.sendall(reply.body)


class FixtureServer:
    """A threaded HTTP or HTTPS server bound to 127.0.0.1 on an ephemeral port."""

    def __init__(self, *, ssl_context: ssl.SSLContext | None = None) -> None:
        self._routes = _Routes()
        self._requests: list[RecordedRequest] = []
        self._handshakes: list[str | None] = []
        self._lock = threading.Lock()
        self._server = _Server(("127.0.0.1", 0), self._routes, self._record)
        if ssl_context is not None:
            ssl_context.sni_callback = self._remember_sni
            self._server.socket = ssl_context.wrap_socket(
                self._server.socket, server_side=True, do_handshake_on_connect=False
            )
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> FixtureServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> FixtureServer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # ------------------------------------------------------------------- routing

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def tls(self) -> bool:
        return isinstance(self._server.socket, ssl.SSLSocket)

    @property
    def requests(self) -> list[RecordedRequest]:
        with self._lock:
            return list(self._requests)

    @property
    def handshakes(self) -> list[str | None]:
        """The SNI name of every TLS handshake, including handshakes with no request after them."""
        with self._lock:
            return list(self._handshakes)

    def route(self, path: str, reply: Reply | Handler, *, host: str | None = None) -> None:
        """Answer `path` with `reply`. Without `host`, every Host header matches."""
        self._routes.routes[(host.lower() if host else None, path)] = reply

    def fallback(self, reply: Reply | Handler) -> None:
        self._routes.fallback = reply

    def clear(self) -> None:
        with self._lock:
            self._requests.clear()

    # ----------------------------------------------------------------- injection

    def connect(self, address: str, port: int, timeout: float | None) -> socket.socket:
        """The `connect` function for the guarded client and the TLS probe."""
        return socket.create_connection(("127.0.0.1", self.port), timeout=timeout)

    def _remember_sni(self, ssl_socket: ssl.SSLSocket, server_name: str | None, context: ssl.SSLContext) -> None:
        ssl_socket.fixture_sni = server_name  # type: ignore[attr-defined]
        with self._lock:
            self._handshakes.append(server_name)

    def _record(self, request: RecordedRequest) -> None:
        with self._lock:
            self._requests.append(request)
