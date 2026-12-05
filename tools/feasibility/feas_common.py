"""Shared helpers for the CyberShield feasibility spikes.

Development-only. Nothing in this directory is imported by the application.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import warnings
from contextlib import contextmanager
from pathlib import Path

# pgserver pulls in platformdirs, which warns when XDG_RUNTIME_DIR is unset.
warnings.filterwarnings("ignore", category=RuntimeWarning)

RESULTS: list[tuple[str, bool]] = []


def check(name: str, ok: object, detail: str = "") -> None:
    """Record one check and print its result."""
    RESULTS.append((name, bool(ok)))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def finish() -> int:
    """Print the summary and return the process exit code."""
    failed = [name for name, ok in RESULTS if not ok]
    print("\n==== SUMMARY ====")
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    for name in failed:
        print("  FAILED:", name)
    return 1 if failed else 0


def free_port() -> int:
    """Return a free loopback TCP port."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def workdir(prefix: str):
    """Temporary working directory, removed at the end unless --keep is passed."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        yield path
    finally:
        if "--keep" in sys.argv:
            print(f"work directory kept: {path}")
        else:
            shutil.rmtree(path, ignore_errors=True)


def stop_process(proc: subprocess.Popen | None) -> None:
    """Terminate a child process, killing it if it does not exit."""
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


# --------------------------------------------------------------------------- Redis


def redis_server_binary() -> str:
    """Path to the redis-server binary shipped by redislite (or FEAS_REDIS_SERVER)."""
    override = os.environ.get("FEAS_REDIS_SERVER")
    if override:
        return override
    sibling = Path(sys.executable).with_name("redis-server")
    if sibling.exists():
        return str(sibling)
    import redislite

    return str(Path(redislite.__file__).parent / "bin" / "redis-server")


def _launch_redis(conf: Path, port: int, password: str) -> subprocess.Popen:
    """Start redis-server with `conf` and wait until it answers PING."""
    import redis

    proc = subprocess.Popen(
        [redis_server_binary(), str(conf)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(100):
        try:
            if redis.Redis(host="127.0.0.1", port=port, password=password).ping():
                return proc
        except Exception:
            time.sleep(0.1)
    stop_process(proc)
    raise RuntimeError(f"redis did not start; see {conf}")


def start_redis(
    work: Path, *, port: int, password: str, appendonly: bool = False, name: str = "redis"
) -> tuple[subprocess.Popen, Path]:
    """Write a config in `work`, start a loopback Redis server, return (process, config path)."""
    data = work / f"{name}-data"
    data.mkdir()
    conf = work / f"{name}.conf"
    save_setting = '""' if appendonly else "900 1"  # no snapshots when AOF is on
    conf.write_text(
        f"bind 127.0.0.1\n"
        f"port {port}\n"
        f"dir {data}\n"
        f"dbfilename dump.rdb\n"
        f"save {save_setting}\n"
        f"appendonly {'yes' if appendonly else 'no'}\n"
        f"appendfsync everysec\n"
        f"protected-mode yes\n"
        f"requirepass {password}\n"
        f"logfile {work / (name + '.log')}\n"
        f"pidfile {work / (name + '.pid')}\n"
    )
    conf.chmod(0o600)
    return _launch_redis(conf, port, password), conf


def restart_redis(conf: Path, *, port: int, password: str) -> subprocess.Popen:
    """Start Redis again from an existing config (same data directory)."""
    return _launch_redis(conf, port, password)


# ----------------------------------------------------------------------- PostgreSQL


def start_postgres(work: Path):
    """Start PostgreSQL through pgserver.

    Returns (pgdata, connection URI, server handle). The handle must be passed to
    stop_postgres so that pgserver releases its reference.
    """
    import pgserver

    pgdata = work / "pgdata"
    server = pgserver.get_server(pgdata, cleanup_mode="stop")
    return pgdata, server.get_uri(), server


def stop_postgres(server) -> None:
    """Release pgserver's handle and stop the server.

    pgserver keeps one handle per process in a file and stops the server only when
    the last handle is released, so a crashed run can leave a server behind. The
    handle is released explicitly, and pg_ctl is the fallback if the server is
    still running afterwards.
    """
    if server is None:
        return
    pgdata = server.pgdata
    try:
        server.cleanup()
    except Exception:
        pass
    if (pgdata / "postmaster.pid").exists():
        from pgserver import pg_ctl

        try:
            pg_ctl(["-w", "stop"], pgdata=pgdata)
        except Exception:
            pass
