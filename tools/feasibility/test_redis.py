"""Feasibility spike: Redis authentication, least-privilege ACL user, and AOF durability.

Starts a throwaway Redis instance with AOF enabled, checks that an ACL user can
read and write but cannot administer the server, then kills the server with
SIGKILL and confirms that the data is still there after a restart.

Run:  python test_redis.py [--keep]
"""
from __future__ import annotations

import os
import secrets
import signal
import sys
from pathlib import Path

from feas_common import (
    check,
    finish,
    free_port,
    restart_redis,
    start_redis,
    stop_process,
    workdir,
)


def main() -> int:
    import redis
    from redis.exceptions import NoPermissionError

    with workdir("cybershield-feas-redis-") as work:
        password = secrets.token_urlsafe(32)
        acl_password = secrets.token_urlsafe(32)
        port = free_port()
        proc, conf = start_redis(work, port=port, password=password, appendonly=True, name="redis-aof")
        try:
            r = redis.Redis(host="127.0.0.1", port=port, password=password, decode_responses=True)
            check("AOF enabled", r.info("persistence").get("aof_enabled") == 1)

            # A least-privilege application user: read and write, no administration.
            r.acl_setuser(
                "app",
                enabled=True,
                passwords=["+" + acl_password],
                keys=["~*"],
                commands=["+@read", "+@write", "-@dangerous", "-config", "-debug", "-shutdown"],
            )
            try:
                app = redis.Redis(
                    host="127.0.0.1", port=port, username="app", password=acl_password, decode_responses=True
                )
                app.set("acl_k", "v")
                can_read_write = app.get("acl_k") == "v"
                try:
                    app.config_get("maxmemory")
                    config_denied = False
                except NoPermissionError:
                    config_denied = True
                try:
                    app.acl_setuser("evil", enabled=True)
                    acl_denied = False
                except NoPermissionError:
                    acl_denied = True
                check(
                    "ACL user: read/write allowed, CONFIG and ACL admin denied",
                    can_read_write and config_denied and acl_denied,
                    f"rw={can_read_write} config_denied={config_denied} acl_denied={acl_denied}",
                )
            except Exception as exc:
                check("ACL user test ran", False, repr(exc)[:160])

            # Durability across an unclean shutdown.
            r.set("durable", "yes")
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(10)
            restarted = restart_redis(conf, port=port, password=password)
            try:
                r2 = redis.Redis(host="127.0.0.1", port=port, password=password, decode_responses=True)
                check(
                    "AOF survives SIGKILL (unclean shutdown)",
                    r2.get("durable") == "yes" and r2.get("acl_k") == "v",
                )
            finally:
                stop_process(restarted)
        finally:
            stop_process(proc)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
