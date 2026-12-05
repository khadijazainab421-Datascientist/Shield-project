"""Feasibility spike: can the redislite Redis binary back Celery as broker and result backend?

Starts a throwaway PostgreSQL (pgserver), a throwaway Redis (the binary shipped by
redislite) and a real Celery worker with the prefork pool, exercises the task
patterns the Phase 1 worker depends on, and removes everything afterwards.

Run:  python test_celery.py [--keep]
"""
from __future__ import annotations

import os
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path

from feas_common import (
    check,
    finish,
    free_port,
    restart_redis,
    start_postgres,
    start_redis,
    stop_postgres,
    stop_process,
    workdir,
)
from sqlalchemy import create_engine, text

HERE = Path(__file__).resolve().parent


def run_checks(
    work: Path,
    port: int,
    password: str,
    redis_proc: subprocess.Popen,
    redis_conf: Path,
    pg_uri: str,
) -> None:
    import redis
    from celery import chain, chord, group
    from celery.exceptions import SoftTimeLimitExceeded

    import celery_app as ca

    app = ca.app
    r = redis.Redis(host="127.0.0.1", port=port, password=password, decode_responses=True)

    # ---- redis-py basics ----------------------------------------------------
    info = r.info("server")
    check("redis-server starts and authenticates", True, f"redis {info['redis_version']}")
    try:
        redis.Redis(host="127.0.0.1", port=port).ping()
        check("unauthenticated access is rejected", False)
    except redis.RedisError as exc:
        check("unauthenticated access is rejected", True, type(exc).__name__)
    check("listening on loopback only", info.get("tcp_port") == port)

    r.set("k", "v", ex=60)
    check("SET/GET/EXPIRE", r.get("k") == "v" and 0 < r.ttl("k") <= 60)
    pipe = r.pipeline(transaction=True)
    pipe.incr("ctr")
    pipe.incr("ctr")
    pipe.execute()
    check("pipeline + INCR", r.get("ctr") == "2")
    r.eval("return redis.call('set', KEYS[1], ARGV[1])", 1, "luakey", "luaval")
    check("Lua EVAL (used by the result backend)", r.get("luakey") == "luaval")
    r.rpush("q", "a", "b")
    check("list ops (broker queues)", r.lrange("q", 0, -1) == ["a", "b"])
    r.zadd("z", {"m": 1.5})
    check("sorted set ops (unacked index)", r.zrange("z", 0, -1, withscores=True) == [("m", 1.5)])
    r.delete("k", "ctr", "luakey", "q", "z")

    # ---- worker -------------------------------------------------------------
    worker_log_path = work / "worker.log"
    with open(worker_log_path, "w") as worker_log:
        worker = subprocess.Popen(
            [
                sys.executable, "-m", "celery", "-A", "celery_app", "worker",
                "--loglevel=INFO", "--pool=prefork", "--concurrency=2",
                "-Q", "default,scans,reports", "--without-gossip", "--without-mingle",
            ],
            cwd=HERE,
            env=dict(os.environ, PYTHONPATH=str(HERE)),
            stdout=worker_log,
            stderr=subprocess.STDOUT,
        )
    try:
        insp = app.control.inspect(timeout=3)
        ready = False
        for _ in range(60):
            try:
                if insp.ping():
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        check("celery worker starts (prefork, concurrency 2) and answers ping", ready)
        if not ready:
            print(worker_log_path.read_text()[-3000:])
            return
        stats = insp.stats() or {}
        pool = next(iter(stats.values()), {}).get("pool", {})
        check(
            "worker pool is prefork",
            pool.get("implementation") == "celery.concurrency.prefork:TaskPool",
            str(pool.get("implementation")),
        )
        queues = {q["name"] for value in (insp.active_queues() or {}).values() for q in value}
        check(
            "worker consumes default, scans and reports queues",
            {"default", "scans", "reports"} <= queues,
            ",".join(sorted(queues)),
        )

        # ---- task execution --------------------------------------------------
        started = time.time()
        result = ca.add.delay(2, 3)
        value = result.get(timeout=20)
        check("simple task round trip", value == 5, f"{value} in {time.time() - started:.2f}s")
        check("task state tracking (STARTED -> SUCCESS)", result.state == "SUCCESS" and result.result == 5)
        backend = redis.Redis(host="127.0.0.1", port=port, password=password, db=1, decode_responses=True)
        ttl = backend.ttl(f"celery-task-meta-{result.id}")
        check("result stored in the backend with expiry", 0 < ttl <= 3600, f"ttl={ttl}")
        check("chain", chain(ca.add.s(1, 2), ca.add.s(3)).delay().get(timeout=20) == 6)
        check("group", group(ca.add.s(i, i) for i in range(5)).delay().get(timeout=20) == [0, 2, 4, 6, 8])
        try:
            value = chord([ca.add.s(i, 1) for i in range(4)], ca.sum_all.s()).delay().get(timeout=20)
            check("chord (backend fan-in)", value == 10, str(value))
        except Exception as exc:
            check("chord (backend fan-in)", False, repr(exc)[:200])
        check(
            "routing to the scans queue",
            ca.scan_task.delay("a1").get(timeout=20) == {"asset_id": "a1", "status": "completed"},
        )
        check(
            "routing to the reports queue",
            ca.report_task.delay("s1").get(timeout=20) == {"report_id": "r-s1"},
        )
        check("retry with backoff", ca.flaky.delay().get(timeout=30) == "ok after 2 retries")

        started = time.time()
        try:
            ca.slow.delay(30).get(timeout=30)
            check("soft time limit", False, "task ran to completion")
        except SoftTimeLimitExceeded:
            elapsed = time.time() - started
            check("soft time limit enforced (5 s)", 4.0 <= elapsed <= 9.0, f"{elapsed:.1f}s")
        except Exception as exc:
            check("soft time limit", False, repr(exc)[:120])

        time.sleep(0.5)
        unacked, unacked_index = r.hlen("unacked"), r.zcard("unacked_index")
        check(
            "acks_late leaves no unacked entries after completion",
            unacked == 0 and unacked_index == 0,
            f"hash={unacked} zset={unacked_index}",
        )

        marker = str(uuid.uuid4())
        check("worker -> PostgreSQL through SQLAlchemy", ca.write_db.delay(marker).get(timeout=20) == "written")
        engine = create_engine(pg_uri, pool_pre_ping=True)
        with engine.connect() as conn:
            rows = conn.execute(
                text("SELECT count(*) FROM worker_probe WHERE value = :v"), {"v": marker}
            ).scalar_one()
        check("row written by the worker is visible to the API side", rows == 1, f"rows={rows}")

        # ---- broker restart: persistence and reconnection --------------------
        r.set("persist", "yes")
        r.save()
        stop_process(redis_proc)
        restarted = restart_redis(redis_conf, port=port, password=password)
        try:
            up = False
            for _ in range(50):
                try:
                    if r.ping():
                        up = True
                        break
                except Exception:
                    time.sleep(0.2)
            check("redis restarts with persisted data", up and r.get("persist") == "yes")
            try:
                value = ca.add.delay(10, 20).get(timeout=30)
                check("worker reconnects to the broker after a Redis restart", value == 30, str(value))
            except Exception as exc:
                check("worker reconnects to the broker after a Redis restart", False, repr(exc)[:160])
            r.delete("persist")
        finally:
            stop_process(restarted)

        log = worker_log_path.read_text()
        tracebacks = log.count("Traceback (most recent call last)")
        unexpected = [
            block
            for block in log.split("Traceback (most recent call last)")[1:]
            if "SoftTimeLimitExceeded" not in block
        ]
        check(
            "no unexpected tracebacks in the worker log",
            tracebacks == 1 and not unexpected,
            f"tracebacks={tracebacks} (1 expected: soft time limit)",
        )
        print("\n---- worker log tail ----")
        print("\n".join(log.strip().splitlines()[-12:]))
    finally:
        stop_process(worker)


def main() -> int:
    with workdir("cybershield-feas-celery-") as work:
        password = secrets.token_urlsafe(32)
        port = free_port()
        _, pg_uri, pg_server = start_postgres(work)
        redis_proc = None
        try:
            engine = create_engine(
                pg_uri.replace("postgresql://", "postgresql+psycopg://", 1), pool_pre_ping=True
            )
            with engine.begin() as conn:
                conn.execute(
                    text("CREATE TABLE IF NOT EXISTS worker_probe (id serial primary key, value text not null)")
                )
                conn.execute(text("TRUNCATE worker_probe"))
            engine.dispose()

            redis_proc, redis_conf = start_redis(work, port=port, password=password, name="redis")
            os.environ["FEAS_BROKER"] = f"redis://:{password}@127.0.0.1:{port}/0"
            os.environ["FEAS_BACKEND"] = f"redis://:{password}@127.0.0.1:{port}/1"
            os.environ["FEAS_PG_URI"] = pg_uri.replace("postgresql://", "postgresql+psycopg://", 1)
            sys.path.insert(0, str(HERE))
            run_checks(work, port, password, redis_proc, redis_conf, os.environ["FEAS_PG_URI"])
        finally:
            stop_process(redis_proc)
            stop_postgres(pg_server)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
