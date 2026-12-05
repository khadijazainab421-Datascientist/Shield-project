# Feasibility spikes

Three self-contained scripts that verify the development-only services the Phase 1
plan depends on. They are **not application code** and are not imported by the
application. Each script creates its own temporary working directory under the
system temp directory, generates its own passwords at run time, and removes
everything when it finishes.

| Script | Verifies |
|---|---|
| `test_postgres.py` | pgserver 0.1.4 (PostgreSQL 16.2) with SQLAlchemy 2 and psycopg 3: the Phase 1 schema patterns, row-level security with a non-superuser role, the authorized audit retention purge (a dedicated role, not a session variable) with a negative test for the application role, the `scan_scope` composite foreign keys, Alembic upgrade/check/downgrade, data surviving a server restart |
| `test_celery.py` | The Redis binary shipped by redislite 6.2.912183 (Redis 6.2.14) as Celery 5.7 broker and result backend with a real prefork worker: chains, groups, chords, queue routing, retries, soft time limit, late acknowledgement, worker-to-PostgreSQL writes, reconnection after a Redis restart |
| `test_redis.py` | Redis password authentication, a least-privilege ACL user (read/write allowed, `CONFIG` and `ACL` denied), and AOF durability across `SIGKILL` |

## Run

```bash
cd tools/feasibility
./run_all.sh                              # creates ./.venv, installs requirements.txt, runs all three
FEAS_VENV=/path/to/venv ./run_all.sh      # use an environment that already has the packages
```

Or run a single script with the environment's interpreter:

```bash
./.venv/bin/python test_redis.py
```

Each script prints one `PASS` or `FAIL` line per check and a summary, and exits
with status `0` only if every check passed. Add `--keep` to keep the temporary
directory for inspection.

The scripts are independent of each other and can be run in any order, one at a
time, as often as needed. No script listens on a fixed port (each picks a free
port), so nothing conflicts with a running development stack.

## Requirements

`requirements.txt` pins the exact versions that were tested. Python 3.11 was used.
No system packages are needed: pgserver ships its own PostgreSQL binaries and
redislite ships its own `redis-server` binary.

## Cleanup and secrets

- Temporary databases, Redis data directories, configuration files and worker
  logs live in a fresh directory under `TMPDIR` and are deleted on exit, including
  on failure.
- Server processes are stopped on exit; `stop_postgres` falls back to `pg_ctl` if
  a server is still running.
- Passwords are generated with `secrets.token_urlsafe` per run and are never
  written to the repository.
- `test_postgres.py` prints the available extensions because pgserver's build has
  only `plpgsql` and `vector`; the schema does not rely on any others.
