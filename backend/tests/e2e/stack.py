"""The backend of the browser suite: the real API and worker on a disposable database.

    E2E_STATE_DIR=<directory> python -m tests.e2e.stack [--port 8000]

Playwright starts this process (`frontend/playwright.config.ts`). It uses the
services of the test suite: a throwaway PostgreSQL and Redis of its own, or the
empty ones named by `CYBERSHIELD_TEST_ADMIN_URL` and `CYBERSHIELD_TEST_REDIS_URL`.
It never reads a development or production database URL.

The application contains no switch for this. The two ownership probes are
replaced through FastAPI's dependency overrides, and the scan target connection
in the separate `tests.e2e.worker` entry point. Nothing here is imported by the
application, and the production image does not contain `tests/`.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys

from tests.e2e.fakes import PublishedFileFetcher, PublishedTxtResolver, state_dir
from tests.support import services

# One browser run registers more accounts from one address than a person would.
RATE_LIMITS = (
    "LOGIN_RATE_LIMIT_PER_MINUTE",
    "REGISTRATION_RATE_LIMIT_PER_HOUR",
    "PASSWORD_RESET_RATE_LIMIT_PER_HOUR",
    "VERIFICATION_RATE_LIMIT_PER_HOUR",
    "SCAN_RATE_LIMIT_PER_HOUR",
    "AI_RATE_LIMIT_PER_DAY",
)
# What the operator command line needs to work on the same database.
CLI_SETTINGS = ("APP_ENV", "APP_BASE_URL", "DATABASE_URL", "WORKER_DATABASE_URL", "REDIS_URL", "MAIL_TRANSPORT")
CLI_SETTINGS += ("OUTBOX_DIR", "REPORT_STORAGE_DIR", "ARGON2_MEMORY_COST", "ARGON2_TIME_COST", "ARGON2_PARALLELISM")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m tests.e2e.stack")
    parser.add_argument("--port", type=int, default=8000)
    arguments = parser.parse_args()

    state = state_dir()
    for name in ("dns", "files", "outbox"):
        (state / name).mkdir(parents=True, exist_ok=True)
        for old in (state / name).iterdir():
            old.unlink()

    # Playwright stops this process with SIGTERM, and uvicorn raises the signal
    # again once it has shut down. As an exception it still reaches `finally`.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    running = services.start()
    worker: subprocess.Popen[bytes] | None = None
    try:
        os.environ.update(dict.fromkeys(RATE_LIMITS, "1000"))
        os.environ["APP_BASE_URL"] = os.environ.get("E2E_BASE_URL", "http://127.0.0.1:3100")
        # Turns the analyst on. The worker of this suite answers in place of the AI service.
        os.environ["AI_MODEL"] = "e2e-model"
        os.environ["OUTBOX_DIR"] = str(state / "outbox")

        import uvicorn

        from app.core.config import get_settings
        from app.modules.assets.probes import get_file_fetcher, get_txt_resolver

        get_settings.cache_clear()
        environment = state / "environment.json"
        environment.touch(mode=0o600)
        environment.write_text(json.dumps({name: os.environ[name] for name in CLI_SETTINGS}))

        from app.main import create_app

        app = create_app()
        app.dependency_overrides[get_txt_resolver] = PublishedTxtResolver
        app.dependency_overrides[get_file_fetcher] = PublishedFileFetcher

        worker = subprocess.Popen([sys.executable, "-m", "tests.e2e.worker"], cwd=services.BACKEND_ROOT)
        uvicorn.run(app, host="127.0.0.1", port=arguments.port, timeout_keep_alive=65, log_level="warning")
    finally:
        if worker is not None:
            services.stop_process(worker)
        services.stop(running)


if __name__ == "__main__":
    main()
