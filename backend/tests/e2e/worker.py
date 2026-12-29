"""The real Celery worker, assessing local fixture sites instead of the internet.

    python -m tests.e2e.worker

Only `default_dependencies` is replaced: names resolve to the loopback address
and connections go to the fixture servers of this process. The task, the claim,
the checks, the database role, and the report generation are the application's.
"""

from __future__ import annotations

from tests.e2e.fakes import HARDENED_HOST, WEAK_HOST
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import secure_headers
from tests.support.worker import WEAK_PAGE, ScanFixture, worker_tasks


def main() -> None:
    def start_server(**options: object) -> FixtureServer:
        return FixtureServer(**options).start()  # type: ignore[arg-type]

    sites = ScanFixture(start_server, hosts=(WEAK_HOST, HARDENED_HOST))
    # The second site answers with every header that the rules ask for.
    sites.tls.route("/", Reply.html(WEAK_PAGE, **secure_headers()), host=HARDENED_HOST)

    tasks = worker_tasks()
    tasks.default_dependencies = lambda _settings: sites.dependencies()

    from app.worker.celery_app import celery_app

    celery_app.worker_main(
        ["worker", "-Q", "scans,maintenance,reports", "--concurrency", "2", "--loglevel", "WARNING", "--without-mingle"]
    )


if __name__ == "__main__":
    main()
