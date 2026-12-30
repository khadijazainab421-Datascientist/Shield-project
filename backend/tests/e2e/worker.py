"""The real Celery worker, assessing local fixture sites instead of the internet.

    python -m tests.e2e.worker

Two functions are replaced. `default_dependencies`: names resolve to the loopback
address and connections go to the fixture servers of this process. `ask`: the
analysis is answered here, so nothing is sent to the AI service. The task, the claim,
the checks, the database role, and the report generation are the application's.
"""

from __future__ import annotations

from collections.abc import Sequence

from app.core.config import Settings
from app.modules.ai.provider import Advice, Answer, FindingAdvice, FindingInput
from tests.e2e.fakes import HARDENED_HOST, WEAK_HOST
from tests.support.fixture_server import FixtureServer, Reply
from tests.support.scanner import secure_headers
from tests.support.worker import WEAK_PAGE, ScanFixture, worker_tasks


def answer(findings: Sequence[FindingInput], _settings: Settings) -> Answer:
    items = [
        FindingAdvice(
            ref=finding.ref,
            explanation=f"The site was checked and this was observed: {finding.title}.",
            impact="Visitors are less protected than they could be.",
            steps=["Open the settings of your hosting service.", finding.remediation],
        )
        for finding in findings
    ]
    summary = "The site works, but some protections are missing. Start with the first finding below."
    return Answer(Advice(summary=summary, findings=items), "e2e-model", 1, 1)


def main() -> None:
    def start_server(**options: object) -> FixtureServer:
        return FixtureServer(**options).start()  # type: ignore[arg-type]

    sites = ScanFixture(start_server, hosts=(WEAK_HOST, HARDENED_HOST))
    # The second site answers with every header that the rules ask for.
    sites.tls.route("/", Reply.html(WEAK_PAGE, **secure_headers()), host=HARDENED_HOST)

    tasks = worker_tasks()
    tasks.default_dependencies = lambda _settings: sites.dependencies()

    from app.worker import ai_tasks
    from app.worker.celery_app import celery_app

    ai_tasks.ask = answer

    celery_app.worker_main(
        [
            "worker",
            "-Q",
            "scans,maintenance,reports,ai",
            "--concurrency",
            "2",
            "--loglevel",
            "WARNING",
            "--without-mingle",
        ]
    )


if __name__ == "__main__":
    main()
