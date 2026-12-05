"""Fixtures for the worker tests: a fixture-backed target.

`app.worker` is imported by the `tasks` fixture of the shared `conftest`, not
by the test module, because importing it builds the Celery application from the
settings that the test services export when the session starts.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from tests.support.fixture_server import FixtureServer
from tests.support.worker import ScanFixture


@pytest.fixture()
def target(start_server: Callable[..., FixtureServer]) -> ScanFixture:
    """One hostname behind the local fixture servers, with no security headers."""
    return ScanFixture(start_server)
