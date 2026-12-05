"""The authentication API tests.

The client, mailer, and rate limiter fixtures are shared with the other API
tests (`tests/conftest.py`).
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration
