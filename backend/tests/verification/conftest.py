"""The ownership verification tests.

The client, the in-memory probes, and the rate limiter fixtures are shared
with the other API tests (`tests/conftest.py`).
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration
