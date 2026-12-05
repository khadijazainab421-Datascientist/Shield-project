"""Rate limiting: fixed windows, the Redis backend, and failing closed (WP0)."""

from __future__ import annotations

import uuid

import pytest

from app.core.config import Settings
from app.core.errors import RateLimitedError, ServiceUnavailableError
from app.core.rate_limit import (
    MemoryRateLimiter,
    RedisRateLimiter,
    enforce,
    get_rate_limiter,
    reset_rate_limiter,
)
from tests.support.services import Services


def test_memory_limiter_allows_up_to_the_limit_then_blocks() -> None:
    limiter = MemoryRateLimiter()
    assert [limiter.hit("key", 2, 60).allowed for _ in range(3)] == [True, True, False]
    blocked = limiter.hit("key", 2, 60)
    assert blocked.remaining == 0
    assert blocked.retry_after > 0


def test_memory_limiter_uses_one_window_per_key() -> None:
    limiter = MemoryRateLimiter()
    assert limiter.hit("a", 1, 60).allowed is True
    assert limiter.hit("a", 1, 60).allowed is False
    assert limiter.hit("b", 1, 60).allowed is True


def test_memory_limiter_window_resets(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"now": 1000.0}
    monkeypatch.setattr("app.core.rate_limit.time.monotonic", lambda: clock["now"])
    limiter = MemoryRateLimiter()
    assert limiter.hit("key", 1, 10).allowed is True
    assert limiter.hit("key", 1, 10).allowed is False
    clock["now"] += 11
    assert limiter.hit("key", 1, 10).allowed is True


@pytest.mark.integration
def test_redis_limiter_matches_the_memory_limiter(services: Services) -> None:
    limiter = RedisRateLimiter(services.redis_url)
    key = f"test-{uuid.uuid4().hex}"
    assert [limiter.hit(key, 2, 60).allowed for _ in range(3)] == [True, True, False]
    assert limiter.hit(key, 2, 60).retry_after > 0


def test_redis_limiter_fails_closed_when_redis_is_unreachable() -> None:
    limiter = RedisRateLimiter("redis://:secret@127.0.0.1:1/0")  # nothing listens on port 1
    with pytest.raises(ServiceUnavailableError):
        limiter.hit("key", 5, 60)


def test_enforce_raises_a_rate_limited_error_with_retry_after() -> None:
    limiter = MemoryRateLimiter()
    enforce(limiter, bucket="login", identifier="a@example.com", limit=1, window_seconds=60)
    with pytest.raises(RateLimitedError) as info:
        enforce(limiter, bucket="login", identifier="a@example.com", limit=1, window_seconds=60)
    assert info.value.status_code == 429
    assert info.value.retry_after > 0
    assert info.value.details["bucket"] == "login"
    enforce(limiter, bucket="login", identifier="b@example.com", limit=1, window_seconds=60)  # separate counter


@pytest.mark.integration
def test_get_rate_limiter_selects_the_configured_backend(settings: Settings) -> None:
    reset_rate_limiter()
    try:
        assert isinstance(get_rate_limiter(settings), RedisRateLimiter)
        assert isinstance(
            get_rate_limiter(settings.model_copy(update={"RATE_LIMIT_BACKEND": "memory"})), MemoryRateLimiter
        )
    finally:
        reset_rate_limiter()
