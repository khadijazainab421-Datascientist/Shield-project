"""Rate limiting.

Fixed-window counters. Production uses Redis (one Lua round trip per check);
tests and lightweight development use an in-memory limiter with the same
behaviour. When Redis is unavailable the limiter fails closed with 503 rather
than silently allowing unlimited attempts.
"""

from __future__ import annotations

import contextlib
import threading
import time
from dataclasses import dataclass
from typing import Protocol

import redis

from app.core.config import Settings
from app.core.errors import RateLimitedError, ServiceUnavailableError

_LUA_SCRIPT = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"""


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after: int


class RateLimiter(Protocol):
    def hit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult: ...


class RedisRateLimiter:
    def __init__(self, url: str) -> None:
        self._client = redis.Redis.from_url(url)
        self._script = self._client.register_script(_LUA_SCRIPT)

    def hit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        try:
            current, ttl = self._script(keys=[f"rl:{key}"], args=[window_seconds])
        except redis.RedisError as exc:
            raise ServiceUnavailableError(
                "Rate limiting is temporarily unavailable. Please try again shortly."
            ) from exc
        return _result(int(current), int(ttl), limit, window_seconds)

    def reset(self) -> None:
        with contextlib.suppress(redis.RedisError):  # pragma: no cover - best effort
            self._client.flushdb()


class MemoryRateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, float]] = {}

    def hit(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        now = time.monotonic()
        with self._lock:
            count, ends_at = self._windows.get(key, (0, now + window_seconds))
            if ends_at <= now:
                count, ends_at = 0, now + window_seconds
            count += 1
            self._windows[key] = (count, ends_at)
        ttl = max(1, int(ends_at - now))
        return _result(count, ttl, limit, window_seconds)

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()


def _result(current: int, ttl: int, limit: int, window_seconds: int) -> RateLimitResult:
    allowed = current <= limit
    remaining = max(0, limit - current)
    retry_after = 0 if allowed else (ttl if ttl > 0 else window_seconds)
    return RateLimitResult(allowed=allowed, remaining=remaining, retry_after=retry_after)


_limiter: RateLimiter | None = None
_limiter_key: tuple[str, str] | None = None


def get_rate_limiter(settings: Settings) -> RateLimiter:
    global _limiter, _limiter_key
    key = (settings.RATE_LIMIT_BACKEND, settings.REDIS_URL)
    if _limiter is None or _limiter_key != key:
        if settings.RATE_LIMIT_BACKEND == "redis":
            if not settings.REDIS_URL:
                raise ServiceUnavailableError("REDIS_URL is required for rate limiting.")
            _limiter = RedisRateLimiter(settings.REDIS_URL)
        else:
            _limiter = MemoryRateLimiter()
        _limiter_key = key
    return _limiter


def reset_rate_limiter() -> None:
    """Forget the cached limiter (used by tests)."""
    global _limiter, _limiter_key
    _limiter = None
    _limiter_key = None


def enforce(limiter: RateLimiter, *, bucket: str, identifier: str, limit: int, window_seconds: int) -> None:
    """Count one attempt and raise RateLimitedError when the limit is exceeded."""
    result = limiter.hit(f"{bucket}:{identifier}", limit, window_seconds)
    if not result.allowed:
        raise RateLimitedError(
            "Too many requests. Please wait before trying again.",
            retry_after=result.retry_after,
            details={"bucket": bucket, "limit": limit, "window_seconds": window_seconds},
        )
