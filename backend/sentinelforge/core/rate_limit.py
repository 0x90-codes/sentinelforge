"""Per-host token bucket used to keep outbound scanning gentle."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field


@dataclass
class _Bucket:
    tokens: float
    updated: float = field(default_factory=time.monotonic)


class TokenBucketLimiter:
    """Async token bucket, one bucket per key (host:port).

    Rate is expressed in requests per second with a burst equal to ``max(1, rate)``.
    Waiting is bounded by the bucket mechanism itself; callers still apply their own
    request timeout.
    """

    def __init__(self, rate_per_second: float, burst: int | None = None) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be positive")
        self._rate = rate_per_second
        self._burst = float(burst if burst is not None else max(1, int(rate_per_second)))
        self._buckets: dict[str, _Bucket] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, key: str) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                bucket = self._buckets.get(key)
                if bucket is None:
                    bucket = _Bucket(tokens=self._burst)
                    self._buckets[key] = bucket
                elapsed = now - bucket.updated
                bucket.tokens = min(self._burst, bucket.tokens + elapsed * self._rate)
                bucket.updated = now
                if bucket.tokens >= 1.0:
                    bucket.tokens -= 1.0
                    return
                deficit = (1.0 - bucket.tokens) / self._rate
            await asyncio.sleep(min(deficit, 5.0))
