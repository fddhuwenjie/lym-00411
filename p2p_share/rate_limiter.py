import time
import asyncio
from typing import Optional


class RateLimiter:

    def __init__(self, rate_bytes_per_sec: Optional[int] = None):
        self.rate = rate_bytes_per_sec
        self._tokens = 0.0
        self._max_tokens = (rate_bytes_per_sec or 1024 * 1024) * 2
        self._last_time = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, nbytes: int) -> None:
        if self.rate is None or self.rate <= 0:
            return

        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_time
            self._last_time = now
            self._tokens = min(self._max_tokens, self._tokens + elapsed * self.rate)

            if self._tokens >= nbytes:
                self._tokens -= nbytes
                return

            needed = nbytes - self._tokens
            wait_time = needed / self.rate
            self._tokens = 0
            await asyncio.sleep(wait_time)

    def set_rate(self, rate_bytes_per_sec: Optional[int]):
        self.rate = rate_bytes_per_sec
        if rate_bytes_per_sec:
            self._max_tokens = rate_bytes_per_sec * 2
