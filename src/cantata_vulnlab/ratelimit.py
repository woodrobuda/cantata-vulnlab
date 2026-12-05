"""Token buckets (per tool, per target, global, NVD) and a concurrency cap. Clock is injectable."""
from __future__ import annotations

import threading
import time
from typing import Callable


class RateLimited(Exception):
    pass


class TokenBucket:
    def __init__(self, rate_per_s: float, burst: float, clock: Callable[[], float] = time.monotonic):
        if rate_per_s <= 0 or burst <= 0:
            raise ValueError("rate and burst must be positive")
        self.rate, self.burst, self._clock = rate_per_s, burst, clock
        self._tokens, self._last = burst, clock()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
        self._last = now

    def try_take(self, n: float = 1.0) -> bool:
        with self._lock:
            self._refill()
            if self._tokens >= n:
                self._tokens -= n
                return True
            return False

    def refund(self, n: float = 1.0) -> None:
        with self._lock:
            self._tokens = min(self.burst, self._tokens + n)

    def wait_time(self, n: float = 1.0) -> float:
        with self._lock:
            self._refill()
            return max(0.0, (n - self._tokens) / self.rate)


class Limiter:
    """Non-blocking limiter: raises RateLimited rather than sleeping inside a glyph."""

    def __init__(self, global_rate: float = 5.0, global_burst: float = 5.0, tool_rate: float = 2.0, tool_burst: float = 2.0,
                 target_rate: float = 1.0, target_burst: float = 2.0, max_concurrent: int = 2,
                 clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._global = TokenBucket(global_rate, global_burst, clock)
        self._tool_args = (tool_rate, tool_burst)
        self._target_args = (target_rate, target_burst)
        self._tools: dict[str, TokenBucket] = {}
        self._targets: dict[str, TokenBucket] = {}
        self._sem = threading.BoundedSemaphore(max_concurrent)
        self._lock = threading.Lock()

    def _b(self, d: dict, key: str, args) -> TokenBucket:
        with self._lock:
            if key not in d:
                d[key] = TokenBucket(args[0], args[1], self._clock)
            return d[key]

    def acquire(self, tool: str, targets: list[str]) -> None:
        """Take tokens from the global, tool and each target bucket, plus a concurrency slot. All-or-nothing."""
        taken: list[TokenBucket] = []
        buckets = [self._global, self._b(self._tools, tool, self._tool_args),
                   *[self._b(self._targets, t, self._target_args) for t in targets]]
        for b in buckets:
            if not b.try_take():
                for t in taken:
                    t.refund()
                raise RateLimited(f"rate limit exceeded for {tool}")
            taken.append(b)
        if not self._sem.acquire(blocking=False):
            for t in taken:
                t.refund()
            raise RateLimited("concurrency cap reached")

    def release(self) -> None:
        self._sem.release()
