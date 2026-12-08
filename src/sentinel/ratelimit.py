"""Deterministic per-key rate limiter (minimum interval between calls)."""

from __future__ import annotations

import random
import time
from collections.abc import Callable


class RateLimiter:
    """Enforce at most one call per ``min_interval`` seconds per key.

    Clock and sleeper are injectable so tests never actually sleep.
    """

    def __init__(
        self,
        min_interval: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        jitter: float = 0.0,
        rng: random.Random | None = None,
    ) -> None:
        if min_interval < 0:
            raise ValueError("min_interval must be >= 0")
        self.min_interval = min_interval
        self._clock = clock
        self._sleeper = sleeper
        self._last: dict[str, float] = {}
        self.jitter = max(0.0, jitter)
        self._rng = rng or random.Random()

    def wait(self, key: str = "default") -> float:
        """Block until allowed for ``key``; return seconds waited."""
        now = self._clock()
        last = self._last.get(key)
        waited = 0.0
        if last is not None:
            interval = self.min_interval + (self._rng.uniform(0, self.jitter) if self.jitter else 0.0)
            remaining = interval - (now - last)
            if remaining > 0:
                self._sleeper(remaining)
                waited = remaining
                now = self._clock()
        self._last[key] = now
        return waited

    def try_acquire(self, key: str = "default") -> bool:
        """Non-blocking variant: True if allowed now (and records the call)."""
        now = self._clock()
        last = self._last.get(key)
        if last is not None and now - last < self.min_interval:
            return False
        self._last[key] = now
        return True


    # Alias used by HTTP clients.
    def acquire(self, key: str = "default") -> float:
        return self.wait(key)
