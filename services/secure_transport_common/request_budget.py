"""Bounded per-address request admission without trusting proxy headers."""

from collections import OrderedDict
import math
import time


class TokenBucketLimiter:
    """Bounded token buckets with least-recently-used identity eviction."""

    def __init__(self, maximum, window, *, maximum_identities=4096, clock=time.monotonic):
        if (type(maximum) is not int or not 1 <= maximum <= 10000
                or type(window) not in (int, float) or not math.isfinite(window)
                or not 0 < window <= 3600 or type(maximum_identities) is not int
                or not 1 <= maximum_identities <= 4096):
            raise ValueError("Invalid rate limit")
        self.maximum = maximum
        self.window = window
        self.maximum_identities = maximum_identities
        self.clock = clock
        self._refill_per_second = maximum / window
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def admit(self, identity: str) -> bool:
        now = self._now()
        if now is None:
            return False
        bucket = self._buckets.get(identity)
        if bucket is None:
            if len(self._buckets) >= self.maximum_identities:
                self._buckets.popitem(last=False)
            tokens = float(self.maximum)
        else:
            tokens, updated_at = bucket
            if now < updated_at:
                return False
            tokens = self._refill(tokens, updated_at, now)
        if tokens < 1.0:
            return False
        self._buckets[identity] = (tokens - 1.0, now)
        self._buckets.move_to_end(identity)
        return True

    def retry_after(self, identity: str) -> int:
        """Estimate whole seconds until a denied request can be admitted."""
        now = self._now()
        bucket = self._buckets.get(identity)
        if now is None or bucket is None:
            return 1
        tokens, updated_at = bucket
        if now < updated_at:
            return 1
        tokens = self._refill(tokens, updated_at, now)
        return max(1, math.ceil((1.0 - tokens) / self._refill_per_second))

    def _refill(self, tokens: float, updated_at: float, now: float) -> float:
        return min(float(self.maximum), tokens + (now - updated_at) * self._refill_per_second)

    def _now(self) -> float | None:
        try:
            now = float(self.clock())
        except (TypeError, ValueError, OverflowError):
            return None
        return now if math.isfinite(now) else None


class RequestBudget(TokenBucketLimiter):
    def __init__(self, *, per_minute=120, maximum_identities=4096, clock=time.monotonic):
        super().__init__(per_minute, 60, maximum_identities=maximum_identities, clock=clock)
