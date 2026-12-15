"""A small in-memory limiter for FAILED logins.

It lives in one server process, so it protects a single instance (which is what a free Render service is). With
several instances each would keep its own count; use a shared store (for example Redis) if you scale out.
"""
import threading
import time
from collections import deque

MAX_KEYS = 10_000  # bound on memory: old keys are dropped first


class FailureLimiter:
    def __init__(self, max_failures: int, window_seconds: float, clock=time.monotonic) -> None:
        self.max_failures = max_failures
        self.window = window_seconds
        self.clock = clock
        self._events: dict[str, deque] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque:
        events = self._events.setdefault(key, deque())
        while events and now - events[0] >= self.window:
            events.popleft()
        return events

    def retry_after(self, key: str) -> int:
        """Seconds to wait before another attempt is allowed; 0 if allowed now."""
        with self._lock:
            now = self.clock()
            events = self._prune(key, now)
            if len(events) < self.max_failures:
                if not events:
                    self._events.pop(key, None)
                return 0
            return max(1, int(self.window - (now - events[0])) + 1)

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self.clock()
            if len(self._events) >= MAX_KEYS and key not in self._events:
                self._events.pop(next(iter(self._events)))
            self._prune(key, now).append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._events.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
