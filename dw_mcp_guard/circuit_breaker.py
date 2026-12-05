"""Thread-safe server-side circuit breaker to prevent LLM retry loops."""

from __future__ import annotations

import threading
import time


class CircuitBreaker:
    """Blocks repeated consecutive failures on the same (client, tool, target) key."""

    def __init__(self, *, window_s: float = 120.0, limit: int = 2) -> None:
        self.window_s = window_s
        self.limit = limit
        self._lock = threading.Lock()
        self._failures: dict[tuple[str, str, str], list[float]] = {}
        self._last_sweep = time.monotonic()

    def _sweep_unlocked(self, now: float) -> None:
        """Evict keys whose failures all left the window (bounded memory)."""
        if now - self._last_sweep < self.window_s:
            return
        self._last_sweep = now
        for key in [k for k, ts in self._failures.items() if not ts or now - ts[-1] > self.window_s]:
            del self._failures[key]

    def tracked_keys(self) -> int:
        with self._lock:
            return len(self._failures)

    def is_open(self, client_id: str, tool_name: str, target_key: str) -> bool:
        key = (client_id, tool_name, target_key)
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._failures.get(key, []) if now - t <= self.window_s]
            if recent:
                self._failures[key] = recent
            else:
                self._failures.pop(key, None)
            return len(recent) >= self.limit

    def record_failure(self, client_id: str, tool_name: str, target_key: str) -> None:
        key = (client_id, tool_name, target_key)
        now = time.monotonic()
        with self._lock:
            self._sweep_unlocked(now)
            recent = [t for t in self._failures.get(key, []) if now - t <= self.window_s]
            recent.append(now)
            self._failures[key] = recent

    def record_success(self, client_id: str, tool_name: str, target_key: str) -> None:
        key = (client_id, tool_name, target_key)
        with self._lock:
            self._failures.pop(key, None)
