from __future__ import annotations

import time
from dataclasses import dataclass
from threading import Lock


@dataclass
class _Window:
    started_at: float
    count: int


class FixedWindowRateLimiter:
    def __init__(self, requests_per_minute: int):
        if requests_per_minute < 1:
            raise ValueError("requests_per_minute must be positive")
        self.requests_per_minute = requests_per_minute
        self._lock = Lock()
        self._windows: dict[str, _Window] = {}

    def allow(self, key: str, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        with self._lock:
            window = self._windows.get(key)
            if window is None or current - window.started_at >= 60:
                self._windows[key] = _Window(started_at=current, count=1)
                self._prune(current)
                return True
            if window.count >= self.requests_per_minute:
                return False
            window.count += 1
            return True

    def _prune(self, now: float) -> None:
        if len(self._windows) < 1024:
            return
        expired = [key for key, window in self._windows.items() if now - window.started_at >= 120]
        for key in expired:
            del self._windows[key]
