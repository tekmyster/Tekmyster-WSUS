from __future__ import annotations

import threading

from .services import Services


class DirectorySyncScheduler:
    def __init__(self, services: Services):
        self.services = services
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not self.services.settings.directory_enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="wsus-directory-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        interval = self.services.settings.directory_sync_interval_minutes * 60
        while not self._stop.is_set():
            try:
                result = self.services.sync_directory("system:directory-scheduler")
                self.services.store.audit(
                    "directory-sync",
                    "allowed",
                    "local-scheduler",
                    result,
                    actor="system:directory-scheduler",
                )
            except Exception as exc:
                self.services.store.audit(
                    "directory-sync",
                    "failed",
                    "local-scheduler",
                    {"error_type": type(exc).__name__, "message": str(exc)[:1000]},
                    actor="system:directory-scheduler",
                )
            if self._stop.wait(interval):
                break
