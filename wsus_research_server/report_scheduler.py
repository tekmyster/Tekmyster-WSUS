from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .reporting import generate_compliance_export
from .store import Store


class ReportScheduler:
    def __init__(self, store: Store, report_dir: str, poll_seconds: float = 30.0):
        self.store = store
        self.report_dir = report_dir
        self.poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="wsus-report-scheduler",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=max(5.0, self.poll_seconds + 1.0))

    def wake(self) -> None:
        self._wake.set()

    def run_due(self, now: datetime | None = None) -> list[dict[str, Any]]:
        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        results = []
        for schedule in self.store.due_report_schedules(current):
            claimed = self.store.claim_report_schedule(
                int(schedule["id"]), str(schedule["next_run_at"]), current
            )
            if claimed is not None:
                results.append(self.execute(claimed))
        return results

    def execute(self, schedule: dict[str, Any]) -> dict[str, Any]:
        schedule_id = int(schedule["id"])
        formats = [str(item) for item in schedule["formats"]]
        actor = "system:report-scheduler"
        job_id = self.store.create_job(
            "scheduled-report",
            actor,
            len(formats),
            {"schedule_id": schedule_id, "schedule_name": schedule["name"]},
        )
        self.store.attach_report_schedule_job(schedule_id, job_id)
        self.store.update_job(job_id, "running", 0)
        exports: list[dict[str, Any]] = []
        try:
            for index, report_format in enumerate(formats, start=1):
                _, export = generate_compliance_export(
                    self.store,
                    self.report_dir,
                    report_type=str(schedule["report_type"]),
                    report_format=report_format,
                    scope_type=str(schedule["scope_type"]),
                    scope_id=str(schedule["scope_id"]) if schedule.get("scope_id") else None,
                    actor=actor,
                    title=str(schedule["title"]) if schedule.get("title") else None,
                    source="scheduled-report",
                    schedule_id=schedule_id,
                )
                exports.append({"id": export["id"], "format": export["format"]})
                self.store.update_job(job_id, "running", index)
            pruned = self._prune(schedule_id, int(schedule["retention_count"]))
            result = {"schedule_id": schedule_id, "exports": exports, "pruned_export_ids": pruned}
            self.store.update_job(job_id, "completed", len(formats), result=result)
            completed = self.store.finish_report_schedule(schedule_id, "completed")
            self.store.audit(
                "scheduled-report-run",
                "allowed",
                "local-scheduler",
                result,
                actor=actor,
                object_type="report-schedule",
                object_id=str(schedule_id),
                after=completed,
            )
            return {"job_id": job_id, **result, "state": "completed"}
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:2000]}"
            self.store.update_job(job_id, "failed", len(exports), error_text=error)
            failed = self.store.finish_report_schedule(schedule_id, "failed", error)
            self.store.audit(
                "scheduled-report-run",
                "failed",
                "local-scheduler",
                {"job_id": job_id, "error": error},
                actor=actor,
                object_type="report-schedule",
                object_id=str(schedule_id),
                after=failed,
            )
            return {"job_id": job_id, "schedule_id": schedule_id, "state": "failed", "error": error}

    def _prune(self, schedule_id: int, retention_count: int) -> list[int]:
        report_root = Path(self.report_dir).resolve()
        pruned: list[int] = []
        for export in self.store.report_exports_to_prune(schedule_id, retention_count):
            if export.get("file_path"):
                path = Path(str(export["file_path"])).resolve()
                if path.is_relative_to(report_root):
                    path.unlink(missing_ok=True)
            export_id = int(export["id"])
            if self.store.delete_report_export(export_id):
                pruned.append(export_id)
        return pruned

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.run_due()
            self._wake.wait(self.poll_seconds)
            self._wake.clear()
