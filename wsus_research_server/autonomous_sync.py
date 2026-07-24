from __future__ import annotations

import dataclasses
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Callable
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from .config import Settings
from .store import Store
from .synchronization import (
    ReferenceSynchronizationProbe,
    SynchronizationCancelledError,
    SynchronizationError,
    SynchronizationExchange,
    SynchronizationMetadata,
    extract_revision_identities,
    extract_synchronization_metadata,
)


class SynchronizationBusyError(RuntimeError):
    pass


class AutonomousSynchronizationProvider:
    name = "autonomous-microsoft-update"

    def __init__(
        self,
        settings: Settings,
        store: Store,
        *,
        refresh_catalog: Callable[[], None] | None = None,
        probe_factory: Callable[..., ReferenceSynchronizationProbe] = ReferenceSynchronizationProbe,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.settings = settings
        self.store = store
        self._refresh_catalog = refresh_catalog
        self._probe_factory = probe_factory
        self._sleep = sleep
        self._run_lock = Lock()
        self._state_lock = Lock()
        self._wake = Event()
        self._stop = Event()
        self._cancel = Event()
        self._thread: Thread | None = None
        self._pending_job: tuple[int, str] | None = None
        self._active_job_id: int | None = None
        self._cancellation_reason: str | None = None
        self._last_error: str | None = None
        self._last_result: dict[str, object] | None = None
        self._next_run_at: str | None = None

    def set_refresh_catalog(self, callback: Callable[[], None]) -> None:
        self._refresh_catalog = callback

    def start(self) -> None:
        if not self.settings.synchronization_enabled or self._thread is not None:
            return
        recovered_runs = self.store.recover_interrupted_synchronization_runs()
        recovered_jobs = self.store.recover_interrupted_jobs("microsoft-synchronization")
        if recovered_runs or recovered_jobs:
            self.store.audit(
                "synchronization-recovery",
                "completed",
                "local-service",
                {
                    "interrupted_runs_marked_failed": recovered_runs,
                    "interrupted_jobs_marked_failed": recovered_jobs,
                },
                actor="system:synchronization-scheduler",
                actor_roles=("System Operator",),
            )
        self._thread = Thread(
            target=self._scheduler_loop,
            name="wsus-synchronization-scheduler",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._cancel.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=30)
            self._thread = None

    def status(self) -> dict[str, object]:
        with self._state_lock:
            pending_job = self._pending_job[0] if self._pending_job else None
            return {
                "provider": self.name,
                "enabled": self.settings.synchronization_enabled,
                "state": "running"
                if self._run_lock.locked()
                else "scheduled"
                if self.settings.synchronization_enabled
                else "disabled",
                "upstream": self.settings.synchronization_upstream_url,
                "protocol": "MS-WSUSSS",
                "protocol_version": self.settings.synchronization_protocol_version,
                "interval_minutes": self.settings.synchronization_interval_minutes,
                "on_startup": self.settings.synchronization_on_startup,
                "next_run_at": self._next_run_at,
                "pending_job_id": pending_job,
                "active_job_id": self._active_job_id,
                "cancellation_requested": self._cancel.is_set() and self._run_lock.locked(),
                "last_error": self._last_error,
                "last_result": self._last_result,
                "automatic_approval": self.settings.automatic_approval_enabled,
                "automatic_content_download": self.settings.automatic_content_download,
            }

    def trigger(self, actor: str) -> dict[str, object]:
        if not self.settings.synchronization_enabled:
            raise RuntimeError("scheduled synchronization is disabled")
        with self._state_lock:
            if self._pending_job is not None or self._run_lock.locked():
                raise SynchronizationBusyError("a synchronization run is already active or queued")
            job_id = self.store.create_job(
                "microsoft-synchronization",
                actor,
                2,
                {"upstream": self.settings.synchronization_upstream_url, "trigger": "manual"},
            )
            self._pending_job = (job_id, actor)
        self._wake.set()
        return {"job_id": job_id, "state": "queued"}

    def cancel(self, job_id: int, actor: str, reason: str) -> dict[str, object]:
        with self._state_lock:
            if self._pending_job is not None and self._pending_job[0] == job_id:
                self._pending_job = None
                job = self.store.update_job(
                    job_id,
                    "cancelled",
                    0,
                    result={"cancelled_by": actor, "reason": reason, "phase": "queued"},
                )
                return {
                    "job_id": job_id,
                    "state": job["state"],
                    "cancellation_requested": False,
                    "phase": "queued",
                }
            if self._active_job_id != job_id:
                raise LookupError("synchronization job is not active or queued")
            self._cancellation_reason = reason
            self._cancel.set()
            return {
                "job_id": job_id,
                "state": "running",
                "cancellation_requested": True,
                "phase": "active",
            }

    def synchronize(self) -> dict[str, object]:
        return self._run_cycle("system:direct-synchronization")

    def _scheduler_loop(self) -> None:
        if self.settings.synchronization_on_startup and not self._stop.is_set():
            self._execute_scheduled_run(None, "system:startup-synchronization")
        interval = self.settings.synchronization_interval_minutes * 60
        while not self._stop.is_set():
            with self._state_lock:
                self._next_run_at = _future_timestamp(interval)
            manually_woken = self._wake.wait(interval)
            self._wake.clear()
            if self._stop.is_set():
                break
            pending: tuple[int, str] | None = None
            if manually_woken:
                with self._state_lock:
                    pending = self._pending_job
                    self._pending_job = None
                    if pending is not None:
                        self._active_job_id = pending[0]
                if pending is None:
                    continue
            if pending is None:
                self._execute_scheduled_run(None, "system:scheduled-synchronization")
            else:
                self._execute_scheduled_run(*pending)

    def _execute_scheduled_run(self, job_id: int | None, actor: str) -> None:
        with self._state_lock:
            self._active_job_id = job_id
        if job_id is not None:
            self.store.update_job(job_id, "running", 0)
        try:
            result = self._run_cycle(actor)
        except SynchronizationCancelledError as exc:
            reason = self._cancellation_reason or str(exc)
            result = {"cancelled": True, "reason": reason, "job_id": job_id}
            with self._state_lock:
                self._last_error = None
                self._last_result = result
            if job_id is not None:
                self.store.update_job(job_id, "cancelled", 0, result=result)
            self.store.audit(
                "microsoft-synchronization",
                "cancelled",
                "local-service",
                result,
                actor=actor,
                actor_roles=("System Operator",),
            )
            return
        except Exception as exc:
            error_text = f"{type(exc).__name__}: {exc}"
            with self._state_lock:
                self._last_error = error_text
            if job_id is not None:
                self.store.update_job(job_id, "failed", 0, error_text=error_text)
            self.store.audit(
                "microsoft-synchronization",
                "failed",
                "local-service",
                {"error": error_text, "job_id": job_id},
                actor=actor,
                actor_roles=("System Operator",),
            )
            return
        finally:
            with self._state_lock:
                self._active_job_id = None
                self._cancellation_reason = None
                self._cancel.clear()
        with self._state_lock:
            self._last_error = None
            self._last_result = result
        if job_id is not None:
            self.store.update_job(job_id, "completed", 2, result=result)
        self.store.audit(
            "microsoft-synchronization",
            "completed",
            "local-service",
            {"job_id": job_id, **result},
            actor=actor,
            actor_roles=("System Operator",),
        )

    def _run_cycle(self, actor: str) -> dict[str, object]:
        if not self._run_lock.acquire(blocking=False):
            raise SynchronizationBusyError("a synchronization run is already active")
        try:
            if self._cancel.is_set():
                raise SynchronizationCancelledError("synchronization cancellation requested")
            config_result = self._run_phase_with_retry(get_config=True)
            if self._cancel.is_set():
                raise SynchronizationCancelledError("synchronization cancellation requested")
            software_result = self._run_phase_with_retry(get_config=False)
            if self._cancel.is_set():
                raise SynchronizationCancelledError("synchronization cancellation requested")
            relationship_reconciliation = self.store.reconcile_synchronization_relationships(
                cancel_check=self._raise_if_cancelled
            )
            automatic_approval_rules = self.store.reconcile_automatic_approval_rules()
            approvals: dict[str, object] = {"enabled": False}
            if self.settings.automatic_approval_enabled:
                approvals = dict(
                    self.store.reconcile_automatic_approvals(
                        target_group=self.settings.automatic_approval_group,
                        actor="system:automatic-approval-policy",
                    )
                )
            content_job: dict[str, object] | None = None
            if self.settings.automatic_content_download:
                content_job = self.store.create_content_download_job(
                    [],
                    actor="system:automatic-content-policy",
                    source="autonomous-synchronization",
                    content_dir=self.settings.content_dir,
                    allow_network_fetch=True,
                    max_download_bytes=self.settings.automatic_content_max_bytes,
                    proxy_url=self.settings.synchronization_proxy_url,
                    require_platform_signature=self.settings.deployment_mode == "production",
                )
            if self._refresh_catalog is not None:
                self._refresh_catalog()
            return {
                "actor": actor,
                "config": config_result,
                "software": software_result,
                "relationship_reconciliation": relationship_reconciliation,
                "automatic_approval_rules": automatic_approval_rules,
                "approvals": approvals,
                "content_job": content_job,
            }
        finally:
            self._run_lock.release()

    def _run_phase_with_retry(self, *, get_config: bool) -> dict[str, object]:
        delays = (0.0, 5.0, 30.0)
        last_error: Exception | None = None
        for attempt, delay in enumerate(delays, start=1):
            if delay:
                self._sleep(delay)
            try:
                result = self._run_phase(get_config=get_config)
                result["attempt"] = attempt
                return result
            except SynchronizationCancelledError:
                raise
            except (OSError, SynchronizationError, ValueError) as exc:
                last_error = exc
        assert last_error is not None
        raise last_error

    def _raise_if_cancelled(self) -> None:
        if self._cancel.is_set():
            raise SynchronizationCancelledError("synchronization cancellation requested")

    def _run_phase(self, *, get_config: bool) -> dict[str, object]:
        settings = self.settings
        phase = "configuration" if get_config else "software"
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        evidence_dir = Path(settings.synchronization_evidence_dir) / f"{timestamp}-{phase}"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        run_id = self.store.begin_synchronization_run(
            provider=self.name,
            upstream=settings.synchronization_upstream_url,
            account_name=settings.synchronization_account_name,
            protocol_version=settings.synchronization_protocol_version,
            phase=phase,
            evidence_path=str(evidence_dir.resolve()),
            source="microsoft-update",
        )
        revision_anchor = self.store.get_synchronization_resume_anchor(
            settings.synchronization_upstream_url, phase
        )
        known_identities = self.store.synchronization_identities()
        summaries: list[dict[str, object]] = []
        exchange_count = 0
        revision_count = 0
        metadata_count = 0
        projected_count = 0
        config_anchor: str | None = None
        sync_anchor: str | None = None
        listed_identities: frozenset[tuple[str, int]] = frozenset()
        reused_metadata_count = 0
        projection_buffer: list[dict[str, object]] = []

        def project_buffer() -> None:
            nonlocal projected_count
            if not projection_buffer:
                return
            projected_count += self.store.project_synchronization_records(
                projection_buffer,
                source="microsoft-update",
                evidence_path=str(evidence_dir.resolve()),
            )
            projection_buffer.clear()

        def retain(exchange: SynchronizationExchange) -> None:
            nonlocal exchange_count, revision_count, metadata_count
            nonlocal config_anchor, sync_anchor, listed_identities
            exchange_count += 1
            summary = exchange.summary()
            details = _response_details(exchange.response_body)
            summary["response_details"] = details
            summaries.append(summary)
            if exchange.operation == "GetConfigData":
                config_anchor = _optional_text(exchange.response_body, "NewConfigAnchor")
            elif exchange.operation == "GetRevisionIdList":
                sync_anchor = _optional_text(exchange.response_body, "Anchor")
                revision_count = int(details["revision_count"])
                listed_identities = extract_revision_identities(exchange.response_body)
            elif exchange.operation == "GetUpdateData":
                batch = [
                    _metadata_dict(item)
                    for item in extract_synchronization_metadata(exchange.response_body)
                ]
                self.store.append_synchronization_batch(
                    run_id=run_id,
                    source="microsoft-update",
                    evidence_path=str(evidence_dir.resolve()),
                    records=batch,
                    project=False,
                )
                metadata_count += len(batch)
                projection_buffer.extend(batch)
                if len(projection_buffer) >= 500:
                    project_buffer()
            if exchange.operation != "GetUpdateData":
                stem = f"{exchange_count:04d}-{exchange.operation}"
                (evidence_dir / f"{stem}-request.xml").write_bytes(exchange.request_body)
                (evidence_dir / f"{stem}-response.xml").write_bytes(exchange.response_body)

        try:
            endpoint = urlsplit(settings.synchronization_upstream_url)
            if not endpoint.hostname:
                raise SynchronizationError("synchronization upstream URL has no host")
            port = endpoint.port or (443 if endpoint.scheme == "https" else 80)
            probe = self._probe_factory(
                base_url=settings.synchronization_upstream_url,
                account_name=settings.synchronization_account_name,
                account_guid=settings.synchronization_account_guid,
                allowed_hosts=frozenset({endpoint.hostname}),
                allowed_ports=frozenset({port}),
                protocol_version=settings.synchronization_protocol_version,
                timeout_seconds=settings.synchronization_timeout_seconds,
                proxy_url=settings.synchronization_proxy_url,
                exchange_sink=retain,
                retain_update_data_exchanges=False,
                cancel_check=self._cancel.is_set,
            )
            filters = self.store.get_synchronization_filter() if not get_config else {}
            probe.probe(
                include_revision_ids=True,
                get_config=get_config,
                category_ids=tuple(filters.get("category_ids", ())),
                classification_ids=tuple(filters.get("classification_ids", ())),
                language_lcids=tuple(filters.get("language_lcids", ())),
                fetch_all_update_data=True,
                max_total_revisions=settings.synchronization_max_revisions,
                revision_anchor=str(revision_anchor) if revision_anchor else None,
                skip_update_identities=known_identities,
            )
            project_buffer()
            reused_metadata_count = len(listed_identities & known_identities)
            self.store.record_synchronization_reuse(run_id, reused_metadata_count)
            metadata_count += reused_metadata_count
            document = {
                "schema_version": "wsus-autonomous-synchronization-v1",
                "run_id": run_id,
                "phase": phase,
                "upstream": settings.synchronization_upstream_url,
                "previous_anchor": revision_anchor,
                "config_anchor": config_anchor,
                "sync_anchor": sync_anchor,
                "exchange_count": exchange_count,
                "revision_count": revision_count,
                "metadata_count": metadata_count,
                "fetched_metadata_count": metadata_count - reused_metadata_count,
                "reused_metadata_count": reused_metadata_count,
                "projected_count": projected_count,
                "exchanges": summaries,
            }
            summary_bytes = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
            (evidence_dir / "summary.json").write_bytes(summary_bytes)
            result = self.store.finish_synchronization_run(
                run_id=run_id,
                upstream=settings.synchronization_upstream_url,
                protocol_version=settings.synchronization_protocol_version,
                config_anchor=config_anchor if get_config else None,
                sync_anchor=sync_anchor if not get_config else None,
                deployment_anchor=None,
                exchange_count=exchange_count,
                revision_count=revision_count,
                summary_sha256=hashlib.sha256(summary_bytes).hexdigest(),
            )
            return {
                "run_id": run_id,
                "phase": phase,
                "revision_count": revision_count,
                "metadata_count": metadata_count,
                "fetched_metadata_count": metadata_count - reused_metadata_count,
                "reused_metadata_count": reused_metadata_count,
                "projected_count": projected_count,
                "state": result["state"],
            }
        except SynchronizationCancelledError as exc:
            self.store.cancel_synchronization_run(run_id, str(exc))
            raise
        except Exception as exc:
            self.store.fail_synchronization_run(run_id, f"{type(exc).__name__}: {exc}")
            raise


def _metadata_dict(record: SynchronizationMetadata) -> dict[str, object]:
    result = dataclasses.asdict(record)
    result["evidence_state"] = "microsoft-update-observed"
    return result


def _response_details(payload: bytes) -> dict[str, int]:
    root = ET.fromstring(payload)
    return {
        "revision_count": sum(
            1 for element in root.iter() if _local_name(element.tag) == "UpdateIdentity"
        ),
        "update_data_count": sum(
            1 for element in root.iter() if _local_name(element.tag) == "ServerSyncUpdateData"
        ),
        "response_bytes": len(payload),
    }


def _optional_text(payload: bytes, name: str) -> str | None:
    root = ET.fromstring(payload)
    for element in root.iter():
        if _local_name(element.tag) == name and element.text:
            return element.text.strip()
    return None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _future_timestamp(seconds: int) -> str:
    moment = datetime.fromtimestamp(time.time() + seconds, tz=timezone.utc)
    return moment.isoformat().replace("+00:00", "Z")
