from __future__ import annotations

import json
from dataclasses import replace

import pytest

from tests.test_server import ServerHarness
from wsus_research_server.autonomous_sync import AutonomousSynchronizationProvider
from wsus_research_server.synchronization import (
    ReferenceSynchronizationProbe,
    SynchronizationCancelledError,
)


def test_probe_refuses_network_work_after_cancellation() -> None:
    probe = ReferenceSynchronizationProbe(
        base_url="https://sws.update.microsoft.com",
        account_name="wsus-research.example.test",
        account_guid="11111111-2222-3333-4444-555555555555",
        allowed_hosts=frozenset({"sws.update.microsoft.com"}),
        allowed_ports=frozenset({443}),
        cancel_check=lambda: True,
    )
    with pytest.raises(SynchronizationCancelledError):
        probe.probe(include_revision_ids=True)


def test_admin_api_cancels_queued_synchronization_with_named_audit() -> None:
    harness = ServerHarness(fixture=True)
    try:
        provider = AutonomousSynchronizationProvider(
            replace(harness.services.settings, synchronization_enabled=True),
            harness.services.store,
        )
        harness.services.synchronization = provider
        status, _, body = harness.request("POST", "/api/v1/synchronization/run", body=b"{}")
        assert status == 202
        job_id = json.loads(body)["job_id"]
        status, _, body = harness.request(
            "POST",
            f"/api/v1/synchronization/jobs/{job_id}/cancel",
            body=json.dumps({"reason": "maintenance window ended"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert status == 200
        result = json.loads(body)
        assert result["state"] == "cancelled"
        assert harness.services.store.get_job(job_id)["state"] == "cancelled"
        audit = harness.services.store.list_rows("audit_events", 100)
        event = next(item for item in audit if item["action"] == "synchronization-cancel-request")
        assert event["actor"] == "lab:bootstrap-administrator"
        assert event["justification"] == "maintenance window ended"

        status, _, _ = harness.request(
            "POST",
            f"/api/v1/synchronization/jobs/{job_id}/cancel",
            body=json.dumps({"reason": "duplicate request"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert status == 409
    finally:
        harness.close()


def test_synchronization_restart_recovery_marks_only_its_interrupted_jobs_failed() -> None:
    harness = ServerHarness()
    try:
        running = harness.services.store.create_job("microsoft-synchronization", "pytest", 2, {})
        harness.services.store.update_job(running, "running", 0)
        queued = harness.services.store.create_job("microsoft-synchronization", "pytest", 2, {})
        unrelated = harness.services.store.create_job("report-export", "pytest", 1, {})
        harness.services.store.update_job(unrelated, "running", 0)

        recovered = harness.services.store.recover_interrupted_jobs("microsoft-synchronization")

        assert recovered == 2
        for job_id in (running, queued):
            job = harness.services.store.get_job(job_id)
            assert job is not None and job["state"] == "failed"
            assert job["error_text"] == ("service restarted while job was queued or running")
        other = harness.services.store.get_job(unrelated)
        assert other is not None and other["state"] == "running"
    finally:
        harness.close()
