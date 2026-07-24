from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from tests.test_server import ServerHarness
from wsus_research_server.auth import ROLE_PERMISSIONS
from wsus_research_server.report_scheduler import ReportScheduler


def _request(
    harness: ServerHarness, method: str, path: str, payload: dict | None = None
) -> tuple[int, dict[str, str], bytes]:
    return harness.request(
        method,
        path,
        body=json.dumps(payload).encode("utf-8") if payload is not None else None,
        headers={"Content-Type": "application/json"} if payload is not None else None,
    )


def _schedule_payload(name: str, next_run_at: datetime) -> dict:
    return {
        "name": name,
        "enabled": True,
        "report_type": "compliance_summary",
        "formats": ["json", "csv"],
        "scope_type": "global",
        "interval_minutes": 60,
        "next_run_at": next_run_at.isoformat(),
        "retention_count": 1,
        "title": "Scheduled Compliance Evidence",
    }


def test_report_schedule_run_now_creates_jobs_exports_and_audit() -> None:
    harness = ServerHarness(fixture=True)
    try:
        now = datetime.now(timezone.utc)
        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/reports/schedules",
            _schedule_payload("Daily compliance", now + timedelta(days=1)),
        )
        assert status == 201
        schedule = json.loads(body)
        assert schedule["created_by"] == "lab:bootstrap-administrator"
        assert schedule["formats"] == ["json", "csv"]

        status, _, body = _request(
            harness, "POST", f"/api/v1/reports/schedules/{schedule['id']}/run"
        )
        assert status == 201
        result = json.loads(body)
        assert result["state"] == "completed"
        assert len(result["exports"]) == 2
        assert len(result["pruned_export_ids"]) == 1

        status, _, body = _request(
            harness,
            "GET",
            f"/api/v1/reports/exports?schedule_id={schedule['id']}",
        )
        assert status == 200
        exports = json.loads(body)
        assert exports["total"] == 1
        assert exports["items"][0]["schedule_id"] == schedule["id"]
        assert "file_path" not in exports["items"][0]

        status, _, body = _request(harness, "GET", f"/api/v1/jobs/{result['job_id']}")
        assert status == 200
        assert json.loads(body)["state"] == "completed"
        audit = harness.services.store.list_rows("audit_events", 100)
        actions = {item["action"] for item in audit}
        assert {
            "report-schedule-create",
            "report-schedule-run-request",
            "scheduled-report-run",
        } <= actions
    finally:
        harness.close()


def test_due_schedule_is_claimed_once_and_trends_preserve_deltas() -> None:
    harness = ServerHarness(fixture=True)
    try:
        now = datetime.now(timezone.utc)
        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/reports/schedules",
            {
                **_schedule_payload("Hourly evidence", now - timedelta(minutes=1)),
                "formats": ["json"],
                "retention_count": 5,
            },
        )
        assert status == 201
        schedule = json.loads(body)
        scheduler = ReportScheduler(harness.services.store, str(harness.reports), poll_seconds=0.01)
        first = scheduler.run_due(now)
        second = scheduler.run_due(now)
        assert len(first) == 1
        assert first[0]["state"] == "completed"
        assert second == []

        harness.services.store.create_compliance_snapshot("global", None, "pytest", "trend-test")
        host_id = harness.services.store.import_host_evidence(
            display_name="TREND-HOST",
            reported_hostname="TREND-HOST",
            fqdn="trend-host.example.test",
            wsus_client_id="eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
            ip_address="10.99.5.10",
            os_name="Windows Server 2022",
            os_build="20348",
            architecture="x64",
            agent_version="10.0.20348.1",
            observed_user_agent="Windows-Update-Agent/10.0.20348.1",
            last_scan_at="2026-07-17T00:00:00Z",
            scan_status="completed",
            reboot_required=False,
            source="trend-test",
            evidence_state="synthetic-contract-fixture",
        )
        update = harness.services.store.query_management_updates(1, 1, "", "id", "asc", {})[
            "items"
        ][0]
        harness.services.store.record_host_update_state(
            host_id,
            update["id"],
            "needed",
            "client-report",
            "client-observed",
            "capture:trend",
            "2026-07-17T00:01:00Z",
            "pytest",
        )
        harness.services.store.create_compliance_snapshot("global", None, "pytest", "trend-test")
        status, _, body = _request(
            harness, "GET", "/api/v1/compliance/trends?scope_type=global&limit=10"
        )
        assert status == 200
        trends = json.loads(body)
        assert trends["point_count"] >= 3
        assert trends["points"][-1]["states"]["needed"] == 1
        assert trends["points"][-1]["state_deltas"]["needed"] == 1

        current = harness.services.store.get_report_schedule(int(schedule["id"]))
        assert current is not None
        assert current["last_state"] == "completed"
        assert datetime.fromisoformat(current["next_run_at"].replace("Z", "+00:00")) > now
    finally:
        harness.close()


def test_report_schedule_update_validation_and_delete() -> None:
    harness = ServerHarness(fixture=True)
    try:
        now = datetime.now(timezone.utc)
        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/reports/schedules",
            _schedule_payload("Disposable schedule", now + timedelta(hours=1)),
        )
        assert status == 201
        schedule = json.loads(body)
        invalid, _, _ = _request(
            harness,
            "PUT",
            f"/api/v1/reports/schedules/{schedule['id']}",
            {"scope_type": "host"},
        )
        assert invalid == 422
        status, _, body = _request(
            harness,
            "PUT",
            f"/api/v1/reports/schedules/{schedule['id']}",
            {"enabled": False, "title": "Paused evidence"},
        )
        assert status == 200
        assert json.loads(body)["enabled"] is False
        status, _, _ = _request(harness, "DELETE", f"/api/v1/reports/schedules/{schedule['id']}")
        assert status == 204
        status, _, _ = _request(harness, "GET", f"/api/v1/reports/schedules/{schedule['id']}")
        assert status == 404
    finally:
        harness.close()


def test_report_schedule_openapi_and_role_boundaries() -> None:
    harness = ServerHarness(fixture=True)
    try:
        status, _, body = _request(harness, "GET", "/api/openapi.json")
        assert status == 200
        paths = json.loads(body)["paths"]
        assert "/api/v1/reports/schedules" in paths
        assert "/api/v1/compliance/trends" in paths
        assert "reports:manage" in ROLE_PERMISSIONS["Patch Administrator"]
        assert "reports:manage" in ROLE_PERMISSIONS["System Operator"]
        assert "reports:manage" not in ROLE_PERMISSIONS["Compliance Viewer"]
        assert "reports:manage" not in ROLE_PERMISSIONS["Helpdesk Operator"]
    finally:
        harness.close()
