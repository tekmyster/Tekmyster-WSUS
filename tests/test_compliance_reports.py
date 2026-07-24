from __future__ import annotations

import json
from pathlib import Path

from tests.test_server import ServerHarness


def _request(
    harness: ServerHarness, method: str, path: str, payload: dict | None = None
) -> tuple[int, dict[str, str], bytes]:
    return harness.request(
        method,
        path,
        body=json.dumps(payload).encode("utf-8") if payload is not None else None,
        headers={"Content-Type": "application/json"} if payload is not None else None,
    )


def test_compliance_snapshots_preserve_unknowns_and_group_scope() -> None:
    harness = ServerHarness(fixture=True)
    try:
        host_ids = [
            harness.services.store.import_host_evidence(
                display_name=name,
                reported_hostname=name,
                fqdn=f"{name.lower()}.example.test",
                wsus_client_id=client_id,
                ip_address=address,
                os_name="Windows Server 2022",
                os_build="20348",
                architecture="x64",
                agent_version="10.0.20348.1",
                observed_user_agent="Windows-Update-Agent/10.0.20348.1",
                last_scan_at="2026-07-16T00:00:00Z",
                scan_status="completed",
                reboot_required=False,
                source="compliance-test",
                evidence_state="synthetic-contract-fixture",
            )
            for name, client_id, address in (
                ("HOST-A", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "10.99.1.10"),
                ("HOST-B", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "10.99.1.11"),
            )
        ]
        updates = harness.services.store.query_management_updates(1, 10, "", "id", "asc", {})[
            "items"
        ]
        assert len(updates) == 2
        update_id = updates[0]["id"]
        harness.services.store.record_host_update_state(
            host_ids[0],
            update_id,
            "installed",
            "client-report",
            "client-observed",
            "capture:1",
            "2026-07-16T01:00:00Z",
            "pytest",
        )
        harness.services.store.record_host_update_state(
            host_ids[1],
            update_id,
            "needed",
            "client-report",
            "client-observed",
            "capture:2",
            "2026-07-16T01:01:00Z",
            "pytest",
        )
        group = harness.services.store.create_test_group(
            "Pilot Ring", "Compliance scope", "pytest", "deployment_ring"
        )
        harness.services.store.assign_client_group(host_ids[0], group["name"], "pytest")

        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/compliance/snapshots",
            {
                "scope_type": "global",
                "source": "test-suite",
            },
        )
        assert status == 201
        snapshot = json.loads(body)
        assert snapshot["actor"] == "lab:bootstrap-administrator"
        assert snapshot["host_update_pair_count"] == 4
        assert snapshot["states"]["installed"] == 1
        assert snapshot["states"]["needed"] == 1
        assert snapshot["states"]["unknown"] == 2
        assert snapshot["source_max_observed_at"] == "2026-07-16T01:01:00Z"

        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/compliance/snapshots",
            {
                "scope_type": "group",
                "scope_id": str(group["id"]),
                "actor": "pytest",
                "source": "test-suite",
            },
        )
        assert status == 201
        group_snapshot = json.loads(body)
        assert group_snapshot["host_count"] == 1
        assert group_snapshot["host_update_pair_count"] == 2
        assert group_snapshot["states"]["installed"] == 1
        assert group_snapshot["states"]["unknown"] == 1

        status, _, body = _request(harness, "GET", "/api/v1/compliance/snapshots?scope_type=group")
        assert status == 200
        assert json.loads(body)["total"] == 1
    finally:
        harness.close()


def test_json_csv_pdf_report_exports_are_audited_and_hash_verified() -> None:
    harness = ServerHarness(fixture=True)
    try:
        exports: list[dict] = []
        for report_format in ("json", "csv", "pdf"):
            status, _, body = _request(
                harness,
                "POST",
                "/api/v1/reports/exports",
                {
                    "report_type": "compliance_summary",
                    "format": report_format,
                    "scope_type": "global",
                    "source": "test-suite",
                    "title": "Quarterly Compliance Evidence",
                },
            )
            assert status == 201
            export = json.loads(body)
            assert export["state"] == "completed"
            assert export["actor"] == "lab:bootstrap-administrator"
            assert export["sha256"] and export["byte_count"] > 0
            assert "file_path" not in export
            exports.append(export)

            status, headers, downloaded = _request(
                harness,
                "GET",
                f"/api/v1/reports/exports/{export['id']}/download",
            )
            assert status == 200
            assert "attachment" in headers["Content-Disposition"]
            if report_format == "json":
                assert json.loads(downloaded)["schema_version"] == (
                    "wsus-research-compliance-report-v1"
                )
            elif report_format == "csv":
                assert b"percent_of_pairs" in downloaded
            else:
                assert downloaded.startswith(b"%PDF-")

        tampered = exports[0]
        stored_export = harness.services.store.get_report_export(int(tampered["id"]))
        assert stored_export is not None
        Path(stored_export["file_path"]).write_bytes(b"tampered")
        status, _, body = _request(
            harness,
            "GET",
            f"/api/v1/reports/exports/{tampered['id']}/download",
        )
        assert status == 409
        assert "integrity" in json.loads(body)["error"]

        status, _, body = _request(harness, "GET", "/api/v1/reports/exports?format=pdf")
        assert status == 200
        collection = json.loads(body)
        assert collection["total"] == 1
        assert "file_path" not in collection["items"][0]
        audit = harness.services.store.list_rows("audit_events", 100)
        assert any(item["action"] == "report-export-create" for item in audit)
        assert any(item["action"] == "report-export-download" for item in audit)
    finally:
        harness.close()
