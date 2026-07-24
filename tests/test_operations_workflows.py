from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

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


def _host(
    harness: ServerHarness,
    name: str,
    address: str,
    wsus_client_id: str,
    os_name: str,
) -> int:
    return harness.services.store.import_host_evidence(
        display_name=name,
        reported_hostname=name,
        fqdn=f"{name.lower()}.example.test",
        wsus_client_id=wsus_client_id,
        ip_address=address,
        os_name=os_name,
        os_build="20348",
        architecture="x64",
        agent_version="10.0.20348.1",
        observed_user_agent="Windows-Update-Agent/10.0.20348.1",
        last_scan_at="2026-07-16T00:00:00Z",
        scan_status="completed",
        reboot_required=False,
        source="operations-test",
        evidence_state="synthetic-contract-fixture",
    )


def test_dynamic_group_rules_materialize_exact_membership() -> None:
    harness = ServerHarness(fixture=True)
    try:
        server_id = _host(
            harness,
            "SERVER-A",
            "10.99.2.10",
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "Windows Server 2022",
        )
        workstation_id = _host(
            harness,
            "WORKSTATION-A",
            "10.99.2.11",
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "Windows 11 Enterprise",
        )
        harness.services.store.set_client_tag(server_id, "criticality:high", "pytest", False)

        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/groups",
            {
                "name": "Critical Servers",
                "type": "dynamic",
                "description": "High-criticality Windows servers",
                "actor": "spoofed-actor",
                "rule": {
                    "match": "all",
                    "conditions": [
                        {"field": "device_type", "operator": "equals", "value": "server"},
                        {
                            "field": "tag",
                            "operator": "equals",
                            "value": "criticality:high",
                        },
                    ],
                },
            },
        )
        assert status == 201
        group = json.loads(body)
        assert group["type"] == "dynamic"
        assert group["member_count"] == 1
        assert [item["id"] for item in group["members"]] == [server_id]
        assert group["last_evaluation_count"] >= 2

        denied, _, denied_body = _request(
            harness,
            "POST",
            f"/api/v1/groups/{group['id']}/members",
            {"host_ids": [workstation_id], "actor": "spoofed-actor"},
        )
        assert denied == 409
        assert "dynamic" in json.loads(denied_body)["error"]

        harness.services.store.set_client_tag(workstation_id, "criticality:high", "pytest", False)
        refreshed, _, refreshed_body = _request(
            harness, "POST", f"/api/v1/groups/{group['id']}/refresh", {}
        )
        assert refreshed == 200
        assert json.loads(refreshed_body)["matched_host_count"] == 1
        audit = harness.services.store.list_rows("audit_events", 100)
        refresh_event = next(item for item in audit if item["action"] == "dynamic-group-refresh")
        assert refresh_event["actor"] == "lab:bootstrap-administrator"
    finally:
        harness.close()


def test_expiring_compliance_exception_is_separate_from_evidence_and_audited() -> None:
    harness = ServerHarness(fixture=True)
    try:
        host_id = _host(
            harness,
            "EXCEPTION-HOST",
            "10.99.3.10",
            "cccccccc-cccc-cccc-cccc-cccccccccccc",
            "Windows Server 2022",
        )
        expires = datetime.now(timezone.utc) + timedelta(days=14)
        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/compliance/exceptions",
            {
                "scope_type": "host",
                "host_id": host_id,
                "reason": "approved-business-exception",
                "justification": "Maintenance blackout approved by change control",
                "expires_at": expires.isoformat(),
                "evidence_reference": "change:CHG-1001",
            },
        )
        assert status == 201
        exception = json.loads(body)
        assert exception["created_by"] == "lab:bootstrap-administrator"
        assert exception["effective_state"] == "active"
        assert exception["alters_compliance_evidence"] is False

        status, _, body = _request(
            harness, "GET", "/api/v1/compliance/exceptions?effective_state=active"
        )
        assert status == 200
        assert json.loads(body)["total"] == 1

        status, _, body = _request(
            harness,
            "POST",
            f"/api/v1/compliance/exceptions/{exception['id']}/revoke",
            {"reason": "Maintenance blackout ended early"},
        )
        assert status == 200
        assert json.loads(body)["effective_state"] == "revoked"
        audit = harness.services.store.list_rows("audit_events", 100)
        assert any(item["action"] == "compliance-exception-create" for item in audit)
        assert any(item["action"] == "compliance-exception-revoke" for item in audit)
    finally:
        harness.close()


def test_remediation_discovery_is_idempotent_and_suppression_requires_expiry() -> None:
    harness = ServerHarness(fixture=True)
    try:
        duplicate_id = "dddddddd-dddd-dddd-dddd-dddddddddddd"
        first = _host(
            harness,
            "DUPLICATE-A",
            "10.99.4.10",
            duplicate_id,
            "Windows Server 2019",
        )
        _host(
            harness,
            "DUPLICATE-B",
            "10.99.4.11",
            duplicate_id,
            "Windows Server 2019",
        )
        update = harness.services.store.query_management_updates(1, 1, "", "id", "asc", {})[
            "items"
        ][0]
        harness.services.store.record_host_update_state(
            first,
            update["id"],
            "failed",
            "client-report",
            "client-observed",
            "capture:failed",
            "2026-07-16T01:00:00Z",
            "pytest",
        )

        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/remediations/discover",
            {"stale_after_days": 30, "max_items": 100},
        )
        assert status == 201
        discovered = json.loads(body)
        assert discovered["created_count"] >= 2

        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/remediations/discover",
            {"stale_after_days": 30, "max_items": 100},
        )
        assert status == 201
        assert json.loads(body)["created_count"] == 0

        status, _, body = _request(harness, "GET", "/api/v1/remediations?kind=duplicate_client_id")
        assert status == 200
        item = json.loads(body)["items"][0]
        assert item["details"]["host_ids"] == [first, first + 1]

        invalid, _, _ = _request(
            harness,
            "PUT",
            f"/api/v1/remediations/{item['id']}",
            {"state": "suppressed", "reason": "Known image cloning issue"},
        )
        assert invalid == 422

        expires = datetime.now(timezone.utc) + timedelta(days=7)
        status, _, body = _request(
            harness,
            "PUT",
            f"/api/v1/remediations/{item['id']}",
            {
                "state": "suppressed",
                "reason": "Reimage window approved",
                "suppression_expires_at": expires.isoformat(),
            },
        )
        assert status == 200
        assert json.loads(body)["effective_state"] == "suppressed"
    finally:
        harness.close()
