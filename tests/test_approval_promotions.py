from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from tests.test_server import ServerHarness


def _request(
    harness: ServerHarness, method: str, path: str, payload: dict
) -> tuple[int, dict[str, str], bytes]:
    return harness.request(
        method,
        path,
        body=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )


def test_effective_pilot_approval_promotes_with_fresh_second_approval() -> None:
    harness = ServerHarness(fixture=True)
    try:
        store = harness.services.store
        pilot = store.create_test_group("Pilot Ring", "", "pytest", "deployment_ring")
        production = store.create_test_group("Production Ring", "", "pytest", "deployment_ring")
        store.record_client(
            "192.0.2.50",
            "Windows-Update-Agent/10.0.17763.6532",
            "/ClientWebService/client.asmx",
        )
        host = store.query_hosts(1, 1, "", "id", "asc", {})["items"][0]
        assert store.assign_client_group(host["id"], production["name"], "pytest")
        update = store.query_management_updates(1, 1, "", "id", "asc", {})["items"][0]
        deadline = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        source = store.set_approval(
            update["id"],
            pilot["name"],
            "approved",
            "pilot-admin",
            "pytest",
            group_id=pilot["id"],
            justification="CHG-PILOT",
            deadline_at=deadline,
            reboot_policy="suppress_restart",
            requires_second_approval=True,
            template_name="Standard staged rollout",
        )
        store.second_approve(source["id"], "security-admin", "SEC-PILOT")
        payload = {
            "source_group_id": pilot["id"],
            "target_group_ids": [production["id"]],
            "update_ids": [update["id"]],
            "justification": "CHG-3001 promote verified pilot",
        }
        status, _, body = _request(harness, "POST", "/api/v1/approvals/promotions/dry-run", payload)
        assert status == 200
        preview = json.loads(body)
        assert preview["affected_update_count"] == 1
        assert preview["affected_group_count"] == 1
        assert preview["affected_host_count"] == 1
        assert preview["approval_operation_count"] == 1
        assert preview["blocked_reasons"] == []
        assert any("new independent second approval" in item for item in preview["warnings"])

        status, _, body = _request(harness, "POST", "/api/v1/approvals/promotions", payload)
        assert status == 201
        committed = json.loads(body)
        assert committed["job_state"] == "completed"
        assert committed["changed_approval_count"] == 1
        promoted = store.query_management_approvals(
            1, 10, "", "id", "asc", {"group_id": str(production["id"])}
        )["items"][0]
        assert promoted["actor"] == "lab:bootstrap-administrator"
        assert promoted["deadline_at"] == deadline
        assert promoted["reboot_policy"] == "suppress_restart"
        assert promoted["requires_second_approval"] is True
        assert promoted["second_approver"] is None
        assert promoted["template_name"] == "Standard staged rollout"
        audit = store.list_rows("audit_events", 100)
        assert any(item["action"] == "approval-promotion-commit" for item in audit)
    finally:
        harness.close()


def test_promotion_blocks_ineffective_source_and_requires_explicit_conflict_override() -> None:
    harness = ServerHarness(fixture=True)
    try:
        store = harness.services.store
        pilot = store.create_test_group("Pilot", "", "pytest", "deployment_ring")
        production = store.create_test_group("Production", "", "pytest", "deployment_ring")
        update = store.query_management_updates(1, 1, "", "id", "asc", {})["items"][0]
        payload = {
            "source_group_id": pilot["id"],
            "target_group_ids": [production["id"]],
            "update_ids": [update["id"]],
            "justification": "CHG-3002",
        }
        status, _, body = _request(harness, "POST", "/api/v1/approvals/promotions/dry-run", payload)
        assert status == 200
        assert any(
            "source-approval-not-effective" in item for item in json.loads(body)["blocked_reasons"]
        )

        store.set_approval(
            update["id"],
            pilot["name"],
            "approved",
            "pilot-admin",
            "pytest",
            group_id=pilot["id"],
        )
        store.set_approval(
            update["id"],
            production["name"],
            "uninstall",
            "production-admin",
            "pytest",
            group_id=production["id"],
        )
        status, _, body = _request(harness, "POST", "/api/v1/approvals/promotions", payload)
        assert status == 422
        assert json.loads(body)["conflicting_approval_count"] == 1
        payload["override_conflicts"] = True
        status, _, body = _request(harness, "POST", "/api/v1/approvals/promotions", payload)
        assert status == 201
        assert json.loads(body)["changed_approval_count"] == 1

        ordinary_group = store.create_test_group("Ordinary WSUS", "", "pytest", "wsus")
        payload["target_group_ids"] = [ordinary_group["id"]]
        payload["override_conflicts"] = False
        status, _, body = _request(harness, "POST", "/api/v1/approvals/promotions/dry-run", payload)
        assert status == 200
        assert (
            f"target-group-not-deployment-ring:{ordinary_group['id']}"
            in json.loads(body)["blocked_reasons"]
        )
    finally:
        harness.close()
