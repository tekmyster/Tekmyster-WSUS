from __future__ import annotations

import json
from datetime import datetime, timezone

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


def test_approval_template_applies_relative_policy_to_preview_and_commit() -> None:
    harness = ServerHarness(fixture=True)
    try:
        group = harness.services.store.create_test_group(
            "Production Ring", "Template target", "pytest", "deployment_ring"
        )
        update = harness.services.store.query_management_updates(1, 1, "", "id", "asc", {})[
            "items"
        ][0]
        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/approval-templates",
            {
                "name": "Standard staged rollout",
                "description": "Deadline then expiry with independent approval",
                "deadline_offset_days": 3,
                "expiry_offset_days": 14,
                "maintenance_window": "Saturday 02:00-05:00 UTC",
                "reboot_policy": "suppress_restart",
                "requires_second_approval": True,
            },
        )
        assert status == 201
        template = json.loads(body)
        assert template["created_by"] == "lab:bootstrap-administrator"
        request = {
            "update_ids": [update["id"]],
            "group_ids": [group["id"]],
            "state": "approved",
            "actor": "spoofed-actor",
            "source": "template-test",
            "justification": "CHG-2001 pilot promotion",
            "template_name": template["name"],
        }
        status, _, body = _request(harness, "POST", "/api/v1/approvals/dry-run", request)
        assert status == 200
        preview = json.loads(body)
        assert preview["policy"]["reboot_policy"] == "suppress_restart"
        assert preview["policy"]["requires_second_approval"] is True
        deadline = datetime.fromisoformat(preview["policy"]["deadline_at"])
        expiry = datetime.fromisoformat(preview["policy"]["expires_at"])
        now = datetime.now(timezone.utc)
        assert 2.9 < (deadline - now).total_seconds() / 86400 < 3.1
        assert 13.9 < (expiry - now).total_seconds() / 86400 < 14.1

        status, _, body = _request(harness, "POST", "/api/v1/approvals", request)
        assert status == 201
        assert json.loads(body)["job_state"] == "completed"
        approvals = harness.services.store.query_management_approvals(
            1, 10, "", "id", "asc", {"group_id": str(group["id"])}
        )["items"]
        assert approvals[0]["actor"] == "lab:bootstrap-administrator"
        assert approvals[0]["template_name"] == template["name"]
        assert approvals[0]["requires_second_approval"] is True
        assert approvals[0]["second_approver"] is None

        invalid, _, _ = _request(
            harness,
            "PUT",
            f"/api/v1/approval-templates/{template['id']}",
            {"emergency": True},
        )
        assert invalid == 422
        status, _, body = _request(
            harness,
            "PUT",
            f"/api/v1/approval-templates/{template['id']}",
            {"description": "Updated by change control"},
        )
        assert status == 200
        assert json.loads(body)["updated_by"] == "lab:bootstrap-administrator"
        audit = harness.services.store.list_rows("audit_events", 100)
        assert any(item["action"] == "approval-template-create" for item in audit)
        assert any(item["action"] == "management-approval-commit" for item in audit)
    finally:
        harness.close()


def test_approval_template_collection_unknown_template_and_delete() -> None:
    harness = ServerHarness(fixture=True)
    try:
        status, _, body = _request(
            harness,
            "POST",
            "/api/v1/approval-templates",
            {"name": "Emergency", "emergency": True, "reboot_policy": "allow_restart"},
        )
        assert status == 201
        template = json.loads(body)
        status, _, body = _request(harness, "GET", "/api/v1/approval-templates?emergency=true")
        assert status == 200
        assert json.loads(body)["total"] == 1

        group = harness.services.store.create_test_group("Template Test", "", "pytest", "wsus")
        update = harness.services.store.query_management_updates(1, 1, "", "id", "asc", {})[
            "items"
        ][0]
        status, _, _ = _request(
            harness,
            "POST",
            "/api/v1/approvals/dry-run",
            {
                "update_ids": [update["id"]],
                "group_ids": [group["id"]],
                "state": "approved",
                "actor": "pytest",
                "template_name": "Missing template",
            },
        )
        assert status == 404
        status, _, _ = _request(harness, "DELETE", f"/api/v1/approval-templates/{template['id']}")
        assert status == 204
        status, _, _ = _request(harness, "GET", f"/api/v1/approval-templates/{template['id']}")
        assert status == 404
    finally:
        harness.close()
