from __future__ import annotations

import json

from tests.test_server import ServerHarness


def _request(harness: ServerHarness, path: str, payload: dict) -> tuple[int, dict[str, str], bytes]:
    return harness.request(
        "POST",
        path,
        body=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )


def test_approval_undo_restores_previous_state_and_policy() -> None:
    harness = ServerHarness(fixture=True)
    try:
        store = harness.services.store
        group = store.create_test_group("Undo Ring", "", "pytest", "deployment_ring")
        update = store.query_management_updates(1, 1, "", "id", "asc", {})["items"][0]
        original = store.set_approval(
            update["id"],
            group["name"],
            "approved",
            "patch-admin",
            "pytest",
            group_id=group["id"],
            justification="CHG-5000",
            reboot_policy="suppress_restart",
            template_name="Standard",
        )
        removal = store.set_approval(
            update["id"],
            group["name"],
            "uninstall",
            "patch-admin",
            "pytest",
            group_id=group["id"],
            justification="CHG-5001",
        )
        assert removal["id"] == original["id"]
        payload = {"approval_id": original["id"], "justification": "CHG-5002 undo removal"}
        status, _, body = _request(harness, "/api/v1/approvals/undo/dry-run", payload)
        assert status == 200
        preview = json.loads(body)
        assert preview["blocked_reasons"] == []
        assert preview["before"]["state"] == "uninstall"
        assert preview["after"]["state"] == "approved"
        assert preview["after"]["policy"]["reboot_policy"] == "suppress_restart"
        payload["expected_history_id"] = preview["history_id"]
        status, _, body = _request(harness, "/api/v1/approvals/undo", payload)
        assert status == 201
        result = json.loads(body)["result"]
        assert result["state"] == "approved"
        assert result["reboot_policy"] == "suppress_restart"
        assert result["template_name"] == "Standard"
        audit = store.list_rows("audit_events", 100)
        assert any(item["action"] == "approval-undo-commit" for item in audit)
    finally:
        harness.close()


def test_approval_undo_requires_current_preview_and_maps_initial_to_not_approved() -> None:
    harness = ServerHarness(fixture=True)
    try:
        store = harness.services.store
        group = store.create_test_group("Initial Undo", "", "pytest", "deployment_ring")
        update = store.query_management_updates(1, 1, "", "id", "asc", {})["items"][0]
        approval = store.set_approval(
            update["id"],
            group["name"],
            "approved",
            "patch-admin",
            "pytest",
            group_id=group["id"],
        )
        payload = {"approval_id": approval["id"], "justification": "CHG-5003"}
        status, _, body = _request(harness, "/api/v1/approvals/undo/dry-run", payload)
        assert status == 200
        preview = json.loads(body)
        assert preview["after"]["state"] == "not-approved"
        assert preview["initial_approval_becomes_not_approved"] is True

        stale = {**payload, "expected_history_id": preview["history_id"]}
        store.set_approval(
            update["id"],
            group["name"],
            "not-approved",
            "another-admin",
            "pytest",
            group_id=group["id"],
        )
        status, _, body = _request(harness, "/api/v1/approvals/undo", stale)
        assert status == 409
        assert "approval-changed-after-preview" in json.loads(body)["blocked_reasons"]
    finally:
        harness.close()
