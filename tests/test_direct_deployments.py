from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from wsus_research_server import rest_api
from wsus_research_server.admin_asgi import build_admin_app
from wsus_research_server.app import build_services
from wsus_research_server.auth import Principal
from wsus_research_server.deployments import (
    DeploymentExecutionResult,
    DeploymentManager,
)
from wsus_research_server.http_types import RequestContext
from wsus_research_server.store import Store


class ControlledProvider:
    def __init__(self, states: dict[str, str] | None = None, *, wait_for_cancel: bool = False):
        self.states = states or {}
        self.wait_for_cancel = wait_for_cancel

    def readiness(self):
        return {"enabled": True, "provider": "controlled-test", "blocked_reasons": []}

    def execute(self, template, target, cancel: threading.Event):
        if self.wait_for_cancel:
            cancel.wait(5)
            return DeploymentExecutionResult(
                "cancelled" if cancel.is_set() else "failed",
                error="cancellation requested" if cancel.is_set() else "test wait expired",
            )
        state = self.states.get(target["fqdn"], "successful")
        if state == "successful":
            return DeploymentExecutionResult(
                "successful", exit_code=0, stdout="password=should-not-leak\n" + "x" * 70_000
            )
        return DeploymentExecutionResult(
            state,
            exit_code=1 if state == "failed" else None,
            error="token=should-not-leak remote execution failed",
            stderr="credential=should-not-leak",
        )


def _inventory():
    return {
        "groups": [],
        "computers": [
            {
                "object_guid": "11111111-1111-1111-1111-111111111111",
                "sam_account_name": "PC01$",
                "dns_host_name": "pc01.example.test",
                "distinguished_name": "CN=PC01,OU=Workstations,DC=example,DC=test",
                "enabled": True,
                "group_dns": [],
                "raw": {},
            },
            {
                "object_guid": "22222222-2222-2222-2222-222222222222",
                "sam_account_name": "PC02$",
                "dns_host_name": "pc02.example.test",
                "distinguished_name": "CN=PC02,OU=Servers,DC=example,DC=test",
                "enabled": True,
                "group_dns": [],
                "raw": {},
            },
        ],
    }


def _harness(tmp_path: Path, provider: ControlledProvider):
    services = build_services(
        [
            "--admin-token",
            "deployment-admin",
            "--api-token-pepper",
            "deployment-test-pepper",
            "--db",
            str(tmp_path / "deployments.sqlite3"),
            "--port",
            "0",
            "--admin-port",
            "0",
        ]
    )
    services.store.apply_directory_inventory(_inventory(), "pytest")
    services.deployment_provider = provider
    services.deployments = DeploymentManager(services.store, provider)
    return services, TestClient(build_admin_app(services))


def _headers(key: str | None = None):
    result = {"Authorization": "Bearer deployment-admin"}
    if key:
        result["Idempotency-Key"] = key
    return result


def _payload(preview_hash: str | None = None):
    result = {
        "template_id": "wsus-client-health",
        "computer_ids": [1, 2],
        "parameters": {},
        "justification": "Validate managed update configuration",
    }
    if preview_hash:
        result["preview_hash"] = preview_hash
    return result


def _wait_for(client: TestClient, deployment_id: int, states: set[str]):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/deployments/{deployment_id}", headers=_headers())
        assert response.status_code == 200
        if response.json()["state"] in states:
            return response.json()
        time.sleep(0.02)
    raise AssertionError("deployment did not reach expected state")


def test_direct_deployment_partial_result_idempotency_retry_and_job_truth(tmp_path) -> None:
    provider = ControlledProvider({"pc02.example.test": "failed"})
    services, client = _harness(tmp_path, provider)
    try:
        templates = client.get("/api/v1/deployment/task-templates", headers=_headers())
        assert templates.status_code == 200
        assert {item["id"] for item in templates.json()["items"]} >= {
            "windows-update-refresh",
            "wsus-client-health",
        }
        preview = client.post(
            "/api/v1/deployments/direct/dry-run", headers=_headers(), json=_payload()
        )
        assert preview.status_code == 200
        preview_body = preview.json()
        assert preview_body["blocked_reasons"] == []
        assert preview_body["target_count"] == 2

        created = client.post(
            "/api/v1/deployments/direct",
            headers=_headers("deployment-partial-1"),
            json=_payload(preview_body["preview_hash"]),
        )
        assert created.status_code == 202
        deployment_id = created.json()["id"]
        completed = _wait_for(client, deployment_id, {"partial"})
        assert completed["target_state_counts"] == {"failed": 1, "successful": 1}
        success = next(
            item for item in completed["target_results"] if item["state"] == "successful"
        )
        failed = next(item for item in completed["target_results"] if item["state"] == "failed")
        assert "should-not-leak" not in success["output_excerpt"]
        assert "[REDACTED]" in success["output_excerpt"]
        assert "[output truncated]" in success["output_excerpt"]
        assert "should-not-leak" not in failed["error"]

        job = client.get(f"/api/v1/jobs/{created.json()['job_id']}", headers=_headers())
        assert job.status_code == 200
        assert job.json()["state"] == "failed"
        assert job.json()["deployment_state"] == "partial"
        assert len(job.json()["target_results"]) == 2

        replay = client.post(
            "/api/v1/deployments/direct",
            headers=_headers("deployment-partial-1"),
            json=_payload(preview_body["preview_hash"]),
        )
        assert replay.status_code == 200
        assert replay.json()["id"] == deployment_id

        provider.states["pc02.example.test"] = "successful"
        retry = client.post(
            f"/api/v1/deployments/{deployment_id}/retry",
            headers=_headers("deployment-retry-1"),
            json={"justification": "Retry the one failed computer"},
        )
        assert retry.status_code == 202
        retried = _wait_for(client, deployment_id, {"successful"})
        retried_target = next(
            item for item in retried["target_results"] if item["computer_name"] == "PC02"
        )
        assert retried_target["attempt_count"] == 2
        assert len(retried_target["attempts"]) == 2
    finally:
        services.store.close()


def test_direct_deployment_cancel_and_stale_preview_rejection(tmp_path) -> None:
    provider = ControlledProvider(wait_for_cancel=True)
    services, client = _harness(tmp_path, provider)
    try:
        preview = client.post(
            "/api/v1/deployments/direct/dry-run", headers=_headers(), json=_payload()
        ).json()
        stale = client.post(
            "/api/v1/deployments/direct",
            headers=_headers("stale-preview"),
            json=_payload("0" * 64),
        )
        assert stale.status_code == 409
        created = client.post(
            "/api/v1/deployments/direct",
            headers=_headers("cancel-create"),
            json=_payload(preview["preview_hash"]),
        )
        assert created.status_code == 202
        deployment_id = created.json()["id"]
        cancel = client.post(
            f"/api/v1/deployments/{deployment_id}/cancel",
            headers=_headers("cancel-action"),
            json={"justification": "Operator cancelled the controlled test"},
        )
        assert cancel.status_code == 202
        result = _wait_for(client, deployment_id, {"cancelled"})
        assert result["target_state_counts"]["cancelled"] == 2
    finally:
        services.store.close()


def test_direct_deployment_restart_recovery_preserves_pending_truth(tmp_path) -> None:
    database = tmp_path / "restart.sqlite3"
    store = Store(str(database))
    store.apply_directory_inventory(_inventory(), "pytest")
    template = store.get_deployment_task_template("wsus-client-health")
    assert template is not None
    targets = [store.get_directory_computer(1), store.get_directory_computer(2)]
    deployment = store.create_deployment(
        template=template,
        targets=[item for item in targets if item is not None],
        actor="pytest",
        justification="Restart recovery",
        parameters={},
        preview_hash="a" * 64,
        idempotency_key="restart-recovery",
        correlation_id="restart-correlation",
        source_ip="127.0.0.1",
    )
    first_target = store.deployment_targets(int(deployment["id"]))[0]
    store.start_deployment_target(int(first_target["id"]))
    store.close()

    reopened = Store(str(database))
    try:
        recovered = reopened.recover_interrupted_deployments()
        assert recovered == [deployment["id"]]
        current = reopened.get_deployment(int(deployment["id"]))
        assert current is not None and current["state"] == "queued"
        assert {item["state"] for item in reopened.deployment_targets(int(deployment["id"]))} == {
            "pending"
        }
        assert reopened.get_job(int(deployment["job_id"]))["state"] == "queued"
    finally:
        reopened.close()


def test_direct_deployment_scope_and_auth_boundaries_are_backend_enforced(tmp_path) -> None:
    provider = ControlledProvider()
    services, client = _harness(tmp_path, provider)
    try:
        assert client.post("/api/v1/deployments/direct/dry-run", json=_payload()).status_code == 401
        token_response = client.post(
            "/api/v1/auth/tokens",
            headers=_headers(),
            json={
                "name": "deployment-read-only",
                "roles": ["Read-only Viewer"],
                "scopes": [],
                "justification": "Authorization matrix test",
            },
        )
        assert token_response.status_code == 201
        read_only_token = token_response.json()["token"]
        denied = client.post(
            "/api/v1/deployments/direct/dry-run",
            headers={"Authorization": f"Bearer {read_only_token}"},
            json=_payload(),
        )
        assert denied.status_code == 403

        principal = Principal(
            subject="ad:example.test:scoped-admin",
            display_name="Scoped Admin",
            roles=frozenset({"Patch Administrator"}),
            scopes=frozenset(),
            auth_method="test",
            scope_assignment_ids=frozenset({1}),
            allowed_ou_dns=frozenset({"OU=Workstations,DC=example,DC=test"}),
        )
        context = RequestContext(
            method="POST",
            path="/api/v1/deployments/direct/dry-run",
            query={},
            headers={},
            body=json.dumps({**_payload(), "computer_ids": [2]}).encode(),
            client_address="10.0.0.10",
            services=SimpleNamespace(
                store=services.store,
                deployment_provider=provider,
            ),
            correlation_id="scoped-deployment-test",
            principal=principal,
        )
        scoped = rest_api.direct_deployment_dry_run(context)
        assert scoped.status == 403
        assert "outside the administrator's assigned scope" in scoped.body.decode()
    finally:
        services.store.close()
