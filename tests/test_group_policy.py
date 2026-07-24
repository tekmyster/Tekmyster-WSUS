from __future__ import annotations

import json
import unittest
from types import SimpleNamespace
from typing import Any

from tests.test_server import ServerHarness
from wsus_research_server import rest_api
from wsus_research_server.auth import Principal
from wsus_research_server.group_policy_providers import GroupPolicyProviderError
from wsus_research_server.http_types import RequestContext


class FakeGroupPolicyWriteProvider:
    enabled = True
    provider_id = "fake-gpmc-provider-v1"
    authorized_target_count = 1

    def __init__(self, *, fail_apply: bool = False, fail_rollback: bool = False) -> None:
        self.fail_apply = fail_apply
        self.fail_rollback = fail_rollback
        self.rollback_count = 0
        self.backup_count = 0
        self.apply_count = 0
        self.revision = "2026-07-16T00:00:00Z"

    def dry_run(self, plan) -> dict[str, Any]:
        return {
            "dry_run": True,
            "action": plan.action,
            "target": plan.target,
            "warnings": [],
            "blocked_reasons": [],
            "write_enabled": True,
            "provider_id": self.provider_id,
            "requires_backup": True,
            "authorized_target": True,
            "resolved_target": {
                "display_name": "Controlled WSUS policy",
                "modification_time": self.revision,
            },
            "affected_gpo_count": 1,
        }

    def backup(self, plan) -> str:
        self.backup_count += 1
        return "gpo-backup:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    def apply(self, plan, backup_reference: str) -> dict[str, Any]:
        self.apply_count += 1
        if self.fail_apply:
            raise GroupPolicyProviderError("controlled apply failure")
        return {"applied_count": 1, "backup_reference": backup_reference}

    def rollback(self, backup_reference: str) -> dict[str, Any]:
        self.rollback_count += 1
        if self.fail_rollback:
            raise GroupPolicyProviderError("controlled rollback failure")
        return {"restored": True, "backup_reference": backup_reference}


class GroupPolicyAddonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = ServerHarness()
        self.host_id = self.harness.services.store.import_host_evidence(
            display_name="WSUSLAB-SRV01",
            reported_hostname="WSUSLAB-SRV01",
            fqdn="wsuslab-srv01.example.test",
            wsus_client_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            ip_address="192.0.2.50",
            os_name="Windows Server 2019 Datacenter",
            os_build="17763",
            architecture="x64",
            agent_version="10.0.10011.16384",
            observed_user_agent="Windows-Update-Agent/10.0.10011.16384",
            last_scan_at="2026-07-16T12:00:00Z",
            scan_status="completed",
            reboot_required=False,
            source="group-policy-test",
            evidence_state="controlled-test",
        )

    def tearDown(self) -> None:
        self.harness.close()

    def request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        body = json.dumps(payload).encode() if payload is not None else None
        request_headers = dict(headers or {})
        if body:
            request_headers["Content-Type"] = "application/json"
        status, _, response = self.harness.request(
            method,
            path,
            body=body,
            headers=request_headers or None,
        )
        return status, json.loads(response)

    def inventory(self) -> dict:
        gpo_id = "11111111-2222-3333-4444-555555555555"
        computer_id = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
        return {
            "schema_version": "group-policy-inventory-v1",
            "collected_at": "2026-07-16T19:00:00Z",
            "domain_name": "example.test",
            "collector": "WSUSLAB-DC01",
            "actor": "group-policy-test",
            "source": "controlled-domain-fixture",
            "evidence_state": "directory-observed",
            "computers": [
                {
                    "object_guid": computer_id,
                    "sam_account_name": "WSUSLAB-SRV01$",
                    "dns_host_name": "wsuslab-srv01.example.test",
                    "distinguished_name": "CN=WSUSLAB-SRV01,OU=Servers,DC=example,DC=test",
                    "operating_system": "Windows Server 2019 Datacenter",
                    "operating_system_version": "10.0 (17763)",
                    "enabled": True,
                }
            ],
            "gpos": [
                {
                    "id": gpo_id,
                    "display_name": "Example WSUS Clients",
                    "owner": "EXAMPLE\\Domain Admins",
                    "status": "AllSettingsEnabled",
                    "creation_time": "2026-01-01T00:00:00Z",
                    "modification_time": "2026-07-16T18:00:00Z",
                }
            ],
            "links": [
                {
                    "gpo_id": gpo_id,
                    "scope_dn": "OU=Servers,DC=example,DC=test",
                    "link_order": 1,
                    "enabled": True,
                    "enforced": False,
                    "block_inheritance": False,
                }
            ],
            "settings": [
                {
                    "gpo_id": gpo_id,
                    "policy_name": "Specify intranet Microsoft update service location",
                    "registry_hive": "HKLM",
                    "registry_key": "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate",
                    "value_name": "WUServer",
                    "value_type": "String",
                    "value": "https://wsus.example.test:8443",
                }
            ],
            "effective_policy": [
                {
                    "computer_guid": computer_id,
                    "setting_key": "HKLM/WindowsUpdate/WUServer",
                    "value": "https://wsus.example.test:8443",
                    "source_gpo_id": gpo_id,
                    "precedence": 1,
                },
                {
                    "computer_guid": computer_id,
                    "setting_key": "HKLM/WindowsUpdate/AU/UseWUServer",
                    "value": 1,
                    "source_gpo_id": gpo_id,
                    "precedence": 1,
                },
            ],
            "warnings": [],
        }

    def test_inventory_effective_policy_drift_and_safety_contract(self) -> None:
        status, imported = self.request("POST", "/api/v1/group-policy/imports", self.inventory())
        self.assertEqual(status, 201)
        self.assertEqual(imported["counts"]["gpos"], 1)

        status, state = self.request("GET", "/api/v1/group-policy/status")
        self.assertEqual(status, 200)
        self.assertEqual(state["mode"], "read-only")
        self.assertFalse(state["write_enabled"])
        self.assertEqual(state["counts"]["directory_computers"], 1)

        status, computers = self.request(
            "GET", "/api/v1/group-policy/computers?search=WSUSLAB-SRV01&page_size=1"
        )
        self.assertEqual(status, 200)
        self.assertEqual(computers["total"], 1)
        self.assertEqual(computers["items"][0]["managed_host_id"], self.host_id)

        status, observed = self.request(
            "POST",
            "/api/v1/group-policy/client-observations",
            {
                "host_id": self.host_id,
                "settings": {"HKLM/WindowsUpdate/WUServer": "https://wsus.example.test:8443"},
                "source": "controlled-client-registry",
                "evidence_state": "client-observed",
                "evidence_reference": "experiment:test",
                "actor": "group-policy-test",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(observed["imported_setting_count"], 1)

        status, drift = self.request(
            "GET", "/api/v1/group-policy/drift?host_id=%s&sort=setting_key" % self.host_id
        )
        self.assertEqual(status, 200)
        self.assertEqual(drift["total"], 2)
        self.assertEqual(
            {item["status"] for item in drift["items"]}, {"match", "client-evidence-missing"}
        )

        plan = {
            "action": "set_registry_value",
            "target": "11111111-2222-3333-4444-555555555555",
            "changes": {"WUServer": "https://example.invalid"},
            "actor": "group-policy-test",
            "reason": "test safety contract",
        }
        status, dry_run = self.request("POST", "/api/v1/group-policy/changes/dry-run", plan)
        self.assertEqual(status, 200)
        self.assertIn("group-policy-write-provider-disabled", dry_run["blocked_reasons"])
        status, blocked = self.request(
            "POST",
            "/api/v1/group-policy/changes",
            plan,
            {"Idempotency-Key": "disabled-gpo-write"},
        )
        self.assertEqual(status, 503)
        self.assertFalse(blocked["write_enabled"])

        status, error = self.request("GET", "/api/v1/group-policy/gpos?sort=invalid")
        self.assertEqual(status, 400)
        self.assertIn("unsupported sort", error["error"])

    def test_unresolved_inventory_reference_rolls_back(self) -> None:
        payload = self.inventory()
        payload["gpos"] = []
        status, response = self.request("POST", "/api/v1/group-policy/imports", payload)
        self.assertEqual(status, 409)
        self.assertIn("unresolved reference", response["error"])
        status, state = self.request("GET", "/api/v1/group-policy/status")
        self.assertEqual(status, 200)
        self.assertEqual(state["counts"]["directory_computers"], 0)

    def test_empty_client_observation_is_retained_as_evidence(self) -> None:
        status, imported = self.request("POST", "/api/v1/group-policy/imports", self.inventory())
        self.assertEqual(status, 201)
        self.assertEqual(imported["counts"]["computers"], 1)

        status, observed = self.request(
            "POST",
            "/api/v1/group-policy/client-observations",
            {
                "host_id": self.host_id,
                "settings": {},
                "source": "controlled-client-registry",
                "evidence_state": "client-observed",
                "evidence_reference": "experiment:empty-policy",
                "actor": "group-policy-test",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(observed["imported_setting_count"], 0)
        self.assertRegex(observed["payload_sha256"], r"^[0-9a-f]{64}$")

        status, imports = self.request(
            "GET",
            "/api/v1/group-policy/client-observation-imports?host_id=%s" % self.host_id,
        )
        self.assertEqual(status, 200)
        self.assertEqual(imports["total"], 1)
        self.assertEqual(imports["items"][0]["setting_count"], 0)
        self.assertEqual(imports["items"][0]["evidence_reference"], "experiment:empty-policy")

    def test_enabled_provider_persists_backup_apply_and_manual_rollback(self) -> None:
        provider = FakeGroupPolicyWriteProvider()
        self.harness.services.group_policy_write = provider
        target = "11111111-2222-3333-4444-555555555555"
        plan = {
            "action": "set_registry_value",
            "target": target,
            "changes": {
                "registry_values": [
                    {
                        "key": "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
                        "value_name": "WUServer",
                        "value": "https://wsus.example.test:8443",
                        "type": "String",
                    }
                ]
            },
            "actor": "spoofed-user",
            "reason": "controlled transaction test",
        }

        status, preview = self.request("POST", "/api/v1/group-policy/changes/dry-run", plan)
        self.assertEqual(status, 200)
        self.assertEqual(preview["blocked_reasons"], [])
        self.assertEqual(preview["actor"], "lab:bootstrap-administrator")
        plan["preview_hash"] = preview["preview_hash"]

        status, transaction = self.request(
            "POST",
            "/api/v1/group-policy/changes",
            plan,
            {"Idempotency-Key": "controlled-gpo-write"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(transaction["state"], "completed")
        self.assertEqual(transaction["actor"], "lab:bootstrap-administrator")
        self.assertEqual(transaction["apply_result"]["applied_count"], 1)
        replay_status, replay = self.request(
            "POST",
            "/api/v1/group-policy/changes",
            plan,
            {"Idempotency-Key": "controlled-gpo-write"},
        )
        self.assertEqual(replay_status, 200)
        self.assertEqual(replay["id"], transaction["id"])
        self.assertEqual(provider.backup_count, 1)
        self.assertEqual(provider.apply_count, 1)

        status, transactions = self.request(
            "GET", "/api/v1/group-policy/changes?state=completed&sort=id"
        )
        self.assertEqual(status, 200)
        self.assertEqual(transactions["total"], 1)

        status, rolled_back = self.request(
            "POST",
            f"/api/v1/group-policy/changes/{transaction['id']}/rollback",
            {"actor": "spoofed-user", "reason": "controlled rollback test"},
            {"Idempotency-Key": "controlled-gpo-rollback"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(rolled_back["state"], "manually_rolled_back")
        self.assertEqual(provider.rollback_count, 1)
        replay_status, replay = self.request(
            "POST",
            f"/api/v1/group-policy/changes/{transaction['id']}/rollback",
            {"actor": "spoofed-user", "reason": "controlled rollback test"},
            {"Idempotency-Key": "controlled-gpo-rollback"},
        )
        self.assertEqual(replay_status, 200)
        self.assertEqual(replay["state"], "manually_rolled_back")
        self.assertEqual(provider.rollback_count, 1)

    def test_stale_group_policy_preview_is_rejected_before_backup(self) -> None:
        provider = FakeGroupPolicyWriteProvider()
        self.harness.services.group_policy_write = provider
        plan = {
            "action": "remove_registry_value",
            "target": "11111111-2222-3333-4444-555555555555",
            "changes": {
                "registry_values": [
                    {
                        "key": "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
                        "value_name": "WUServer",
                    }
                ]
            },
            "actor": "pytest",
            "reason": "stale preview contract",
        }
        status, preview = self.request("POST", "/api/v1/group-policy/changes/dry-run", plan)
        self.assertEqual(status, 200)
        plan["preview_hash"] = preview["preview_hash"]
        provider.revision = "2026-07-18T12:00:00Z"

        status, response = self.request(
            "POST",
            "/api/v1/group-policy/changes",
            plan,
            {"Idempotency-Key": "stale-gpo-preview"},
        )

        self.assertEqual(status, 409)
        self.assertEqual(response["error"], "preview is missing or stale")
        self.assertEqual(provider.backup_count, 0)
        self.assertEqual(provider.apply_count, 0)

    def test_scoped_administrator_cannot_change_gpo_affecting_out_of_scope_computer(self) -> None:
        self.harness.services.store.import_group_policy_inventory(self.inventory())
        provider = FakeGroupPolicyWriteProvider()
        principal = Principal(
            subject="ad:example.test:scoped-admin",
            display_name="Scoped Admin",
            roles=frozenset({"Patch Administrator"}),
            scopes=frozenset(),
            auth_method="test",
            scope_assignment_ids=frozenset({1}),
            allowed_ou_dns=frozenset({"OU=Workstations,DC=example,DC=test"}),
        )
        plan = {
            "action": "remove_registry_value",
            "target": "11111111-2222-3333-4444-555555555555",
            "changes": {
                "registry_values": [
                    {
                        "key": "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
                        "value_name": "WUServer",
                    }
                ]
            },
            "actor": "spoofed",
            "reason": "scope enforcement contract",
        }
        services = SimpleNamespace(store=self.harness.services.store, group_policy_write=provider)
        context = RequestContext(
            method="POST",
            path="/api/v1/group-policy/changes/dry-run",
            query={},
            headers={},
            body=json.dumps(plan).encode(),
            client_address="10.0.0.10",
            services=services,
            correlation_id="scoped-gpo-preview",
            principal=principal,
        )
        preview = rest_api.group_policy_change_dry_run(context)
        preview_body = json.loads(preview.body)
        self.assertIn(
            "group-policy-target-exceeds-administrator-scope",
            preview_body["blocked_reasons"],
        )

        context.path = "/api/v1/group-policy/changes"
        context.headers = {"Idempotency-Key": "scoped-gpo-write"}
        denied = rest_api.group_policy_change_write(context)
        self.assertEqual(denied.status, 403)
        self.assertEqual(provider.backup_count, 0)

    def test_failed_apply_is_automatically_restored_and_recorded(self) -> None:
        provider = FakeGroupPolicyWriteProvider(fail_apply=True)
        self.harness.services.group_policy_write = provider
        plan = {
            "action": "remove_registry_value",
            "target": "11111111-2222-3333-4444-555555555555",
            "changes": {
                "registry_values": [
                    {
                        "key": "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
                        "value_name": "WUServer",
                    }
                ]
            },
            "actor": "pytest",
            "reason": "automatic rollback test",
        }

        _, preview = self.request("POST", "/api/v1/group-policy/changes/dry-run", plan)
        plan["preview_hash"] = preview["preview_hash"]
        status, response = self.request(
            "POST",
            "/api/v1/group-policy/changes",
            plan,
            {"Idempotency-Key": "automatic-rollback"},
        )

        self.assertEqual(status, 500)
        self.assertEqual(response["transaction"]["state"], "rolled_back")
        self.assertTrue(response["transaction"]["rollback_result"]["restored"])
        self.assertFalse(response["manual_intervention_required"])
        self.assertEqual(provider.rollback_count, 1)

    def test_failed_apply_and_restore_are_never_reported_as_success(self) -> None:
        provider = FakeGroupPolicyWriteProvider(fail_apply=True, fail_rollback=True)
        self.harness.services.group_policy_write = provider
        plan = {
            "action": "remove_registry_value",
            "target": "11111111-2222-3333-4444-555555555555",
            "changes": {
                "registry_values": [
                    {
                        "key": "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
                        "value_name": "WUServer",
                    }
                ]
            },
            "actor": "pytest",
            "reason": "rollback failure visibility test",
        }

        _, preview = self.request("POST", "/api/v1/group-policy/changes/dry-run", plan)
        plan["preview_hash"] = preview["preview_hash"]
        status, response = self.request(
            "POST",
            "/api/v1/group-policy/changes",
            plan,
            {"Idempotency-Key": "failed-automatic-rollback"},
        )

        self.assertEqual(status, 500)
        self.assertEqual(response["transaction"]["state"], "rollback_failed")
        self.assertTrue(response["manual_intervention_required"])
        self.assertIn("controlled rollback failure", response["transaction"]["error_text"])
