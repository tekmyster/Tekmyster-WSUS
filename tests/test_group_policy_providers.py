from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from wsus_research_server.group_policy_providers import (
    DisabledGroupPolicyWriteProvider,
    GroupPolicyInventoryProvider,
    GroupPolicyProviderError,
    GroupPolicyWriteProvider,
    OfflineGroupPolicyInventoryProvider,
    PowerShellGroupPolicyWriteProvider,
)
from wsus_research_server.schemas import GroupPolicyChangePlan


def inventory() -> dict:
    return {
        "schema_version": "group-policy-inventory-v1",
        "collected_at": "2026-07-16T00:00:00Z",
        "domain_name": "example.test",
        "collector": "fixture",
        "actor": "pytest",
        "computers": [],
        "gpos": [],
        "links": [],
        "settings": [],
        "effective_policy": [],
        "warnings": [],
    }


def test_offline_provider_validates_and_returns_a_bounded_inventory(tmp_path: Path) -> None:
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inventory()), encoding="utf-8")
    provider = OfflineGroupPolicyInventoryProvider(path)

    assert isinstance(provider, GroupPolicyInventoryProvider)
    assert provider.descriptor.read_only is True
    assert provider.collect()["domain_name"] == "example.test"


def test_offline_provider_rejects_an_invalid_inventory(tmp_path: Path) -> None:
    path = tmp_path / "inventory.json"
    path.write_text('{"schema_version":"wrong"}', encoding="utf-8")

    with pytest.raises(GroupPolicyProviderError, match="invalid group policy inventory"):
        OfflineGroupPolicyInventoryProvider(path).collect()


def test_disabled_write_provider_never_mutates() -> None:
    provider = DisabledGroupPolicyWriteProvider()
    plan = GroupPolicyChangePlan(
        action="set_registry_value",
        target="test-gpo",
        changes={"WUServer": "https://example.test"},
        actor="pytest",
        reason="provider contract",
    )

    assert isinstance(provider, GroupPolicyWriteProvider)
    assert provider.dry_run(plan)["blocked_reasons"] == ["group-policy-write-provider-disabled"]
    with pytest.raises(PermissionError, match="group-policy-write-provider-disabled"):
        provider.apply(plan, "backup:test")


class FakePowerShellRunner:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        request_path = Path(kwargs["env"]["WSUS_RESEARCH_GPO_REQUEST"])
        request = json.loads(request_path.read_text(encoding="utf-8"))
        self.requests.append(request)
        self.commands.append(command)
        operation = request["operation"]
        target = request["target"]
        if operation == "probe":
            response = {
                "target": target,
                "display_name": "Controlled WSUS policy",
                "domain": request["domain"],
                "modification_time": "2026-07-16T00:00:00Z",
                "status": "AllSettingsEnabled",
            }
        elif operation == "backup":
            backup_path = Path(request["backup_path"])
            (backup_path / "bkupInfo.xml").write_text("fixture", encoding="utf-8")
            response = {
                "backup_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "gpo_id": target,
                "display_name": "Controlled WSUS policy",
                "domain": request["domain"],
                "creation_time": "2026-07-16T00:00:00Z",
            }
        elif operation == "apply":
            response = {
                "applied_count": len(request["changes"]["registry_values"]),
                "applied_registry_values": request["changes"]["registry_values"],
            }
        elif operation == "rollback":
            response = {
                "restored": True,
                "backup_id": request["backup_id"],
                "target": target,
                "display_name": "Controlled WSUS policy",
            }
        else:
            raise AssertionError(operation)
        return subprocess.CompletedProcess(command, 0, json.dumps(response), "")


def test_powershell_provider_requires_exact_target_and_backup_before_apply(
    tmp_path: Path,
) -> None:
    target = "11111111-2222-3333-4444-555555555555"
    runner = FakePowerShellRunner()
    provider = PowerShellGroupPolicyWriteProvider(
        enabled=True,
        domain="example.test",
        authorized_targets=(target,),
        backup_dir=tmp_path / "backups",
        runner=runner,
        platform_name="nt",
    )
    plan = GroupPolicyChangePlan(
        action="set_registry_value",
        target=target,
        changes={
            "registry_values": [
                {
                    "key": "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
                    "value_name": "WUServer",
                    "value": "https://wsus.example.test:8443/'unsafe",
                    "type": "String",
                }
            ]
        },
        actor="pytest",
        reason="provider contract",
    )

    preview = provider.dry_run(plan)
    assert preview["blocked_reasons"] == []
    backup_reference = provider.backup(plan)
    applied = provider.apply(plan, backup_reference)
    rolled_back = provider.rollback(backup_reference)

    assert applied["applied_count"] == 1
    assert rolled_back["restored"] is True
    assert [request["operation"] for request in runner.requests] == [
        "probe",
        "backup",
        "apply",
        "rollback",
    ]
    assert all("unsafe" not in " ".join(command) for command in runner.commands)
    transaction_id = backup_reference.removeprefix("gpo-backup:").partition(":")[0]
    manifest = json.loads(
        (tmp_path / "backups" / transaction_id / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["target"] == target
    assert manifest["backup_id"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    (tmp_path / "backups" / transaction_id / "manifest.json").write_text(
        json.dumps({**manifest, "target": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}),
        encoding="utf-8",
    )
    with pytest.raises(GroupPolicyProviderError, match="manifest digest mismatch"):
        provider.rollback(backup_reference)


def test_powershell_provider_blocks_unauthorized_and_ambiguous_changes(tmp_path: Path) -> None:
    provider = PowerShellGroupPolicyWriteProvider(
        enabled=True,
        domain="example.test",
        authorized_targets=("11111111-2222-3333-4444-555555555555",),
        backup_dir=tmp_path / "backups",
        runner=FakePowerShellRunner(),
        platform_name="nt",
    )
    plan = GroupPolicyChangePlan(
        action="set_registry_value",
        target="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        changes={"WUServer": "https://example.test"},
        actor="pytest",
        reason="negative provider contract",
    )

    preview = provider.dry_run(plan)

    assert "group-policy-target-not-authorized" in preview["blocked_reasons"]
    assert "group-policy-changes-require-registry-values-array" in preview["blocked_reasons"]
    with pytest.raises(PermissionError, match="group-policy-target-not-authorized"):
        provider.backup(plan)
