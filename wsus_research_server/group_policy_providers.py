from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, NoReturn, Protocol, runtime_checkable

from pydantic import ValidationError

from .schemas import GroupPolicyChangePlan, GroupPolicyInventoryImport

MAX_INVENTORY_BYTES = 64 * 1024 * 1024
MAX_CHANGE_BYTES = 64 * 1024
MAX_REGISTRY_VALUES = 50
SUPPORTED_WRITE_ACTIONS = frozenset({"set_registry_value", "remove_registry_value"})
SUPPORTED_REGISTRY_TYPES = frozenset(
    {"String", "ExpandString", "Binary", "DWord", "MultiString", "QWord"}
)


class GroupPolicyProviderError(ValueError):
    pass


@dataclass(frozen=True)
class GroupPolicyProviderDescriptor:
    provider_id: str
    source_type: Literal["active-directory", "ldap", "gpmc", "offline-fixture"]
    read_only: bool
    evidence_state: str


@runtime_checkable
class GroupPolicyInventoryProvider(Protocol):
    descriptor: GroupPolicyProviderDescriptor

    def collect(self) -> dict[str, Any]: ...


@runtime_checkable
class GroupPolicyWriteProvider(Protocol):
    enabled: bool
    provider_id: str

    def dry_run(self, plan: GroupPolicyChangePlan) -> dict[str, Any]: ...

    def backup(self, plan: GroupPolicyChangePlan) -> str: ...

    def apply(self, plan: GroupPolicyChangePlan, backup_reference: str) -> dict[str, Any]: ...

    def rollback(self, backup_reference: str) -> dict[str, Any]: ...


class OfflineGroupPolicyInventoryProvider:
    descriptor = GroupPolicyProviderDescriptor(
        provider_id="offline-group-policy-inventory-v1",
        source_type="offline-fixture",
        read_only=True,
        evidence_state="fixture-validated",
    )

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def collect(self) -> dict[str, Any]:
        try:
            size = self.path.stat().st_size
        except OSError as exc:
            raise GroupPolicyProviderError(f"cannot read inventory: {exc}") from exc
        if size > MAX_INVENTORY_BYTES:
            raise GroupPolicyProviderError(
                f"inventory exceeds the {MAX_INVENTORY_BYTES}-byte provider limit"
            )
        try:
            model = GroupPolicyInventoryImport.model_validate_json(
                self.path.read_text(encoding="utf-8")
            )
        except (OSError, UnicodeError, ValidationError) as exc:
            raise GroupPolicyProviderError(f"invalid group policy inventory: {exc}") from exc
        return model.model_dump(mode="json")


class DisabledGroupPolicyWriteProvider:
    enabled = False
    provider_id = "disabled-group-policy-write-v1"
    blocked_reason = "group-policy-write-provider-disabled"

    def dry_run(self, plan: GroupPolicyChangePlan) -> dict[str, Any]:
        return {
            "dry_run": True,
            "action": plan.action,
            "target": plan.target,
            "warnings": [],
            "blocked_reasons": [self.blocked_reason],
            "write_enabled": False,
            "provider_id": self.provider_id,
        }

    def backup(self, plan: GroupPolicyChangePlan) -> str:
        self._raise_disabled()

    def apply(self, plan: GroupPolicyChangePlan, backup_reference: str) -> dict[str, Any]:
        self._raise_disabled()

    def rollback(self, backup_reference: str) -> dict[str, Any]:
        self._raise_disabled()

    def _raise_disabled(self) -> NoReturn:
        raise PermissionError(self.blocked_reason)


class PowerShellGroupPolicyWriteProvider:
    """Opt-in GPMC provider with exact targeting and mandatory backup/restore evidence."""

    provider_id = "powershell-gpmc-registry-policy-v1"

    def __init__(
        self,
        *,
        enabled: bool,
        domain: str | None,
        authorized_targets: tuple[str, ...],
        backup_dir: str | Path | None,
        server: str | None = None,
        executable: str = "powershell.exe",
        runner: Any = subprocess.run,
        platform_name: str | None = None,
    ) -> None:
        self.configured_enabled = enabled
        self.domain = domain.strip().lower() if domain else None
        self.server = server.strip() if server else None
        self.backup_dir = Path(backup_dir).resolve() if backup_dir else None
        self.executable = executable
        self._runner = runner
        self._platform_name = platform_name or os.name
        self._authorized_targets = frozenset(
            normalized
            for target in authorized_targets
            if (normalized := _normalize_guid(target)) is not None
        )
        self.enabled = bool(
            enabled
            and self._platform_name == "nt"
            and self.domain
            and self.backup_dir
            and self._authorized_targets
        )

    @property
    def authorized_target_count(self) -> int:
        return len(self._authorized_targets)

    def dry_run(self, plan: GroupPolicyChangePlan) -> dict[str, Any]:
        warnings: list[str] = []
        blocked = self._static_blocked_reasons(plan)
        if plan.backup_reference:
            warnings.append("client-supplied-backup-reference-will-be-ignored")
        target = _normalize_guid(plan.target) or plan.target
        result: dict[str, Any] = {
            "dry_run": True,
            "action": plan.action,
            "target": target,
            "warnings": warnings,
            "blocked_reasons": blocked,
            "write_enabled": self.enabled,
            "provider_id": self.provider_id,
            "requires_backup": True,
            "authorized_target": target in self._authorized_targets,
        }
        if blocked:
            return result
        try:
            probe = self._invoke({"operation": "probe", "target": target})
        except GroupPolicyProviderError:
            result["blocked_reasons"] = ["group-policy-provider-probe-failed"]
            return result
        result["resolved_target"] = probe
        result["affected_gpo_count"] = 1
        return result

    def backup(self, plan: GroupPolicyChangePlan) -> str:
        self._require_allowed(plan)
        assert self.backup_dir is not None
        target = _normalize_guid(plan.target)
        assert target is not None
        transaction_id = uuid.uuid4().hex
        transaction_dir = (self.backup_dir / transaction_id).resolve()
        if transaction_dir.parent != self.backup_dir:
            raise GroupPolicyProviderError("invalid backup transaction path")
        gpmc_dir = transaction_dir / "gpmc"
        gpmc_dir.mkdir(parents=True, exist_ok=False)
        response = self._invoke(
            {
                "operation": "backup",
                "target": target,
                "backup_path": str(gpmc_dir),
                "comment": f"WSUS Research change for {plan.actor}: {plan.reason[:512]}",
            }
        )
        if not any(gpmc_dir.iterdir()):
            raise GroupPolicyProviderError("Backup-GPO produced no backup artifacts")
        backup_id = _normalize_guid(str(response.get("backup_id", "")))
        gpo_id = _normalize_guid(str(response.get("gpo_id", "")))
        if backup_id is None or gpo_id != target:
            raise GroupPolicyProviderError("Backup-GPO returned inconsistent identity evidence")
        manifest = {
            "schema_version": "wsus-research-gpo-backup-v1",
            "provider_id": self.provider_id,
            "created_at": _utc_now(),
            "transaction_id": transaction_id,
            "target": target,
            "domain": self.domain,
            "server": self.server,
            "backup_id": backup_id,
            "backup_path": str(gpmc_dir),
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        (transaction_dir / "manifest.json").write_bytes(manifest_bytes)
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        return f"gpo-backup:{transaction_id}:{manifest_sha256}"

    def apply(self, plan: GroupPolicyChangePlan, backup_reference: str) -> dict[str, Any]:
        self._require_allowed(plan)
        manifest = self._load_manifest(backup_reference)
        target = _normalize_guid(plan.target)
        if manifest["target"] != target or manifest["domain"] != self.domain:
            raise GroupPolicyProviderError("backup identity does not match requested GPO")
        result = self._invoke(
            {
                "operation": "apply",
                "target": target,
                "action": plan.action,
                "changes": plan.changes,
            }
        )
        return {
            "provider_id": self.provider_id,
            "target": target,
            "backup_reference": backup_reference,
            "completed_at": _utc_now(),
            **result,
        }

    def rollback(self, backup_reference: str) -> dict[str, Any]:
        if not self.enabled:
            raise PermissionError("group-policy-write-provider-disabled")
        manifest = self._load_manifest(backup_reference)
        target = str(manifest["target"])
        if target not in self._authorized_targets:
            raise PermissionError("group-policy-target-not-authorized")
        result = self._invoke(
            {
                "operation": "rollback",
                "target": target,
                "backup_id": manifest["backup_id"],
                "backup_path": manifest["backup_path"],
            }
        )
        return {
            "provider_id": self.provider_id,
            "target": target,
            "backup_reference": backup_reference,
            "completed_at": _utc_now(),
            **result,
        }

    def _static_blocked_reasons(self, plan: GroupPolicyChangePlan) -> list[str]:
        blocked: list[str] = []
        if not self.configured_enabled:
            blocked.append("group-policy-write-provider-disabled")
        if self._platform_name != "nt":
            blocked.append("group-policy-write-requires-windows")
        if not self.domain:
            blocked.append("group-policy-domain-not-configured")
        if self.backup_dir is None:
            blocked.append("group-policy-backup-directory-not-configured")
        if not self._authorized_targets:
            blocked.append("group-policy-authorized-targets-empty")
        target = _normalize_guid(plan.target)
        if target is None:
            blocked.append("group-policy-target-must-be-guid")
        elif target not in self._authorized_targets:
            blocked.append("group-policy-target-not-authorized")
        if plan.action not in SUPPORTED_WRITE_ACTIONS:
            blocked.append("group-policy-action-not-supported-by-provider")
        blocked.extend(_validate_registry_changes(plan))
        return list(dict.fromkeys(blocked))

    def _require_allowed(self, plan: GroupPolicyChangePlan) -> None:
        blocked = self._static_blocked_reasons(plan)
        if blocked:
            raise PermissionError(",".join(blocked))

    def _load_manifest(self, backup_reference: str) -> dict[str, Any]:
        if not backup_reference.startswith("gpo-backup:"):
            raise GroupPolicyProviderError("invalid GPO backup reference")
        reference = backup_reference.removeprefix("gpo-backup:")
        transaction_id, separator, expected_sha256 = reference.partition(":")
        if len(transaction_id) != 32 or any(ch not in "0123456789abcdef" for ch in transaction_id):
            raise GroupPolicyProviderError("invalid GPO backup reference")
        if (
            not separator
            or len(expected_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        ):
            raise GroupPolicyProviderError("invalid GPO backup manifest digest")
        assert self.backup_dir is not None
        transaction_dir = (self.backup_dir / transaction_id).resolve()
        if transaction_dir.parent != self.backup_dir:
            raise GroupPolicyProviderError("GPO backup reference escapes backup root")
        manifest_path = transaction_dir / "manifest.json"
        try:
            manifest_bytes = manifest_path.read_bytes()
            observed_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
            if not hmac.compare_digest(expected_sha256, observed_sha256):
                raise GroupPolicyProviderError("GPO backup manifest digest mismatch")
            manifest = json.loads(manifest_bytes)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise GroupPolicyProviderError("GPO backup manifest is unavailable or invalid") from exc
        required = {"schema_version", "provider_id", "target", "domain", "backup_id", "backup_path"}
        if not isinstance(manifest, dict) or not required.issubset(manifest):
            raise GroupPolicyProviderError("GPO backup manifest is incomplete")
        backup_path = Path(str(manifest["backup_path"])).resolve()
        if backup_path.parent != transaction_dir or backup_path.name != "gpmc":
            raise GroupPolicyProviderError("GPO backup manifest path is outside its transaction")
        if (
            manifest["schema_version"] != "wsus-research-gpo-backup-v1"
            or manifest["provider_id"] != self.provider_id
            or _normalize_guid(str(manifest["target"])) is None
            or _normalize_guid(str(manifest["backup_id"])) is None
        ):
            raise GroupPolicyProviderError("GPO backup manifest identity is invalid")
        manifest["target"] = _normalize_guid(str(manifest["target"]))
        manifest["backup_id"] = _normalize_guid(str(manifest["backup_id"]))
        manifest["backup_path"] = str(backup_path)
        return manifest

    def _invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        if self.backup_dir is None:
            raise GroupPolicyProviderError("group policy backup root is not configured")
        request_dir = self.backup_dir / ".requests"
        request_dir.mkdir(parents=True, exist_ok=True)
        request_path = request_dir / f"{uuid.uuid4().hex}.json"
        payload = {**request, "domain": self.domain, "server": self.server}
        encoded = json.dumps(payload, sort_keys=True).encode("utf-8")
        if len(encoded) > MAX_CHANGE_BYTES:
            raise GroupPolicyProviderError("group policy provider request exceeds size limit")
        request_path.write_bytes(encoded)
        safe_environment_names = {
            "COMSPEC",
            "PATH",
            "PATHEXT",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PSMODULEPATH",
            "SYSTEMDRIVE",
            "SYSTEMROOT",
            "TEMP",
            "TMP",
            "WINDIR",
        }
        environment = {
            key: value for key, value in os.environ.items() if key.upper() in safe_environment_names
        }
        environment["WSUS_RESEARCH_GPO_REQUEST"] = str(request_path)
        try:
            completed = self._runner(
                [
                    self.executable,
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    _POWERSHELL_PROVIDER_SCRIPT,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
                env=environment,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise GroupPolicyProviderError(
                f"Group Policy PowerShell invocation failed: {type(exc).__name__}"
            ) from exc
        finally:
            request_path.unlink(missing_ok=True)
        if int(completed.returncode) != 0:
            detail = _bounded_error(str(completed.stderr))
            raise GroupPolicyProviderError(f"Group Policy provider command failed: {detail}")
        try:
            response = json.loads(str(completed.stdout).strip())
        except json.JSONDecodeError as exc:
            raise GroupPolicyProviderError("Group Policy provider returned invalid JSON") from exc
        if not isinstance(response, dict):
            raise GroupPolicyProviderError("Group Policy provider returned an invalid result")
        return response


def _validate_registry_changes(plan: GroupPolicyChangePlan) -> list[str]:
    if plan.action not in SUPPORTED_WRITE_ACTIONS:
        return []
    if set(plan.changes) != {"registry_values"}:
        return ["group-policy-changes-require-registry-values-array"]
    values = plan.changes.get("registry_values")
    if not isinstance(values, list) or not values or len(values) > MAX_REGISTRY_VALUES:
        return ["group-policy-registry-values-count-invalid"]
    errors: list[str] = []
    for item in values:
        if not isinstance(item, dict):
            errors.append("group-policy-registry-value-invalid")
            continue
        expected = {"key", "value_name"}
        if plan.action == "set_registry_value":
            expected.update({"value", "type"})
        if set(item) != expected:
            errors.append("group-policy-registry-value-fields-invalid")
            continue
        key = item.get("key")
        value_name = item.get("value_name")
        if (
            not isinstance(key, str)
            or not 1 <= len(key) <= 1024
            or not key.upper().startswith(
                ("HKLM\\", "HKCU\\", "HKEY_LOCAL_MACHINE\\", "HKEY_CURRENT_USER\\")
            )
        ):
            errors.append("group-policy-registry-key-invalid")
        if not isinstance(value_name, str) or not 1 <= len(value_name) <= 256:
            errors.append("group-policy-registry-value-name-invalid")
        if plan.action == "set_registry_value":
            value_type = item.get("type")
            value = item.get("value")
            if value_type not in SUPPORTED_REGISTRY_TYPES:
                errors.append("group-policy-registry-type-invalid")
            elif not _registry_value_matches_type(str(value_type), value):
                errors.append("group-policy-registry-value-type-mismatch")
    if len(json.dumps(plan.changes, sort_keys=True).encode("utf-8")) > MAX_CHANGE_BYTES:
        errors.append("group-policy-changes-exceed-size-limit")
    return list(dict.fromkeys(errors))


def _registry_value_matches_type(value_type: str, value: Any) -> bool:
    if value_type in {"String", "ExpandString"}:
        return isinstance(value, str) and len(value) <= 32768
    if value_type == "DWord":
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFFFFFF
    if value_type == "QWord":
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and 0 <= value <= 0x7FFFFFFFFFFFFFFF
        )
    if value_type == "MultiString":
        return isinstance(value, list) and all(
            isinstance(item, str) and len(item) <= 32768 for item in value
        )
    if value_type == "Binary":
        return isinstance(value, list) and all(
            isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255
            for item in value
        )
    return False


def _normalize_guid(value: str) -> str | None:
    try:
        return str(uuid.UUID(value.strip().strip("{}"))).lower()
    except (AttributeError, ValueError):
        return None


def _bounded_error(value: str) -> str:
    compact = " ".join(value.split())
    return compact[:1000] or "unknown PowerShell error"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


_POWERSHELL_PROVIDER_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$request = Get-Content -Raw -LiteralPath $env:WSUS_RESEARCH_GPO_REQUEST | ConvertFrom-Json
Import-Module GroupPolicy -ErrorAction Stop

function Add-ProviderLocation([hashtable]$Params) {
    $Params.Domain = [string]$request.domain
    if ($request.server) { $Params.Server = [string]$request.server }
    $Params.ErrorAction = 'Stop'
}

switch ([string]$request.operation) {
    'probe' {
        $params = @{ Guid = [Guid]$request.target }
        Add-ProviderLocation $params
        $gpo = Get-GPO @params
        $result = [ordered]@{
            target = ([Guid]$gpo.Id).ToString()
            display_name = [string]$gpo.DisplayName
            domain = [string]$gpo.DomainName
            modification_time = $gpo.ModificationTime.ToUniversalTime().ToString('o')
            status = [string]$gpo.GpoStatus
        }
    }
    'backup' {
        $params = @{
            Guid = [Guid]$request.target
            Path = [string]$request.backup_path
            Comment = [string]$request.comment
            Confirm = $false
        }
        Add-ProviderLocation $params
        $backup = Backup-GPO @params
        $result = [ordered]@{
            backup_id = ([Guid]$backup.Id).ToString()
            gpo_id = ([Guid]$backup.GpoId).ToString()
            display_name = [string]$backup.DisplayName
            domain = [string]$backup.DomainName
            creation_time = $backup.CreationTime.ToUniversalTime().ToString('o')
        }
    }
    'apply' {
        $applied = @()
        foreach ($change in @($request.changes.registry_values)) {
            $params = @{
                Guid = [Guid]$request.target
                Key = [string]$change.key
                ValueName = [string]$change.value_name
                Confirm = $false
            }
            Add-ProviderLocation $params
            if ([string]$request.action -eq 'set_registry_value') {
                $params.Value = $change.value
                $params.Type = [string]$change.type
                $null = Set-GPRegistryValue @params
            }
            elseif ([string]$request.action -eq 'remove_registry_value') {
                $null = Remove-GPRegistryValue @params
            }
            else {
                throw "Unsupported Group Policy provider action"
            }
            $applied += [ordered]@{
                key = [string]$change.key
                value_name = [string]$change.value_name
                action = [string]$request.action
            }
        }
        $result = [ordered]@{ applied_registry_values = @($applied); applied_count = $applied.Count }
    }
    'rollback' {
        $params = @{
            BackupId = [Guid]$request.backup_id
            Path = [string]$request.backup_path
            Confirm = $false
        }
        Add-ProviderLocation $params
        $gpo = Restore-GPO @params
        $result = [ordered]@{
            restored = $true
            backup_id = ([Guid]$request.backup_id).ToString()
            target = ([Guid]$gpo.Id).ToString()
            display_name = [string]$gpo.DisplayName
        }
    }
    default { throw "Unsupported Group Policy provider operation" }
}

$result | ConvertTo-Json -Depth 10 -Compress
"""
