# Group Policy Write Provider

The Group Policy addon is read-only by default. Its optional Windows GPMC provider is a
production-test feature for bounded registry-based policy edits to pre-authorized GPOs. It is
not enabled in the example lab configuration and has not yet completed a controlled-domain
mutation test.

## Microsoft Contract

The provider follows the Microsoft GroupPolicy module contract:

- `Backup-GPO -Guid -Path -Domain` creates the required pre-change backup and returns a backup
  ID distinct from the GPO ID.
- `Set-GPRegistryValue -Guid -Key -ValueName -Value -Type` configures a registry-based policy
  setting.
- `Remove-GPRegistryValue -Guid -Key -ValueName` removes a policy setting from the GPO; it does
  not delete the existing client registry value.
- `Restore-GPO -BackupId -Path -Domain` restores the exact backup selected by its backup ID.

References:

- https://learn.microsoft.com/en-us/powershell/module/grouppolicy/backup-gpo
- https://learn.microsoft.com/en-us/powershell/module/grouppolicy/set-gpregistryvalue
- https://learn.microsoft.com/en-us/powershell/module/grouppolicy/remove-gpregistryvalue
- https://learn.microsoft.com/en-us/powershell/module/grouppolicy/restore-gpo
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-backup-restore

## Enablement

All settings below are required to opt in:

```text
WSUS_RESEARCH_GROUP_POLICY_WRITE_ENABLED=true
WSUS_RESEARCH_GROUP_POLICY_DOMAIN=example.com
WSUS_RESEARCH_GROUP_POLICY_SERVER=dc01.example.com
WSUS_RESEARCH_GROUP_POLICY_BACKUP_DIR=D:\WSUSResearch\GpoBackups
WSUS_RESEARCH_GROUP_POLICY_AUTHORIZED_TARGETS=GUID_1,GUID_2
```

The service account needs the minimum AD/GPMC rights required to read, back up, edit, and restore
only the listed GPOs. It must not be a Domain Administrator. Protect the backup directory from
patch administrators and include it in encrypted backup policy.

## Supported Write Shape

Only `set_registry_value` and `remove_registry_value` are supported. The target must be a GPO
GUID in the configured allowlist. Set requests use this shape:

```json
{
  "action": "set_registry_value",
  "target": "11111111-2222-3333-4444-555555555555",
  "changes": {
    "registry_values": [
      {
        "key": "HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate",
        "value_name": "WUServer",
        "value": "https://wsus.example.com:8531",
        "type": "String"
      }
    ]
  },
  "actor": "compatibility-field-ignored",
  "reason": "CHG012345: point pilot clients at the approved service"
}
```

Accepted registry types are `String`, `ExpandString`, `Binary`, `DWord`, `MultiString`, and
`QWord`. A request may contain at most 50 values and 64 KiB of change data. Values are passed to
a constant PowerShell program through a bounded JSON file; request values are never interpolated
into PowerShell source.

## Transaction Flow

1. `POST /api/v1/group-policy/changes/dry-run` validates the shape and allowlist and resolves the
   target with `Get-GPO`. No mutation occurs.
2. `POST /api/v1/group-policy/changes` repeats the preview and creates a durable transaction.
3. The server runs `Backup-GPO`, verifies the returned GPO and backup IDs, and stores an internal
   `gpo-backup:<transaction>` reference plus manifest.
4. The server applies the bounded registry edits.
5. If apply fails after backup, the server automatically invokes `Restore-GPO` with the exact
   backup ID. Restore failure is recorded as `rollback_failed` and is never reported as success.
6. `POST /api/v1/group-policy/changes/{id}/rollback` performs an authorized manual restore for a
   completed transaction.

Transaction history is available from `GET /api/v1/group-policy/changes` with server-side
pagination, search, filtering, and sorting. The authenticated principal is always the actor.
Dry-runs, blocked commits, commits, failures, automatic restores, and manual restores are written
to the hash-chained audit ledger.

## Unsupported And Pending

- GPO creation, deletion, links, link state, WMI filters, and security filters are blocked.
- Cross-domain restore and display-name targeting are blocked.
- The provider does not claim transactional atomicity across AD and SYSVOL. Backup/restore is the
  recovery mechanism exposed by Microsoft GPMC.
- Controlled-domain mutation, service-account delegation, AD replication observation, backup
  retention, and recovery-time testing remain required before production enablement.
