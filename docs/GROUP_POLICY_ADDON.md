# Group Policy Addon

The Group Policy addon is adjacent to the WSUS protocol service and communicates only through the authenticated administrative API. It is read-only by default and currently has no enabled write provider.

The supported registry-policy inventory and version caveats are maintained in `docs/GROUP_POLICY_SETTINGS.md`. The Python provider contracts are in `wsus_research_server/group_policy_providers.py`; Active Directory/GPMC collection remains an external least-privilege PowerShell provider, while offline evidence is strictly validated in process.

## Evidence Flow

1. `Export-WSUSResearchGroupPolicyInventory.ps1` runs on an authorized domain management host using Microsoft's `ActiveDirectory` and `GroupPolicy` modules.
2. It inventories computer identities, GPO metadata, permissions, WMI-filter names, direct links, inheritance state, and Windows Update registry policy values.
3. Effective values requested for selected computers are calculated from `Get-GPInheritance` precedence and explicitly labeled for client-observation comparison.
4. `Get-WSUSResearchClientPolicyObservation.ps1` reads the controlled client's effective Windows Update policy registry values, including an evidence-backed empty result.
5. The PowerShell module imports both records. The server correlates directory and managed-host identities, persists intended and observed values, and materializes drift for SQL-backed queries.

## Safety

- Inventory imports are strict, bounded, audited, and transactional.
- Unresolved GPO/computer references roll back the complete import.
- Collection APIs use server-side pagination, search, filters, and sorting.
- Change dry-runs return warnings and blocked reasons. Commit returns HTTP 503 while the write provider is disabled.
- A future write provider must require explicit enablement, exact target authorization, `Backup-GPO` evidence, dry-run impact, `ShouldProcess`, audit, and rollback verification.

## Installation And Recovery

- Run the collector on a domain management host with the Microsoft `ActiveDirectory` and `GroupPolicy` modules. A least-privilege read account needs directory read access plus permission to read GPOs, links, permissions, and registry policy values.
- Generate RSoP on the selected controlled client with `gpresult /x`, retrieve the XML through an already authorized management channel, and supply its directory with `-RsopDirectory`. The collector never enables a remote firewall service for this path.
- Import inventory and client observations through the authenticated PowerShell module. Imports are transactional; retain the source JSON/XML and hashes for rollback to the prior evidence state.
- Recovery from a bad evidence import is database recovery, not domain rollback, because the addon performs no domain writes. Restore PostgreSQL from the validated backup or re-import the last accepted bounded evidence set.
- Do not grant GPO edit rights to the collector identity. A future write provider requires a separate, explicitly authorized identity and a successful `Backup-GPO` reference before commit.

## Live Verification

In a controlled example validation, the collector completed three read-only passes against an anonymized domain controller. Client-local RSoP evidence identified only the default domain policy as applied. No Windows Update registry policy was configured in the observed GPOs, and the example client had no effective WSUS policy registry values after rollback. Only the anonymized outcome is published; raw directory and RSoP artifacts remain private.
