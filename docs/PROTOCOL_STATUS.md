# Protocol Status

Machine-readable source of truth: `docs/protocol_status.json`.

Last verified: 2026-07-16.

## Working Prototype Result

The anonymized controlled client `WSUSLAB-SRV01 / 192.0.2.50`, running Windows Server 2019 build 17763, completed this workflow against `wsus.example.test / 192.0.2.10:8443`:

1. Received manifest-verified Microsoft offline metadata for KB4589208.
2. Evaluated applicability and returned one applicable update.
3. Obtained a local content location for an exact staged SHA-1 payload.
4. Downloaded the authentic Microsoft CAB as `NT AUTHORITY\SYSTEM` with result code 2 and HRESULT 0.
5. Installed the update with result code 2 and HRESULT 0.
6. Rebooted and completed CBS servicing.
7. Reported the package and hotfix as installed with no reboot pending.
8. No longer received KB4589208 from Microsoft Update or from the prototype applicability search.
9. Restored temporary policy, hosts, certificate, task, cache-backup, and snapshot state.

## Implemented Operations

- `GetConfig`
- `GetAuthorizationCookie`
- `GetCookie`
- `SyncUpdates`, including non-empty fixture metadata and cached-ID incremental behavior
- `RefreshCache` as an automated fixture contract; not live-observed
- `GetExtendedUpdateInfo`
- `GetFileLocations`
- Content `GET`, `HEAD`, and single byte ranges
- `ReportEventBatch` capture and acknowledgement

## Additional Client Validation

Five independent disposable clients completed cold and warm managed-server scans: Windows Server 2016, 2022, and 2025, Windows 10 Enterprise LTSC 2021, and Windows 11 Enterprise 25H2. Together with the Server 2019 end-to-end client, the validated matrix covers client protocol versions 1.40, 2.0, 2.32, 2.50, and 2.90. Every selected SOAP exchange returned HTTP 200 and every disposable-client run verified policy, hosts, and certificate rollback. Exact validated builds and support boundaries are published in `docs/COMPATIBILITY.md`; internal capture fixtures are not included in the runtime distribution.

## Compatibility Boundary

This is a successful six-build research prototype with one end-to-end update installation. It is not a general WSUS replacement. Compatibility is claimed only for the exact builds in `docs/COMPATIBILITY.md`; replica downstream-server workflows remain unimplemented. MS-WSUSSS metadata synchronization is a separate, explicitly invoked capability.

## Provenance Boundary

Core, extended, and localized update fragments came from a hash-verified Microsoft offline scan package. The update payload came from the Microsoft Update Catalog and retained its original SHA-1. Approval, deployment IDs, local URLs, and prototype cookies are explicitly prototype-owned and are not represented as Microsoft-origin state.
