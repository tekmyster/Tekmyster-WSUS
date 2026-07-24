# Protocol Notes

These notes summarize behavior documented by the current code and repository evidence. See [PROTOCOL_STATUS.md](PROTOCOL_STATUS.md) and `docs/protocol_status.json` for the detailed source of truth.

## Implemented SOAP Operations

- `GetConfig`
- `GetAuthorizationCookie`
- `GetCookie`
- `SyncUpdates`
- `RefreshCache`
- `GetExtendedUpdateInfo`
- `GetFileLocations`
- `ReportEventBatch`

## Content Serving

The server supports content `GET`, `HEAD`, and single byte-range requests for exact staged files. Content locations are emitted only for explicitly enabled staged files.

## Unsupported Or Incomplete Protocol Areas

- Replica/downstream synchronization.
- Broad update class coverage, including drivers, feature upgrades, express packages, uninstall actions, and third-party updates.
- Broad supersedence and approval conflict parity.
- General WUA behavior outside the documented compatibility matrix.

Unknown SOAP actions are captured and receive an explicit not-implemented fault. XML containing DTD/entity declarations or malformed XML is rejected.
