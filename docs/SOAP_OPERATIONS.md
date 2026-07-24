# SOAP Operations

Operation status and evidence links live in `docs/protocol_status.json`.

- `GetConfig`: minimal MS-WUSP-shaped configuration.
- `GetAuthorizationCookie`: prototype-owned opaque cookie in the documented envelope.
- `GetCookie`: prototype-owned state with bounded one-hour expiry.
- `SyncUpdates`: empty default or manifest-verified offline fixture; understands cached compact revision IDs.
- `RefreshCache`: maps update identity/revision pairs to compact fixture IDs.
- `GetExtendedUpdateInfo`: returns requested core, extended, and localized fragments with deterministic locale fallback.
- `GetFileLocations`: returns only explicitly enabled and exactly staged local content.
- `ReportEventBatch`: preserves raw payload and acknowledges receipt without asserting compliance.

Unknown actions return HTTP 501 with a SOAP fault containing `captured-not-implemented`. Malformed XML and DTD/entity declarations return HTTP 400 with `Client.InvalidXml`.
