# WSUS Protocol and Data-Pipeline Implementation Guide

This guide describes how this application connects to a Microsoft Update/WSUS-compatible upstream, turns upstream metadata into manageable Update Services state, and serves Windows Update Agent (WUA) clients. It is intended for developers who need to understand, extend, or independently reproduce the architecture.

The project is independent from Microsoft and is not Microsoft certified. Protocol compatibility is limited to the builds and operations in `COMPATIBILITY.md` and `PROTOCOL_STATUS.md`.

## Purpose: document the missing implementation layer

Microsoft publishes the MS-WUSP and MS-WSUSSS wire contracts, conceptual phases, message shapes, and abstract data models. Those specifications intentionally permit implementation-specific storage and management behavior, and the server-server overview excludes the update-metadata and update-content formats from its scope. They do not provide a build recipe for turning the protocols into a complete update service.

This guide concentrates on that missing layer:

- the exact orchestration used by this server around the protocol operations;
- the durable schema boundaries and conversion from upstream evidence to a client-serving catalog;
- compact revision identity stability and incremental catalog behavior;
- how groups, inherited approvals, deadlines, dependency closure, and declines become per-client deployments;
- how observed WUA identities are reconciled into a computer record;
- when a content URL is safe to disclose and when bytes are safe to serve;
- how asynchronous WUA reports become bounded compliance facts;
- retry, cancellation, partial-import, recovery, and audit behavior;
- behavior observed across the project's validated Windows builds where real WUA call patterns vary.

This is not a substitute for the Microsoft schemas. Use it beside the official [MS-WUSP client-server specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wusp/b8a2ad1d-11c4-4b64-a2cc-12771fcb079b), [MS-WSUSSS server-server specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/da426d9b-c0e5-4d93-ac25-cce3cc7da9be), and [WSUS protocol overview](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusod/81f4d6b5-b197-4fa9-9936-f370fd6517b1).

### Evidence labels

| Label | Meaning |
|---|---|
| **Microsoft-defined** | Wire contract, operation, field, or conceptual phase defined by a Microsoft Open Specification |
| **Project-observed** | Behavior captured from an actual WUA or Microsoft Update exchange and retained in evidence/golden fixtures |
| **Application-owned** | A deliberate design used by this Python implementation; it must not be represented as native Microsoft WSUS behavior |
| **Inference** | A bounded conclusion drawn from multiple observations; it remains subject to additional client validation |

When reproducing the server, keep those labels in code comments, tests, evidence records, and documentation. Passing a schema test proves shape; it does not prove Microsoft-origin semantics or Windows compatibility.

### Implementation-gap ledger

| Question left to an implementer | Resolution in this application | Evidence/source |
|---|---|---|
| How is protocol state persisted? | Transactional SQLite/PostgreSQL domains for raw synchronization metadata, projected updates/files, clients/identifiers, groups, approvals, jobs, reports, and anchors | Application-owned schema and migrations |
| When is an upstream anchor safe to commit? | Only after every bounded batch in that phase is parsed, persisted, projected, summarized, and the run completes | Application-owned failure/recovery contract |
| How are repeated upstream revisions handled? | Stable `(UpdateID, RevisionNumber)` identities are reused; only unknown identities fetch full metadata | Application-owned incremental import, verified by integration tests |
| How do approvals become a WUA catalog? | Resolve the requesting client’s group lineage, rank effective decisions, apply global declines, and add dependency closure at request time | Application-owned policy projection |
| What identity represents a computer? | Start with transport address, then retain WUA client ID, DNS name, reporting computer ID, directory identifiers, and explicit merge/separate evidence | Project-observed inputs plus application-owned identity model |
| What does a successful approval mean? | Administrative policy only; scan, applicability, download, install, reboot, and reporting remain distinct evidence states | Microsoft phase model plus project-observed end-to-end behavior |
| When may content be returned? | Reauthorize per client at URL generation and byte serving; require selection/approval and mode-specific readiness | Application-owned least-privilege gate |
| How do raw WUA events become compliance? | Retain all bounded reports, but promote only recognized update GUID/state evidence | Application-owned evidence qualification |
| How are WUA-version differences handled? | Preserve validation evidence per tested build and implement only observed/defined operation variants | Published compatibility matrix and internal controlled validation records |

## 1. Keep the three planes separate

```text
                          CONTROL PLANE
 Administrator/WebUI ─── REST /api/v1 ─── roles, scopes, options,
                                           groups, approvals, jobs
                                                │
                                                ▼
 UPSTREAM PLANE                         DURABLE STORE                    CLIENT PLANE
 Microsoft Update ─ MS-WSUSSS SOAP ─► metadata/catalog ◄─ MS-WUSP SOAP ─ Windows WUA
 Microsoft content ─ HTTP(S) fetch ──► content files ───── HTTP(S) ────► Windows WUA
```

| Plane | Caller | Protocol | Purpose |
|---|---|---|---|
| Upstream synchronization | This server | MS-WSUSSS SOAP over HTTP(S) | Discover categories/revisions and import Microsoft update metadata |
| Windows client service | Windows Update Agent | MS-WUSP SOAP over HTTP(S) | Register, receive approved metadata, obtain content locations, and report state |
| Administration | WebUI or developer integration | Authenticated JSON REST | Configure synchronization, groups, approvals, content, and reporting |

The server never pushes an update to WUA. WUA initiates scan, metadata, content, and reporting connections. Administrative approval changes what WUA is offered on its next scan; it does not initiate installation.

## 2. Runtime topology and code ownership

One Python process owns two listeners and a shared service container:

- The WSUS listener uses `ResearchHTTPServer` and `WSUSResearchHandler` from `wsus_research_server/app.py`. It serves WUA SOAP endpoints, `/Content/*`, and the WebUI.
- The administrative listener uses FastAPI/Uvicorn from `wsus_research_server/admin_asgi.py`. It exposes the canonical `/api/v1` API.
- Both listeners share `Services`, `Store`, `OfflineCatalog`, synchronization providers, schedulers, settings, identity, and plugin registries.

Primary implementation map:

| Responsibility | File | Important entry points |
|---|---|---|
| Process, listeners, transport guards | `wsus_research_server/app.py` | `build_services`, `ResearchRequestHandler._handle`, `main` |
| Upstream MS-WSUSSS client | `wsus_research_server/synchronization.py` | `ReferenceSynchronizationProbe.probe`, `extract_synchronization_metadata` |
| Scheduled/import synchronization | `wsus_research_server/autonomous_sync.py` | `_run_cycle`, `_run_phase`, `_run_phase_with_retry` |
| Catalog representation | `wsus_research_server/offline_catalog.py` | `OfflineCatalog.load`, `merge_synchronization_records` |
| WUA MS-WUSP SOAP server | `wsus_research_server/plugins_builtin/soap_scaffold.py` | `handle_soap` and operation handlers |
| Update content server/cache | `wsus_research_server/plugins_builtin/content_stub.py` | `serve_content`, `_relay_and_cache` |
| Persistence and policy resolution | `wsus_research_server/store.py` | synchronization projection, groups, approvals, content authorization, compliance |
| Administrative contract | `wsus_research_server/rest_api.py` | route registration and JSON handlers |

## 3. Startup and dependency wiring

`build_services()` performs the composition:

1. Load and validate settings.
2. Open the SQLite lab store or PostgreSQL production store and run migrations.
3. Load a manifest-verified offline fixture when configured.
4. Load persisted synchronized metadata and merge it into the in-memory `OfflineCatalog` projection.
5. Register deterministic WSUS plugins: transport health, SOAP service, content service, and WebUI.
6. Register the administrative REST routes.
7. Construct authentication, directory, synchronization, report, and job providers.
8. Start the WSUS HTTP(S) server and the separate FastAPI/Uvicorn admin listener.

Do not make SOAP handlers query an upstream service synchronously. Upstream synchronization populates durable local state first; WUA requests are answered from local catalog, approval, group, and content state.

## 4. Upstream server-to-server synchronization

### 4.1 Configuration

The main settings are:

```text
WSUS_RESEARCH_SYNCHRONIZATION_ENABLED=true
WSUS_RESEARCH_SYNCHRONIZATION_UPSTREAM_URL=https://sws.update.microsoft.com
WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_NAME=<stable-name>
WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_GUID=<stable-guid>
WSUS_RESEARCH_SYNCHRONIZATION_PROTOCOL_VERSION=1.20
WSUS_RESEARCH_SYNCHRONIZATION_MAX_REVISIONS=150000
WSUS_RESEARCH_SYNCHRONIZATION_TIMEOUT_SECONDS=300
WSUS_RESEARCH_SYNCHRONIZATION_PROXY_URL=<optional-explicit-proxy>
```

The upstream URL must have an explicitly allowed host and port, no embedded credentials, query, fragment, or path. HTTPS uses normal certificate validation. Proxy tunneling is explicit; redirect and response sizes are bounded.

### 4.2 Synchronization transaction

`ReferenceSynchronizationProbe.probe()` performs this sequence:

| Order | Service path | SOAP operation | Result used by the next step |
|---:|---|---|---|
| 1 | `/ServerSyncWebService/ServerSyncWebService.asmx` | `GetAuthConfig` | Confirms upstream server-sync service behavior |
| 2 | `/DssAuthWebService/DssAuthWebService.asmx` | `GetAuthorizationCookie` | `PlugInId` and `CookieData` for the downstream-server identity |
| 3 | `/ServerSyncWebService/ServerSyncWebService.asmx` | `GetCookie` | Synchronization `Expiration` and `EncryptedData` |
| 4 | `/ServerSyncWebService/ServerSyncWebService.asmx` | `GetConfigData` | Configuration anchor and upstream maximum updates per request |
| 5 | `/ServerSyncWebService/ServerSyncWebService.asmx` | `GetRevisionIdList` | Revision identities and next synchronization anchor |
| 6 | `/ServerSyncWebService/ServerSyncWebService.asmx` | `GetUpdateData` | Full update/category metadata in upstream-sized batches |
| 7, optional | `/ServerSyncWebService/ServerSyncWebService.asmx` | `GetDeployments` | Upstream deployment state; not used by the normal autonomous import |

Each request is a SOAP 1.1 XML envelope with `Content-Type: text/xml; charset=utf-8` and a quoted `SOAPAction`. A non-200 response, malformed XML, oversized response, invalid cookie field, or cancellation terminates the current attempt.

### 4.3 Two import phases

`AutonomousSynchronizationProvider._run_cycle()` runs two independent phases:

1. **Configuration phase:** sends `GetConfig=true` without software filters. This imports category, product-family, product, classification, and detectoid configuration metadata.
2. **Software phase:** sends `GetConfig=false` with selected category GUIDs, classification GUIDs, and language LCIDs from durable synchronization options.

Both product/category and classification filters are required for a filtered software phase. Language filters require a compatible protocol version. A selected product family is expanded through its known descendants before it reaches the upstream filter.

The prior successful phase anchor is sent on the next run. Anchors are updated only after the entire phase completes, preventing a partial import from advancing durable synchronization state.

### 4.4 Batching, retries, and cancellation

- The upstream `MaxNumberOfUpdatesPerRequest` controls `GetUpdateData` batch size.
- The configured revision ceiling must be between 1 and 250,000.
- Already persisted `(UpdateID, RevisionNumber)` identities are skipped and counted as reused metadata.
- Projection buffers are flushed in groups of 500 records.
- Each phase receives up to three attempts: immediate, 5-second delay, then 30-second delay.
- A singleton run lock prevents overlapping synchronization cycles.
- Cancellation is checked between upstream requests, batches, phases, and reconciliation work.
- Runs left active by a process restart are marked failed during recovery.

### 4.5 Metadata parsing and validation

`extract_synchronization_metadata()` performs the trust-boundary conversion:

1. Parse the bounded SOAP response with DTD/entity input prohibited.
2. Index `ServerSyncUrlData` by the base64 file digest.
3. For each `ServerSyncUpdateData`, require an update GUID and revision number.
4. Accept inline `XmlUpdateBlob` or base64 `XmlUpdateBlobCompressed`.
5. For Cabinet metadata, require the `MSCF` signature, bounded compressed and declared-uncompressed sizes, exactly one contained file, safe extraction, exact declared size, and valid XML.
6. Confirm the payload `UpdateIdentity` matches the SOAP response identity.
7. Extract update type, category type, localized title/description, languages, creation date, deployability, categories, prerequisites, bundles, supersedence, and dependencies.
8. Extract content file name, expected bytes, primary SHA-1, optional SHA-256, and Microsoft content URL.
9. Generate a digest-derived staged name and SHA-256 of the normalized metadata payload.

Only SHA-1 primary file digests are accepted by the current projection because that is the identity used by the implemented WUA content exchange. Optional SHA-256 is retained for stronger content verification.

## 5. Durable population pipeline

The upstream response is not copied directly into UI tables. It passes through these layers:

```text
SOAP response
  → synchronization_metadata (raw normalized revision evidence)
  → category inventory and current revision selection
  → management_updates + update_content_files
  → relationship/category reconciliation
  → in-memory OfflineCatalog projection
  → group approval and client-specific response projection
```

### 5.1 Durable evidence layer

`append_synchronization_batch()` upserts each revision into `synchronization_metadata` with run ID, source, payload, digest, and evidence path. Non-`GetUpdateData` request/response XML and a SHA-256-addressed run summary are written under the synchronization evidence directory.

### 5.2 Management projection

Software records are projected into `management_updates`; file records are projected into `update_content_files`. Categories and detectoids remain in synchronization metadata/category inventory and are not displayed as ordinary installable updates.

The management projection contains stable update GUID, revision IDs/numbers, type, title, classification, products, languages, severity, arrival date, source/evidence state, decline/approval projection, relationship JSON, content selection, expected/downloaded bytes, and content readiness.

### 5.3 Reconciliation

After configuration and software phases complete, `reconcile_synchronization_relationships()`:

- resolves classification and product names from category GUIDs;
- records prerequisites, bundles, dependencies, and superseded updates;
- calculates leaf/non-leaf state;
- records unresolved references and parser warnings;
- updates supersedence state;
- runs automatic approval-rule reconciliation;
- optionally creates an explicit bounded automatic content job;
- refreshes the in-memory catalog used by WUA SOAP handlers.

This separation is important: ingestion proves what Microsoft sent; projection makes it manageable; reconciliation resolves relationships that may arrive in different batches or phases.

## 6. Groups, approvals, and what a client is offered

Client-visible metadata is computed at request time from local state.

1. Transport observation creates or refreshes a client record by source address.
2. `GetAuthorizationCookie` records WUA client ID and DNS name and applies a valid `TargetGroupName` to existing WSUS groups.
3. A client belongs to explicit groups plus `All Computers`; a client with no explicit group also belongs to `Unassigned Computers`.
4. Parent groups are included in the effective lineage.
5. Approval decisions are ranked by group depth, action, second-approval completion, expiry, and deadline.
6. A global decline overrides group approvals.
7. Approved updates bring required dependency metadata into the effective client catalog unless a dependency is globally declined.

The administrative Updates page can filter by group, applicability, operating system, build, product, classification, severity, and approval state. Those filters help an administrator choose updates; they are not substitutes for WUA detection rules. WUA evaluates the Microsoft applicability XML locally.

## 7. Windows Update Agent connection sequence

### 7.1 Client policy and network prerequisites

WUA is configured with policy values equivalent to:

```text
WUServer=https://update-services.example:8443
WUStatusServer=https://update-services.example:8443
UseWUServer=1
```

The client must trust the listener certificate, resolve the hostname, reach the listener, and be included in the server's client-address allowlist. The admin API is not used by WUA.

### 7.2 Transport boundary

For each WUA request the WSUS listener:

1. applies source-address allowlisting and rate limiting;
2. enforces the request-body byte ceiling before reading the body;
3. assigns `X-Correlation-ID` and records traffic classification;
4. recognizes WUA by user agent or SOAP action and updates client last-seen state;
5. resolves the exact registered plugin route;
6. rejects malformed XML and DTD/entity declarations;
7. records bounded request/capture evidence;
8. returns an implemented response or an explicit `Server.NotImplemented` SOAP fault.

### 7.3 MS-WUSP operation flow

| Typical order | Endpoint | Operation | Server behavior |
|---:|---|---|---|
| 1 | `/ClientWebService/client.asmx` | `GetConfig` | Advertises `SimpleTargeting`, service URL, request limits, protocol settings, and last-change time |
| 2 | `/SimpleAuthWebService/SimpleAuth.asmx` | `GetAuthorizationCookie` | Records client ID, DNS name, target group; returns a prototype-owned opaque authorization cookie |
| 3 | `/ClientWebService/client.asmx` | `GetCookie` | Returns a bounded one-hour prototype-owned synchronization cookie |
| 4 | `/ClientWebService/client.asmx` | `SyncUpdates` | Returns the client-specific effective catalog and deployment actions |
| 5, as needed | `/ClientWebService/client.asmx` | `RefreshCache` | Resolves update GUID/revision pairs to compact revision IDs and deployments |
| 6 | `/ClientWebService/client.asmx` | `GetExtendedUpdateInfo` | Returns requested core, extended, localized fragments and eligible file locations |
| 7 | `/ClientWebService/client.asmx` | `GetFileLocations` | Returns authorized local, relay, or Microsoft content URLs by digest |
| 8 | `/Content/{digest-derived-name}` or Microsoft URL | HTTP `GET`/`HEAD`/range | Transfers the update payload |
| 9 | `/ReportingWebService/ReportingWebService.asmx` | `ReportEventBatch` | Stores raw/parsed evidence and updates recognized inventory/compliance state |

Exact calls and order vary by Windows/WUA version. The validated build boundary is published in `docs/COMPATIBILITY.md`; raw traces remain controlled validation records outside the runtime distribution.

### 7.4 Incremental `SyncUpdates`

The client sends cached compact revision IDs and its last cookie. The server:

1. resolves effective approvals for the requesting client;
2. calculates the approved/dependency closure;
3. hashes approval state into an effective catalog identifier;
4. compares effective revision IDs with client cached IDs;
5. returns up to 200 new revisions with core XML;
6. returns cached revisions with changed deployment state without duplicating core XML;
7. returns cached revisions no longer in the effective catalog as out of scope;
8. sets `Truncated=true` and a continuation cookie when more records remain.

Deployment fields such as compact deployment ID, action, assigned state, deadline, and last-change time are application-owned policy. Core/extended/localized update fragments retain their source provenance.

### 7.5 Applicability ownership

WUA evaluates the applicability and installation rules embedded in update metadata against the local OS, architecture, installed components, registry, files, and servicing state. The server does not remotely calculate authoritative Windows applicability.

The server's `needed`, `installed`, `failed`, and related UI filters come from client reporting or explicitly imported evidence. If a client has not reported usable state, the honest state is `No Status`.

## 8. Content location and delivery

Metadata existence, download selection, approval, and content readiness are different states. A file URL is emitted only when the file belongs to an update that is selected, not declined, and effectively approved for the requesting client, including dependency closure.

| Mode | URL returned to WUA | Server behavior |
|---|---|---|
| `local` | This server's `/Content/{staged_name}` | File must already exist, match expected size/digest, be ready, and be authorized |
| `microsoft_update` | Allowlisted `download.windowsupdate.com` URL | Client downloads directly; client policy must permit Microsoft content access |
| `on_demand_cache` | This server's `/Content/{staged_name}` | On miss, server validates the Microsoft URL, streams to client and temporary cache, verifies exact bytes/digest, then atomically promotes the file |

Local content serving prevents path traversal, confines resolved paths to `content_dir`, enforces client/update authorization again, supports `GET`, `HEAD`, and a single byte range, and returns `416` for invalid ranges.

Explicit content jobs use temporary files, byte ceilings, allowlisted Microsoft hosts, redirect revalidation, expected size, SHA-1, optional SHA-256, and production signature checks before atomic promotion. Downloading content does not approve it.

## 9. Reporting and compliance population

`ReportEventBatch` is both retained as evidence and selectively translated:

- reporting `ComputerID` is attached as a client identifier;
- recognized OS build and processor architecture update client inventory;
- recognized update GUID/state pairs update `host_update_states`;
- reported pending-reboot state updates the host reboot flag;
- last scan/status timestamps and evidence state are updated;
- unrecognized events remain in raw/parsed report evidence without being promoted to compliance facts.

The reporting response acknowledges receipt. It does not by itself claim installation success; only recognized, identity-matched states become compliance rows.

## 10. Cookie and identity boundaries

The client-facing authorization and synchronization cookies are base64-encoded, application-owned opaque state with an issuer marker and expiry. They are not Microsoft tokens and must never be described as Microsoft-issued credentials.

The current client correlation begins with source address and is strengthened by WUA client ID, DNS name, reporting computer ID, directory identity, and administrator merge/separate decisions. A production reimplementation should preserve multiple identifiers and avoid treating an IP address as a permanent machine identity.

## 11. Security requirements for a compatible reimplementation

- Use separate WSUS and administrative listeners and policies.
- Require TLS for production client and administrative traffic.
- Allowlist upstream hosts and ports and validate TLS.
- Bound request bodies, SOAP responses, revision counts, batches, cabinets, extracted bytes, file downloads, and retained captures.
- Reject XML DTD and entity declarations before operation dispatch.
- Constrain Cabinet extraction and content paths to temporary/configured roots.
- Validate content URLs initially and after redirects.
- Require exact size and digest before marking content ready.
- Reauthorize content at both URL-generation and byte-serving time.
- Keep authenticated admin actor identity separate from caller-supplied descriptive fields.
- Audit synchronization, option, approval, content, identity, and denied-access changes.
- Never infer success from HTTP 200, approval, URL issuance, or job acceptance alone.

## 12. Minimum build order for another implementation

1. Implement separate listeners, routing, correlation IDs, bounded bodies, XML safety, and evidence capture.
2. Implement durable schema/migrations for clients, identifiers, groups, metadata, updates, files, approvals, jobs, reports, and synchronization anchors.
3. Implement `GetConfig`, `GetAuthorizationCookie`, and `GetCookie` with explicitly application-owned cookies.
4. Implement a manifest-verified offline catalog and an empty/incremental `SyncUpdates` response before connecting upstream.
5. Implement `RefreshCache` and `GetExtendedUpdateInfo` with stable compact revision IDs.
6. Implement approval lineage and dependency closure, then project it into client-specific `SyncUpdates`.
7. Implement content selection, file verification, authorization, `GetFileLocations`, and range serving.
8. Implement `ReportEventBatch` retention first; promote only recognized evidence into compliance.
9. Implement the upstream MS-WSUSSS client, safe metadata/Cabinet parsing, two-phase import, and anchor commits.
10. Add content delivery modes, retries, cancellation, job recovery, and reconciliation.
11. Validate against captured golden exchanges and disposable Windows clients before expanding compatibility claims.

## 13. Verification checklist

- Admin readiness and protocol status are healthy.
- Configuration synchronization populates products/classifications.
- Software synchronization populates selected update metadata and content-file expectations.
- A repeated synchronization reuses known identities and advances anchors only on success.
- A new allowlisted WUA client appears with transport and reported identifiers.
- Target-group membership resolves to the expected group lineage.
- Unapproved updates are not assigned to the client.
- Approved update plus dependency metadata is returned incrementally.
- `GetExtendedUpdateInfo` returns requested fragments with locale fallback.
- `GetFileLocations` returns no URL for unauthorized, unselected, declined, or unready local content.
- Content `HEAD`, full `GET`, and byte range return correct lengths and range headers.
- WUA reports update inventory/compliance only for recognized update identities and states.
- Correlation, traffic, capture, synchronization-run, job, and audit evidence connect the full transaction.

## 14. Current compatibility boundary

Implemented client operations are `GetConfig`, `GetAuthorizationCookie`, `GetCookie`, incremental `SyncUpdates`, `RefreshCache`, `GetExtendedUpdateInfo`, `GetFileLocations`, content `GET`/`HEAD`/single-range, and `ReportEventBatch`. Unknown SOAP actions return an explicit HTTP 501 SOAP fault and are captured.

Replica/downstream WSUS administration, full driver hardware matching, BITS parity, express packages, every metadata edge case, broad fleet validation, and general Microsoft WSUS certification are not claimed. Consult `docs/PROTOCOL_STATUS.md` and `docs/COMPATIBILITY.md` before changing that boundary.
