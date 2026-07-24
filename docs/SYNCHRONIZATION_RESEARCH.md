# Synchronization Research

## Scope

Synchronization is a separate subsystem from Windows Update Agent compatibility. The service implements manifest-verified offline import, an exact-host/port allowlisted MS-WSUSSS probe, and an autonomous two-phase metadata scheduler. Automatic content download remains disabled in the live configuration; content fetch requires an explicit selected/approved job and independent allowlist, quota, digest, and signature controls.

## Confirmed From Microsoft Specifications

- The server-to-server protocol is MS-WSUSSS, which supports hierarchical synchronization of update metadata, content, deployments, and reporting data. It is distinct from the MS-WUSP client-server protocol. Source: [MS-WSUSSS overview](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/f49f0c3e-a426-4b4b-b401-9aeb2892815c).
- SOAP web services include `ServerSyncWebService/ServerSyncWebService.asmx`, DSS authorization, and reporting endpoints. Content uses HTTP and a hash-derived content path; byte ranges are part of the documented transport behavior. Source: [MS-WSUSSS transport](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/b2b10e10-18ac-49e2-bcca-73c17843c4f2).
- A downstream server obtains authorization configuration, an authorization cookie, and then a synchronization cookie. Cookie payloads are opaque to the downstream server and expiration is authoritative. Source: [MS-WSUSSS authorization sequence](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/79a5be9f-b2f2-4878-973d-1be995edebe0).
- `GetCookie` supports specific server-server protocol versions and carries the previous cookie after the first successful call. Source: [MS-WSUSSS GetCookie](https://learn.microsoft.com/en-us/openspecs/windows_protocols/MS-WSUSSS/b8278991-ae56-4774-867f-964106e68207).
- `GetRevisionIdList` uses an opaque anchor and separate configuration/update filtering. The server returns only the highest relevant revision for matching update identities and can reject incompatible protocol versions or invalid cookies. Source: [MS-WSUSSS GetRevisionIdList](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/6336c011-ede5-42a3-9416-b715e754e2bd).
- Filter fields and behavior vary by protocol version; categories, classifications, languages, and the opaque anchor require protocol-aware handling. Source: [MS-WSUSSS ServerSyncFilter](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wsusss/f84508b1-317f-45a0-a038-7107fb372b57).

## Implemented Boundary

`OfflineCatalog.load` remains the local package adapter. It:

- requires bounded local files;
- rejects DTD and entity declarations;
- verifies `package.xml` against `fixture-manifest.json` when present;
- preserves core, extended, and localized source fragments;
- retains update/revision identity separately;
- records fixture provenance;
- projects management fields into SQLite without replacing raw XML;
- never initiates an outbound request.

`ReferenceSynchronizationProbe` implements the documented metadata sequence:

1. `GetAuthConfig`
2. `GetAuthorizationCookie`
3. `GetCookie` with protocol 1.20
4. `GetConfigData`
5. `GetRevisionIdList`
6. bounded batches of `GetUpdateData`
7. optional `GetDeployments` only for a controlled replica relationship

The probe rejects non-HTTP(S) URLs, credentials in URLs, paths, redirects, hosts or ports not explicitly allowlisted, oversized responses, unsafe XML, and revision counts above the operator ceiling. A response evidence sink writes bounded request/response bodies before protocol faults are raised. Compressed metadata is decoded with an external LZX-capable CAB implementation under file-count, path, and output-size limits. The per-record ceilings are 4 MiB compressed and 256 MiB uncompressed, and the CAB-declared size is checked before extraction.

Evidence completed on 2026-07-16:

- Controlled Windows Server 2022 WSUS reference: 2,454 revisions, 31 exchanges, and 2,454 decoded metadata records.
- Direct `https://sws.update.microsoft.com:443`: 18,628 revisions, 192 exchanges, 18,628 decoded records, 40,606,001 response bytes, all HTTP 200.
- Persisted Windows/Critical/Security `ServerSyncFilter`: Microsoft accepted `GetConfig=false` with expanded product descendants and returned 81,826 software revisions in `work/reference/microsoft-upstream/probe-software-filter-20260716-200231`.
- Bounded software data pass: one `ServerSyncUpdateData` and one Microsoft content URL were retained, imported, and projected. An explicit 3 MB-capped job fetched 2,039,400 bytes and verified SHA-1 `d560ab17ed517cc59f280d69e10dd2d8e3e1eb02` before atomic staging.
- Identical Microsoft summary hash `bc5a1c18a6e2b617e6f737abdce5c68020e48fa0e9d4cf03802b33a290aa099e` was transactionally recorded in SQLite and PostgreSQL.
- Microsoft-upstream deployment synchronization was not requested in the successful sweep because MS-WSUSSS specifies that phase for replica downstream servers.
- Autonomous configuration and software phases now persist separate anchors, retry bounded failures, recover interrupted runs, stage each metadata batch transactionally, and project records incrementally. Product/classification/language selections are persisted and sent through `ServerSyncFilter`.
- A live full-baseline run reproduced a deterministic old-limit failure at software record 50,300. Direct replay of that exact 100-record batch showed two authentic Microsoft CABs declaring 38,950,258 uncompressed bytes each. The bounded decoder was corrected to 64 MiB with a pre-extraction header check, and the baseline was restarted as durable run 19.
- Migration 0013 adds exact durable identity reuse. The scheduler intersects the current Microsoft `(UpdateID, RevisionNumber)` set with staged metadata, requests only missing identities, and records fetched and reused counts separately. Live run 21 immediately increased distinct durable metadata instead of replaying the already-staged prefix.
- Run 21 later reached software record 7,900 before exposing a second evidence-backed size boundary. Direct replay of the exact first missing batch proved update `63912a97-9bb0-4135-857e-6b004cbf`, revision 200, contains a valid one-file CAB declaring exactly 70,589,006 uncompressed bytes and matching the requested identity. The reviewed ceiling was raised to 128 MiB without weakening compressed-size, declared-size, path, output equality, XML identity, TLS, response, or source-allowlist controls. Evidence is retained in `docs/experiments/20260717-microsoft-70mb-metadata-cab.json`.
- Recovery run 25 reached 18,100 newly fetched software records before exposing the next boundary. An isolated request for update `cc964d63-8deb-45e4-a7c3-f122cbe26184`, revision 200, returned one 1,830,127-byte CAB declaring 136,222,678 bytes. Bounded extraction produced exactly 136,222,678 bytes of valid XML and the embedded identity matched the response. The reviewed ceiling is now 256 MiB with the same compressed-size, declared-size-before-extraction, one-file, path-containment, exact-size, XML-identity, TLS, response, and source-allowlist controls. Evidence is retained in `docs/experiments/20260717-microsoft-136mb-metadata-cab.json`.
- Runs 34 through 36 then exposed two valid current records just above the 2,100,000-byte compressed ceiling. Isolated replays proved revision 200 of `aeaeae43-8892-4ab8-9dea-2a9fbe91f703` and `68513a2f-728a-429f-9de5-08b1bee4fd5c` contained one-file CABs of 2,115,177 and 2,115,205 bytes, declaring and extracting exactly 135,442,856 and 135,442,716 bytes. Embedded identities matched. The reviewed compressed ceiling is now 4 MiB; evidence is retained in `docs/experiments/20260717-microsoft-2115kb-metadata-cabs.json`.
- Live continuation also exposed two local scalability defects before first completion. Projection now refreshes content summaries only for changed records and reverse bundle ancestors, reducing the observed 500-record SQLite lock from several minutes to about 2.4 seconds. Full relationship reconciliation now reads latest raw metadata in bounded 25-record keyset batches, writes in 500-record transactions, and checks cancellation between batches instead of materializing all raw XML in memory.
- Durable job 19 completed at `2026-07-17 07:52:09` with all 81,826 software revisions present and reused exactly. Software run 40 completed with five exchanges, zero newly fetched records, 81,826 reused records, and summary SHA-256 `1443057c9dfce152a1ee8addfa6094fe449934eba4b861b2f1d950873c30a7e7`. The final bounded relationship pass read 100,497 latest metadata records, parsed all 81,826 software records, reconciled 80,026 management updates, marked 10,693 superseded updates, retained 101,362 unresolved references explicitly, and reported zero parse errors. Evidence is retained in `docs/experiments/20260717-microsoft-full-baseline-completion.json`.
- Streaming relationship parsing kept the final listener near 285 MiB private memory instead of the earlier multi-gigabyte materialization failure. Startup job recovery now marks interrupted synchronization and content jobs failed with audited restart reasons. Automatic approval is disabled by default; the final run created no approvals and automatic content download remained disabled.
- Startup no longer parses every raw XML payload into RAM. The complete catalog remains in SQL; only updates approved anywhere and their prerequisite/bundle/dependency closure are materialized for WUA protocol responses. On the 2 GiB live-catalog copy, service construction fell from roughly 139 seconds and 2.46 GiB private memory to 0.75 seconds and a three-revision serving set.

The running service reports the autonomous provider as enabled. Synchronization may run on startup, on the configured interval, or through an authenticated manual job. Operators can disable startup execution independently; the upstream URL still supplies the exact allowlist and the revision ceiling remains mandatory.

## Required Before Unattended Production Synchronization

1. Repeat successful incrementals across multiple Microsoft publication windows and retain change-volume, anchor, deletion, and cleanup evidence. The first 81,826-revision baseline and one exact-reuse cycle are complete.
2. Add a distributed synchronization lease, cancellation checkpoints inside a software phase, rate-limit telemetry, and alert delivery for multi-instance operation.
3. Validate expired cookies, stale anchors, partial batch failure, and deterministic reconciliation under forced process termination.

Authenticated cancellation now marks queued jobs immediately or requests active cancellation at
the next pre-request/batch checkpoint. A cancelled synchronization run is terminal `cancelled`;
already committed metadata remains durable and is eligible for exact-identity reuse. An upstream
HTTP call already in progress remains bounded by the configured request timeout.
4. Add representative capacity, retention, and throughput evidence on PostgreSQL; current live baseline evidence is SQLite and production migration evidence uses a smaller integration dataset.
5. Add resumable/BITS-equivalent content transfer and maintenance-window bandwidth controls without weakening digest/signature verification.
6. Validate replica-only deployment and reporting rollup against an explicitly configured upstream/downstream pair.

## Current Unknowns And Blockers

- Microsoft's July 2026 catalog currently causes native WSUS to emit repeated `invalid update identity in XML` SQL warnings during initial category synchronization. The final lab check remained at phase `Categories`, `0/16193`, with zero imported updates while new warnings continued. Similar clean-install behavior is reported across Windows Server releases in current [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/5920536/wsus-initial-configuration-fails-with-sqlexception). The direct evidence probe completes, but this upstream/native behavior is an external production risk.
- Endpoint-specific throttling and long-running retry behavior remain only narrowly observed.
- Deployment and reporting rollup behavior is documented but untested because the lab downstream is not configured as a replica.
- EULA projection, driver hardware matching, resumable content synchronization, and cleanup lifecycle are not production-complete.
- Raw metadata, relationships, categories, file URLs, and management projections are queryable, but applicability remains client-evidenced rather than independently calculated by the server.

These do not block controlled production testing of the bounded scheduler. They do block a production-support claim or general Microsoft WSUS parity.
