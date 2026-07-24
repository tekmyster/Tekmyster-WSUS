# Current Implementation Architecture

## Scope

The application is transitioning from an observability-first WSUS research service to the production target in `docs/PRODUCTION_ARCHITECTURE.md`. Windows Update Agent initiates every client protocol connection. The service never initiates a management connection to WUA.

## Process And Listeners

One Python process owns two independent HTTP stacks:

1. `ResearchHTTPServer` handles WSUS-facing HTTPS/SOAP and content routes through `WSUSResearchHandler`.
2. FastAPI/Uvicorn handles the administrative REST API on a separate loopback listener.

They use separate route registries, middleware, authentication policy, body limits, and rate limiters. They share explicitly injected settings, a SQLite or PostgreSQL Store, the synchronized catalog, identity service, scheduler, and plugin inventory.

The static web console is a WSUS-listener plugin. Its read-only `/ui-api` aliases require the admin bearer token and are the documented same-origin exception to strict admin-port isolation.

## WSUS Request Flow

1. Enforce the WSUS client-address allowlist and WSUS rate limit.
2. Enforce the WSUS body limit before reading the body.
3. Assign a server correlation ID and preserve any bounded incoming ID separately.
4. Resolve a deterministic plugin route.
5. Reject malformed XML and DTD/entity declarations before SOAP action handling.
6. Execute the documented or observed handler.
7. Store structured request metadata, redacted headers, hashes, raw bodies when enabled, response headers, duration, and correlation data.
8. Return an implemented response or an explicit `Server.NotImplemented` fault.

## Administrative Flow

FastAPI middleware enforces OIDC or revocable scoped API-token identity in production and permits a per-run bootstrap token only in lab mode. Route authorization maps to least-privilege roles. Write payloads use Pydantic models, actor identity comes from authentication, and every API request is correlated and audited. Raw-body retrieval is privileged and separately audited.

## Offline Metadata

`OfflineCatalog` loads a bounded `OfflineSyncPackage` directory. It rejects unsafe XML, validates revision IDs and GUIDs, verifies the package XML SHA-256 against `fixture-manifest.json`, and preserves core, extended, and localized fragments. Approval is explicit by update ID; metadata provenance and prototype deployment fields remain distinct.

Synchronized Microsoft metadata is streamed into the durable store and merged with optional offline fixtures. `SyncUpdates` computes the effective approved revision set plus dependency closure, returns at most 200 new records per batch, sends changed cached deployments without duplicate XML, and identifies no-longer-needed cached records as out of scope.

## Microsoft Synchronization

The autonomous scheduler runs independent configuration and software phases through MS-WSUSSS. It persists safe per-phase anchors only after a complete import, uses a singleton process lock, bounded retry/backoff, interrupted-run recovery, strict host/port and TLS controls, optional HTTP proxy, product/classification/language filters, evidence summaries, and streaming projection into the management catalog.

## Content

`GetFileLocations` emits a URL only when the exact digest-derived file is staged, size/digest verified, marked ready, selected, and effectively approved for the requesting client. Outbound fetches are explicit, byte-bounded, restricted to Microsoft Update content hosts, redirect-validated before following, optionally proxied, and atomically staged. Serving supports `GET`, `HEAD`, and byte ranges.

## Storage

The Store supports SQLite for lab use and PostgreSQL for production. Durable domains include:

- `request_logs`
- `captures`
- `metadata`
- `clients`
- `client_identifiers`
- `client_tags`
- `test_groups`
- `client_group_memberships`
- `reports`
- `approvals`
- `approval_history`
- `experiments`
- `evidence_records`
- `imported_bundles`
- `audit_events`
- `synchronization_runs`, `synchronization_state`, and `synchronization_metadata`
- `management_updates`, `update_content_files`, and `sync_options`
- `host_update_states`, `jobs`, `saved_views`, and directory/GPO evidence
- `auth_principals` and `auth_api_tokens`

Capture rows are count-bounded. Imported bundles validate structure, object references, path-safe names, decoded size, and SHA-256, and remain untrusted.

## Plugin Model

Built-ins register deterministically before sorted external module names. External modules require versioned metadata and a `register(registry)` function. Optional failures are isolated and visible in inventory; required failures stop startup clearly. Routes may not collide silently.

## Deployment

The Windows lab wrapper binds WSUS HTTPS to `0.0.0.0:8443`, opens that HTTPS port to all source IPs for the web console, and binds admin to `127.0.0.1:8081`. Static `/ui/` routes are public, `/ui-api/` remains bearer authenticated, and non-UI WSUS traffic remains restricted to the application client allowlist. The container runs as UID/GID 10001 with a read-only root filesystem and dropped Linux capabilities.

## Explicit Non-Architecture

There is no generic remote-management plane and no server-initiated WUA push channel. SQLite is not accepted in production mode. HA, durable distributed workers, the complete approval/compliance model, and the required real-Windows matrix remain production release gates.
