# Microsoft Backend Replication Process

This document explains how to reproduce the backend path that connects the Python-based Tekmyster WSUS server to Microsoft Update, imports metadata, stages content, and serves Windows Update Agent clients.

For the implementation details that are not supplied as a complete build recipe by the Microsoft wire specifications—including exact orchestration, persistence boundaries, client-specific catalog projection, identity correlation, content authorization, reporting qualification, and evidence labels—read [WSUS_PROTOCOL_IMPLEMENTATION.md](WSUS_PROTOCOL_IMPLEMENTATION.md) first and use this document as the deployment procedure.

The project is independent from Microsoft. It uses documented and observed WSUS-compatible protocol behavior, but it is not Microsoft certified.

## Target Topology

```mermaid
flowchart LR
  MU["Microsoft Update metadata\nsws.update.microsoft.com"] -->|"MS-WSUSSS SOAP over HTTPS"| SYNC["Synchronization scheduler"]
  MUC["Microsoft Update content\ndownload.windowsupdate.com"] -->|"bounded file fetch"| CONTENT["Verified content store"]
  SYNC --> DB["PostgreSQL catalog and state"]
  API["Admin API\n8444"] --> DB
  UI["Web console\n/ui/ on 8443"] --> API
  WUA["Windows clients"] -->|"MS-WUSP SOAP over HTTPS"| WSUS["WSUS listener\n8443"]
  WSUS --> DB
  WSUS --> CONTENT
```

## Build Prerequisites

- Python 3.13 for source runs.
- Docker and Docker Compose for container runs.
- PostgreSQL 17 for production mode.
- TLS certificate and key for the WSUS listener.
- TLS certificate and key for the admin listener.
- OIDC or AD authentication for production mode.
- API token pepper of at least 32 random characters.
- Outbound HTTPS from the server to `sws.update.microsoft.com`.
- Outbound HTTP/HTTPS to Microsoft Update content hosts when content download is enabled.
- Inbound HTTPS from controlled Windows clients to the WSUS listener.
- Private admin access to the admin listener.

## Production Environment Variables

Start from [.env.example](../.env.example) and replace every placeholder secret.

Required production values:

```text
WSUS_RESEARCH_DEPLOYMENT_MODE=production
WSUS_RESEARCH_HOST=0.0.0.0
WSUS_RESEARCH_PORT=8443
WSUS_RESEARCH_ADMIN_HOST=0.0.0.0
WSUS_RESEARCH_ADMIN_PORT=8444
WSUS_RESEARCH_ALLOW_NON_LOOPBACK_ADMIN=true
WSUS_RESEARCH_AUTH_MODE=oidc
WSUS_RESEARCH_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
WSUS_RESEARCH_OIDC_AUDIENCE=api://wsus-research
WSUS_RESEARCH_OIDC_GROUP_ROLE_MAPPINGS=<group-object-id>=Global Administrator
WSUS_RESEARCH_API_TOKEN_PEPPER=<32+ random characters>
WSUS_RESEARCH_DB=postgresql+psycopg://<user>:<encoded-password>@<host>:5432/<db>
WSUS_RESEARCH_CONTENT_DIR=/app/content
WSUS_RESEARCH_TLS_CERT=/app/certs/wsus.crt
WSUS_RESEARCH_TLS_KEY=/app/certs/wsus.key
WSUS_RESEARCH_ADMIN_TLS_CERT=/app/certs/admin.crt
WSUS_RESEARCH_ADMIN_TLS_KEY=/app/certs/admin.key
WSUS_RESEARCH_SYNCHRONIZATION_ENABLED=true
WSUS_RESEARCH_SYNCHRONIZATION_UPSTREAM_URL=https://sws.update.microsoft.com
WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_NAME=<stable server account name>
WSUS_RESEARCH_SYNCHRONIZATION_ACCOUNT_GUID=<stable guid>
```

Production validation rejects bootstrap tokens, SQLite, missing TLS, missing synchronization, and missing OIDC or AD authentication.

## Replication Steps

1. Prepare persistent storage.
   Create durable locations for PostgreSQL, update content, synchronization evidence, reports, certificates, and backups. Do not store `.env`, certificates, tokens, downloaded content, or evidence in Git.

2. Prepare certificates.
   Issue a certificate for the WSUS hostname used by Windows clients and a separate certificate for the admin API. Windows clients must trust the WSUS listener certificate chain.

3. Prepare identity.
   Configure OIDC or AD authentication. Map administrative groups to application roles. Keep the admin listener on localhost, VPN, or a private management network.

4. Configure outbound Microsoft access.
   Permit the server to reach `https://sws.update.microsoft.com` for metadata synchronization. If the server downloads content, permit Microsoft Update content URLs, including `download.windowsupdate.com` and expected subdomains. Use `WSUS_RESEARCH_SYNCHRONIZATION_PROXY_URL` when outbound traffic must traverse an explicit proxy.

5. Start PostgreSQL.
   Use the Compose `postgres` service or a managed PostgreSQL instance. The application role should be non-superuser and scoped to the application database.

6. Start the application.
   For Compose:

   ```bash
   docker compose up -d
   ```

   For source lab runs:

   ```powershell
   $env:WSUS_RESEARCH_ADMIN_TOKEN = [guid]::NewGuid().ToString('N')
   python -m wsus_research_server `
     --host 127.0.0.1 `
     --port 8080 `
     --admin-host 127.0.0.1 `
     --admin-port 8081 `
     --allowed-client 127.0.0.1
   ```

7. Verify listeners.

   ```powershell
   Invoke-RestMethod https://<server>:8443/health
   Invoke-RestMethod https://<admin-host>:8444/api/v1/ready -Headers @{ Authorization = "Bearer <token>" }
   ```

8. Select products, classifications, languages, and content mode.
   Use the Options page or `PUT /api/v1/sync/options`. Preview first with `POST /api/v1/sync/options/preview`.

9. Run synchronization.
   Use the Synchronizations page, PowerShell, or `POST /api/v1/synchronization/run`.

10. Review imported catalog state.
    Confirm update categories, synchronized metadata, content status, synchronization runs, and audit records.

11. Stage or select content.
    For local content, create explicit content download jobs. For Microsoft Update delivery mode, verify that Windows client policy allows client access to Microsoft Update file URLs.

12. Approve updates to a controlled group.
    Use dry-run approval endpoints or the web UI before committing approvals. Start with a small lab group.

13. Point Windows clients.
    Use Group Policy or the rollback-aware lab script to set `WUServer`, `WUStatusServer`, and `UseWUServer=1`.

14. Trigger and observe a client scan.
    Run `UsoClient.exe StartScan` on modern Windows clients, then review WUA event logs, server request logs, captures, compliance, and troubleshooting views.

15. Expand slowly.
    Promote approvals from pilot groups only after content, detection, download, install, report, and rollback behavior are understood.

## Microsoft Synchronization Flow

The synchronization provider runs independent configuration and software phases through MS-WSUSSS:

1. Build a synchronization probe with a stable account name and GUID.
2. Contact `/ServerSyncWebService/ServerSyncWebService.asmx` on the configured upstream.
3. Request authorization and server synchronization cookies.
4. Request configuration data.
5. Request revision IDs for selected products and classifications.
6. Request update metadata in bounded batches.
7. Extract and validate Microsoft Cabinet metadata.
8. Project updates, categories, languages, file metadata, and revision state into PostgreSQL.
9. Persist anchors only after complete import phases.
10. Write evidence summaries and audit entries.

Safety controls:

- Upstream host is taken from `WSUS_RESEARCH_SYNCHRONIZATION_UPSTREAM_URL`.
- TLS is validated.
- Optional proxy is explicit.
- Request timeouts are bounded.
- Revision count is bounded by `WSUS_RESEARCH_SYNCHRONIZATION_MAX_REVISIONS`.
- Interrupted jobs are recovered.
- Cancellation is bounded between upstream requests and batches.

## Content Flow

Content is never served just because metadata exists.

1. Metadata identifies expected content URLs, file sizes, and digests.
2. An operator or policy selects content.
3. A content job verifies staged files or fetches allowed Microsoft content.
4. Downloads use bounded byte limits and temporary files.
5. Expected size and digest must match.
6. Valid files are atomically promoted into the content store.
7. `GetFileLocations` returns URLs only for content that is selected, effectively approved, and ready for the requesting client.

Do not enable broad automatic content download until network egress, disk capacity, backup, and recovery behavior are tested.

## Windows Client Flow

Windows Update Agent initiates every client connection.

1. Client policy points WUA to the WSUS listener URL.
2. WUA calls SOAP endpoints such as `GetConfig`, `GetAuthorizationCookie`, `GetCookie`, `SyncUpdates`, `GetExtendedUpdateInfo`, `GetFileLocations`, and `ReportEventBatch`.
3. The service checks the client source allowlist, request body limits, rate limits, XML safety, and route handlers.
4. The client evaluates applicability locally.
5. The client downloads content from this server or from Microsoft Update, depending on content mode and policy.
6. The client installs according to Windows policy and reports events back to the reporting endpoint.

There is no server-initiated push channel to Windows Update Agent.

## Firewall Matrix

| Flow | Direction | Port | Notes |
|---|---|---:|---|
| Windows clients to WSUS listener | inbound | TCP 8443 | TLS, source allowlist, WUA SOAP and content |
| Administrators to admin API | inbound | TCP 8444 | Restrict to localhost, VPN, or private management |
| Server to Microsoft metadata | outbound | TCP 443 | `sws.update.microsoft.com` |
| Server to Microsoft content | outbound | TCP 80/443 | Microsoft Update content hosts when fetching content |
| Server to PostgreSQL | internal | TCP 5432 | Private network or managed database |
| Server to OIDC issuer | outbound | TCP 443 | Production auth token validation |
| Server to AD/LDAP | outbound | TCP 636 | Only when AD mode or directory integration is enabled |

## Validation Checklist

- `/health` returns OK on the WSUS listener.
- `/api/v1/ready` returns ready on the admin listener.
- `/api/v1/protocol/status` shows the expected implemented operations.
- `/api/v1/synchronization/status` shows enabled synchronization.
- `/api/v1/update-categories` returns categories after a successful metadata import.
- `/api/v1/content/status` shows selected, ready, missing, and failed content counts.
- Audit log records authentication, synchronization, approval, and content actions.
- A controlled Windows client scan reaches the WSUS listener.
- WUA event logs match expected scan/download/install behavior.
- Backup and restore are tested before broad client onboarding.

## Common Failure Points

- Production mode with SQLite instead of PostgreSQL.
- Missing TLS certificate or untrusted WSUS certificate on clients.
- Admin listener exposed without network restriction.
- `WSUS_RESEARCH_ALLOWED_CLIENTS` missing the client IP.
- OIDC issuer, audience, or group mappings do not match issued tokens.
- Outbound firewall blocks `sws.update.microsoft.com`.
- Content mode returns Microsoft Update URLs while client policy blocks Internet update locations.
- Content job byte limit is lower than selected update files.
- Product/classification selection is too broad for the current test capacity.

## Handoff Artifacts

For a reproducible build handoff, include:

- Exact Git commit or release tag.
- `.env` template with secrets removed.
- TLS certificate issuer and hostname plan.
- PostgreSQL backup and restore procedure.
- Content directory backup and retention plan.
- Selected products, classifications, languages, and content mode.
- Synchronization run evidence.
- Approval policy and pilot group list.
- Windows client policy method and rollback procedure.
- Firewall rules and proxy settings.
- Known limitations accepted for the pilot.
