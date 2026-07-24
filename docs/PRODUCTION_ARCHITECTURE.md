# Production Architecture

## Product Boundary

The service is a pull-based Windows update-management platform. Microsoft synchronization
workers populate the local catalog and content store. Administrators select products,
classifications, languages, updates, groups, and approvals. Windows Update Agent (WUA) clients
poll the WSUS-compatible HTTPS endpoints, evaluate applicability locally, fetch authorized
content, install according to Windows policy, and report results. The server does not initiate a
management connection to WUA.

Capability labels are `supported`, `preview`, `lab-only`, and `unsupported`. A feature is not
`supported` until its production operations and required real-client matrix pass.

## Runtime Topology

```mermaid
flowchart LR
  MU["Microsoft Update / upstream WSUS"] -->|"MS-WSUSSS over validated TLS"| SW["Synchronization scheduler"]
  IDP["OIDC identity provider / Entra ID"] -->|"signed JWT and MFA policy"| API["Administrative API"]
  SW --> DB["PostgreSQL catalog and state"]
  SW --> CS["Verified content store"]
  API --> DB
  W["Background workers"] --> DB
  W --> CS
  WUA["Windows Update Agent clients"] -->|"MS-WUSP SOAP over HTTPS"| FE["WSUS-facing listener"]
  FE --> DB
  FE --> CS
  FE --> OBS["Audit, logs, metrics, alerts"]
  API --> OBS
  SW --> OBS
```

The current lab process co-locates the WSUS listener, FastAPI admin listener, scheduler, and job
execution. The production target separates stateless API/WSUS replicas from singleton scheduled
jobs and horizontally scalable content workers. PostgreSQL is authoritative. SQLite is lab-only.

## Trust Boundaries

- WUA traffic enters the WSUS listener and is limited by TLS, source policy, body bounds, rate
  limits, safe XML parsing, and explicit operation handling.
- Administrative traffic uses OIDC or scoped automation tokens. Bootstrap authentication is
  forbidden in production.
- Raw captures are privileged evidence, not ordinary patch-administrator data.
- Outbound metadata and content traffic uses configured upstreams, host allowlists, validated
  TLS, bounded responses, prevalidated redirects, and an optional explicit HTTP proxy.
- Content becomes visible only after expected size and available SHA-1/SHA-256 digests match and
  the requesting client has an effective approval.

## Durable Components

- PostgreSQL: devices and identities, groups, updates/revisions/categories, synchronization state,
  content manifests, approvals/history, compliance evidence, jobs, reports, identity/token data,
  and hash-chained audit events.
- Content store: digest-derived immutable update files plus quarantine and temporary files. Local
  disk is implemented; network/object providers remain planned.
- Evidence store: bounded protocol exchanges and synchronization summaries. Raw GetUpdateData
  bodies are projected to PostgreSQL instead of duplicated as files.
- OpenAPI: generated from the versioned FastAPI surface at `/api/openapi.json`.

## Availability Target

The single-node lab deployment is preview. Production requires a managed or replicated
PostgreSQL service, at least two stateless WSUS/API replicas behind TLS-aware load balancing,
shared verified content, a distributed synchronization lease, durable workers, tested backups,
and alerting. Those HA gates are not yet complete.
