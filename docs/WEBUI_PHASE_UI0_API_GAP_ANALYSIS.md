# Web UI Phase UI-0 API Inventory And Gap Analysis

Date: 2026-07-16

This document records the first UI-0 inventory for the WSUS Research Server administrative console. It describes implemented backend capabilities that the web UI may use today and identifies gaps that must be implemented before the UI can honestly claim broader WSUS-style administration features.

## Baseline Test Result

Command:

```powershell
python -m unittest discover -s tests
```

Result:

- 25 tests passed.
- Runtime: 22.991 seconds on the post-UI wiring run.

## Implemented Admin API Surface

The loopback admin API remains available on `/api/v1/...` through the admin listener. The 8443 WSUS TLS listener now exposes read-only UI aliases under `/ui-api/v1/...`, protected by the same admin bearer token.

Implemented data surfaces:

- `GET /api/v1/health`
- `GET /api/v1/ready`
- `GET /api/v1/version`
- `GET /api/v1/config`
- `GET /api/v1/logs?limit=...`
- `GET /api/v1/captures?limit=...`
- `GET /api/v1/captures/{id}`
- `GET /api/v1/captures/{id}/raw/request`
- `GET /api/v1/captures/{id}/raw/response`
- `GET /api/v1/capture-bundles/export?capture_id=...`
- `POST /api/v1/capture-bundles/validate`
- `POST /api/v1/capture-bundles/import`
- `POST /api/v1/replay/strict`
- `GET /api/v1/metadata`
- `POST /api/v1/metadata`
- `GET /api/v1/metadata/fixture`
- `GET /api/v1/clients`
- `GET /api/v1/reports`
- `GET /api/v1/experiments`
- `POST /api/v1/experiments`
- `GET /api/v1/evidence`
- `POST /api/v1/evidence`
- `GET /api/v1/audit`
- `GET /api/v1/plugins`
- `GET /api/v1/protocol/status`
- `GET /api/v1/capabilities`
- `GET /metrics`

Implemented 8443 UI routes:

- `GET /` redirects to `/ui/`.
- `GET /ui/` serves the web console.
- `GET /ui/app.js` serves the console script.
- `GET /ui/styles.css` serves the console stylesheet.
- `GET /ui-api/v1/...` exposes read-only UI aliases for implemented admin data endpoints and requires the admin bearer token.

## Current Storage Model

SQLite tables currently documented and implemented:

- `request_logs`
- `captures`
- `metadata`
- `clients`
- `reports`
- `experiments`
- `evidence_records`
- `imported_bundles`
- `audit_events`

The current store supports bounded `limit` parameters and a small set of exact filters on selected tables. It does not yet provide a complete server-side query model for large operational workspaces.

## Authentication And Authorization Inventory

Implemented:

- Admin API requires a bearer token or `X-Admin-Token`.
- Admin listener is forced to loopback by configuration validation.
- WSUS listener enforces a configured client-address allowlist.
- `/ui-api/...` on the WSUS listener requires the admin bearer token.
- Raw capture access is audited.

Missing:

- User identity model.
- Sessions.
- CSRF protection for browser-authenticated state-changing actions.
- Roles and permissions.
- Per-action authorization beyond bearer-token possession.
- Permission-aware field redaction beyond current config/header redaction.

## Plugin Model Inventory

Implemented:

- Built-in and external plugin registration through route and prefix-route hooks.
- Plugin inventory with loaded or failed-optional status.
- Required plugin startup failure handling.

Current built-ins:

- `admin_api`
- `wsus_transport`
- `web_ui`
- `soap_scaffold`
- `content_stub`

Missing:

- Versioned extension hooks for UI modules, auth providers, approval policy, metadata import, directory sync, jobs, and notification providers.
- Plugin route permission declarations.
- Admin UI plugin configuration and health detail beyond inventory.

## Protocol Status Inventory

Implemented and tracked in `docs/protocol_status.json`:

- `ClientWebService.GetConfig`
- `SimpleAuthWebService.GetAuthorizationCookie`
- `ClientWebService.GetCookie`
- `ClientWebService.SyncUpdates`
- `ReportingWebService.ReportEventBatch`

Unsupported SOAP actions remain capture-and-fault.

## UI Capabilities Implemented In This Pass

The current web UI is an operational console foundation, not the complete WSUS-management console.

Implemented:

- 8443 root redirect to `/ui/`.
- Static console shell.
- Admin token entry stored locally in the browser.
- Same-origin `/ui-api` calls to avoid browser mixed-content issues.
- Overview metrics from health, clients, captures, and protocol status.
- Clients table from observed client records.
- Captures table from stored captures.
- Protocol status table from the machine-readable status matrix.
- Request logs table.
- Audit table.
- System JSON panel showing redacted config, health, readiness, version, and capabilities.
- CSP, referrer policy, no-store caching, and HTML escaping in table rendering.

## Major API Gaps Before Full WSUS-Style Management

The following UI work must remain blocked or explicitly labeled until backend APIs exist:

- Paginated host search with sorting, filtering, saved views, column state, and export.
- Host detail pages with identity, update state, effective approvals, groups, reporting, protocol activity, errors, experiments, audit, and raw evidence.
- Active Directory connector configuration, sync jobs, inventory, group and OU explorers, and correlation review.
- Identity correlation candidates, confidence scoring, override history, and audit workflow.
- WSUS, AD, dynamic, and deployment group management.
- Dynamic group rule validation, preview, explanation, cost checks, and activation.
- Update catalog search, revision detail, classifications, products, supersedence, applicability, and provenance.
- Approval list, approval dry-run, impact analysis, commit, conflict handling, and effective-approval explanation.
- Deployment ring management, ordering, promotion rules, and safeguards.
- Compliance policy, compliance calculation, stale-data analysis, unknown-state handling, and explainability.
- Global search across hosts, identities, groups, updates, endpoints, captures, experiments, error codes, and approvals.
- Jobs API for AD sync, reports, imports, exports, content verification, experiment execution, and troubleshooting bundles.
- Saved views API.
- Notification API.
- Searchable reports with asynchronous generation.
- Query complexity limits and a documented filter grammar.
- Cursor pagination for high-churn or high-volume datasets.
- API contracts generated from OpenAPI.
- Role-based authorization and permission-aware responses.

## Route Map

Current implemented route:

- `/ui/`: operational overview and evidence browser foundation.

Planned routes, blocked on APIs:

- `/ui/hosts`
- `/ui/hosts/:id`
- `/ui/groups`
- `/ui/updates`
- `/ui/approvals`
- `/ui/rings`
- `/ui/compliance`
- `/ui/protocol`
- `/ui/captures`
- `/ui/captures/:id`
- `/ui/experiments`
- `/ui/directory`
- `/ui/reports`
- `/ui/jobs`
- `/ui/audit`
- `/ui/system`

## Permissions Matrix Draft

Current state:

- One bearer token grants all admin API access.

Required future permissions:

- View dashboard.
- View hosts.
- Manage host metadata.
- Manage identity correlations.
- View AD data.
- Configure AD.
- View updates.
- Manage approvals.
- Manage groups.
- Manage deployment rings.
- View protocol data.
- View raw captures.
- Export captures.
- Run experiments.
- View logs.
- View stack traces.
- Manage plugins.
- Manage system settings.
- View audit log.

## Immediate Next Phase

Continue UI-1 foundation in small increments:

- Keep `/ui/` wired to 8443.
- Split the current single-page console into route-like views once a frontend project is selected.
- Add a documented UI API contract for the implemented read-only surfaces.
- Add component or browser tests around the static console.
- Avoid building fake management workflows until the corresponding backend APIs exist.
