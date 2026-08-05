# Endpoints

## WSUS Listener

Default local: `127.0.0.1:8080`. Controlled lab: HTTPS `0.0.0.0:8443` with an explicit client allowlist.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | WSUS listener liveness |
| POST | `/ClientWebService/client.asmx` | Client SOAP operations |
| POST | `/SimpleAuthWebService/SimpleAuth.asmx` | Authorization cookie |
| POST | `/ReportingWebService/ReportingWebService.asmx` | Reporting batches |
| POST | `/ServerSyncWebService/ServerSyncWebService.asmx` | Capture/fault only |
| POST | `/DssAuthWebService/DssAuthWebService.asmx` | Capture/fault only |
| GET/HEAD | `/Content/{path}` | Staged content and ranges |
| GET | `/ui/` and `/ui/{section}` | Routed administrative web console |
| GET/POST/PUT/DELETE | `/ui-api/v1/*` | Bearer-protected same-origin console aliases for implemented admin API routes |

## Admin Listener

Default `127.0.0.1:8081`; bearer authentication is mandatory.

Core: `/api/v1/health`, `/ready`, `/version`, `/config`, `/plugins`, `/protocol/status`, `/capabilities`, `/metrics`.

Evidence: `/api/v1/logs`, `/captures`, `/captures/{id}`, `/captures/{id}/raw/{request|response}`, `/captures/{id}/normalized`, `/captures/compare`, `/sessions`, `/sessions/{id}`, `/capture-bundles/export`, `/capture-bundles/validate`, `/capture-bundles/import`, `/replay/strict`, `/replay/strict-session`, `/replay/scenarios`, `/replay/scenarios/{id}`, `/replay/scenarios/{id}/run`, `/replay/runs`, `/replay/runs/{id}`, `/experiments`, `/evidence`, `/audit`, `/troubleshooting-bundle`.

Authenticated log views: `/api/v1/logs`, `/logs/errors`, `/logs/warnings`, and `/logs/exceptions`. Exception responses remain generic; bounded stack evidence is available only from the authenticated exception endpoint.

Research state: `/api/v1/metadata`, `/metadata/fixture`, `/clients`, `/clients/{id}`, `/test-groups`, `/reports`, `/synchronization/status`, `/synchronization/runs`, `/synchronization/runs/{id}`, `/synchronization/metadata`.

Synchronization control: `POST /api/v1/synchronization/run` queues a named manual job and
`POST /api/v1/synchronization/jobs/{job_id}/cancel` cancels queued work immediately or requests
bounded cancellation of an active run between upstream requests/batches.

Group Policy evidence: `/api/v1/group-policy/status`, `/gpos`, `/computers`, `/links`, `/settings`, `/effective-policy`, `/drift`, `/imports`, `/client-observation-imports`, and the authenticated import/dry-run resources documented by OpenAPI.

Access control:

| Method | Path | Purpose |
|---|---|---|
| GET/POST | `/api/v1/auth/initial-setup` | Read first-run state or create the first local Global Administrator with the one-time setup token |
| POST | `/api/v1/auth/local/login` | Public credential exchange for an enabled application-local administrator |
| POST | `/api/v1/auth/ad/login` | Public Active Directory credential exchange using group mappings and direct role assignments |
| GET/POST | `/api/v1/auth/administrators` | List or create local and validated Active Directory administrators; Global Administrator required |
| PUT | `/api/v1/auth/administrators/{subject}` | Change display name, password, roles, or enabled state and revoke existing sessions |
| GET | `/api/v1/directory/users?search=...` | Search enabled and disabled AD users for validated administrator selection |
| GET | `/api/v1/directory/groups?search=...` | List synchronized AD groups for the graphical multi-select directory object picker |
| GET/POST | `/api/v1/admin/scopes` | List or create administrator OU, AD-group, and WSUS computer-group scope assignments |
| PUT/DELETE | `/api/v1/admin/scopes/{id}` | Replace or remove an administrator scope assignment |

Developer discovery:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/developer/routes` | Live registered-route catalog with method, operation, endpoint family, plugin, and required permission |
| GET | `/api/v1/developer/openapi` | Authenticated downloadable OpenAPI document for WebUI and automation clients |
| GET | `/api/openapi.json` | Canonical machine-readable OpenAPI document on the administrative listener |
| GET | `/api/docs` | Interactive FastAPI documentation on the administrative listener |

The human-readable authentication, authorization, scope, pagination, error, idempotency, workflow, and client-example contract is in [DEVELOPER_API.md](DEVELOPER_API.md).

Management state:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/hosts` | Managed-host collection |
| GET | `/api/v1/hosts/{id}` | Host detail and observed identifiers |
| POST | `/api/v1/hosts/identity-actions` | Audited, non-destructive merge/separate identity decision with dry-run conflicts |
| GET/POST | `/api/v1/hosts/{id}/update-state` | Evidence-qualified update states; POST is an audited evidence import |
| GET/POST | `/api/v1/groups` | Typed groups and deployment rings |
| GET | `/api/v1/deployment/task-templates` | Immutable approved direct-execution templates |
| POST | `/api/v1/deployments/direct/dry-run` | Scoped deployment impact and freshness hash |
| POST | `/api/v1/deployments/direct` | Idempotent durable direct deployment submission |
| GET/POST | `/api/v1/deployments/{id}` | Per-target results, cancellation, and failed-target retry |
| GET | `/api/v1/groups/{id}` | Group detail and current members |
| POST | `/api/v1/groups/{id}/refresh` | Re-evaluate and exactly materialize a dynamic group's validated rule |
| POST | `/api/v1/groups/{id}/members` | Add persisted members |
| DELETE | `/api/v1/groups/{id}/members/{host_id}` | Remove a persisted member |
| GET | `/api/v1/updates` | Persisted offline and MS-WSUSSS software projection with content state |
| GET | `/api/v1/updates/{id}` | Update detail by update GUID or compact revision ID |
| GET | `/api/v1/updates/{id}/applicability` | Host applicability states for an update |
| GET/POST | `/api/v1/approvals` | Approval collection and bulk commit |
| POST | `/api/v1/approvals/dry-run` | Exact persisted update/group/host impact without mutation |
| POST | `/api/v1/approvals/promotions/dry-run` | Exact effective-source, target, conflict, host, and policy impact for ring promotion |
| POST | `/api/v1/approvals/promotions` | Audited pilot-to-target ring promotion with explicit conflict override |
| POST | `/api/v1/approvals/undo/dry-run` | Preview exact latest-decision state/policy restoration and return its history revision |
| POST | `/api/v1/approvals/undo` | Guarded undo requiring justification and the previewed history revision |
| GET/POST | `/api/v1/approval-templates` | Paginated named approval policies and authenticated creation |
| GET/PUT/DELETE | `/api/v1/approval-templates/{id}` | Inspect, validate-update, or delete an approval template |
| GET | `/api/v1/compliance/summary` | Counts across installed, needed, not-applicable, unknown, and failed states |
| GET | `/api/v1/compliance/trends` | Bounded chronological immutable snapshot points and per-state deltas |
| GET/POST | `/api/v1/compliance/snapshots` | Paginated immutable snapshots and authenticated snapshot creation |
| GET | `/api/v1/compliance/snapshots/{id}` | Snapshot detail with state and evidence-source counts |
| GET/POST | `/api/v1/compliance/exceptions` | Paginated expiring business exceptions and authenticated creation |
| GET | `/api/v1/compliance/exceptions/{id}` | Exception detail and effective active/expired/revoked state |
| POST | `/api/v1/compliance/exceptions/{id}/revoke` | Revoke an exception with a required reason |
| GET/POST | `/api/v1/reports/exports` | Paginated exports and synchronous JSON/CSV/PDF generation from a new snapshot |
| GET | `/api/v1/reports/exports/{id}` | Export metadata without exposing the server filesystem path |
| GET | `/api/v1/reports/exports/{id}/download` | Size- and SHA-256-verified report download |
| GET/POST | `/api/v1/reports/schedules` | Paginated durable report schedules and authenticated creation |
| GET/PUT/DELETE | `/api/v1/reports/schedules/{id}` | Inspect, replace bounded schedule fields, or delete a non-running schedule |
| POST | `/api/v1/reports/schedules/{id}/run` | Atomically claim and run a named-user requested scheduled-report job |
| GET/POST | `/api/v1/saved-views` | Persisted table views |
| PUT/DELETE | `/api/v1/saved-views/{id}` | Replace fields or delete a saved view |
| GET | `/api/v1/jobs` | Persistent operation jobs |
| GET | `/api/v1/jobs/{id}` | Job detail, result, progress, and error state |
| GET/POST | `/api/v1/remediations` | Paginated operational remediation cases and authenticated creation |
| POST | `/api/v1/remediations/discover` | Idempotently discover bounded client, content, and synchronization cases |
| GET/PUT | `/api/v1/remediations/{id}` | Inspect or transition remediation state; suppression requires reason and expiry |
| GET/PUT | `/api/v1/sync/options` | Read or audit-save WSUS-style product, classification, language, and content options |
| POST | `/api/v1/sync/options/preview` | Exact loaded-catalog impact without mutation or synchronization |
| GET | `/api/v1/update-categories` | Microsoft product-family/product tree, classifications, languages, inherited selection, and counts |
| POST | `/api/v1/updates/download-selection/preview` | Exact all-matching or explicit include/exclude impact |
| POST | `/api/v1/updates/download-selection` | Transactional selection commit and durable job |
| POST | `/api/v1/content/download-jobs` | Verify staged content or explicitly fetch bounded Microsoft Update content |
| GET | `/api/v1/content/status` | Update/file state and byte totals |

## Collection Query Contract

Management collection endpoints use SQL-backed server-side querying and return:

```json
{
  "items": [],
  "page": 1,
  "page_size": 50,
  "total": 0,
  "page_count": 0,
  "query": {"search": "", "sort": "updated_at", "order": "desc", "filters": {}}
}
```

Common parameters are `page` (minimum 1), `page_size` (1 through 200), `q` or `search`, `sort`, and `order=asc|desc`. Each endpoint advertises a bounded set of direct filters; unsupported filter or sort names return HTTP 400 rather than being ignored. OpenAPI lists every authenticated route, while the detailed allowed field sets are returned in validation errors.

Interactive docs: `/api/docs`. Machine schema: `/api/openapi.json`.

Raw bodies use `application/octet-stream` with attachment disposition. Capture bundles use JSON with base64 objects because the current format is deliberately simple and bounded.
