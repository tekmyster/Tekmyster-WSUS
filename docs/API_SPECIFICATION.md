# Administrative API Specification

The canonical machine-readable contract is `GET /api/openapi.json`. Production APIs use the
`/api/v1` prefix and bearer authentication. OIDC access tokens and `wsusr_` automation tokens are
supported; local and AD-backed `wsusa_` sessions are supported; the lab
bootstrap token is forbidden in production.

## Conventions

- Collection reads use server-side `page`, `page_size`, allowlisted `sort`/`order`, search, and
  resource-specific filters. Responses contain `items`, `page`, `page_size`, and `total`.
- Every response carries `X-Correlation-ID`. Incoming IDs are retained separately and bounded.
- Mutations use authenticated identity as actor; client-supplied actor fields are ignored.
- Dry runs are required for high-impact selection and approval workflows.
- Errors use an `error` string and optional bounded `details`. A single formal error schema and
  idempotency-key storage are still release gaps.
- Every administrative request and sensitive object mutation is audited.

## Resource Groups

- Identity: `/auth/me`, `/auth/roles`, `/auth/tokens`, one-time `/auth/initial-setup`, and local/AD login exchanges
- Directory: `/directory/status`, `/directory/sync`, `/directory/tree`, paginated
  `/directory/computers`, `/directory/non-domain-clients`, and onboarding dry-run/commit
- Scoped administration: `/admin/scopes` and `/admin/scopes/{id}`
- Devices/targeting: `/hosts`, `/groups`, dynamic-group refresh, host update-state routes
- Catalog: `/updates`, `/update-categories`, `/sync/options`
- Deployment: `/approvals`, `/approvals/dry-run`, `/approvals/promotions`, `/approvals/undo`, `/approval-templates`, `POST /approvals/{id}/second-approval`, approval history/conflicts
- Content: download-selection preview/commit, `/content/download-jobs`, `/content/status`
- Compliance/reports: scoped `/compliance/summary`, immutable `/compliance/snapshots` and `/compliance/trends`, expiring `/compliance/exceptions`, host/update applicability, `/reports/exports`, durable `/reports/schedules`, and integrity-checked report downloads
- Operations: `/synchronization/status`, `/synchronization/run`, `/synchronization/jobs/{id}/cancel`, `/jobs`, `/remediations`, bounded remediation discovery, health/readiness/metrics
- Evidence/security: `/audit`, `/audit/integrity`, privileged captures and troubleshooting
- Addons: `/group-policy` and the PowerShell module over the same scoped API

Lazy directory browsing is available through `/directory/tree/root`,
`/directory/tree/children?parent_id=...`, and `/directory/search?q=...`. Child and search
responses use the standard server-side pagination envelope. Computer nodes expose immutable
`directory-computer:{id}` selection IDs, AD object GUIDs, normalized computer type, explicit
unknown domain-controller state, and complete ancestor paths in search results. The legacy
`/directory/tree` response remains available for compatibility.

Group Policy write resources are opt-in and require `policy:manage`:

- `GET /group-policy/status` reports the provider, mode, authorized-target count, and inventory
  and transaction counts.
- `POST /group-policy/changes/dry-run` validates and resolves an exact authorized GPO without
  mutation.
- `POST /group-policy/changes` creates a durable backup/apply/automatic-restore transaction.
- Apply requires an `Idempotency-Key` header and the exact `preview_hash` returned by the dry
  run. The server re-resolves GPO modification evidence, linked scopes, affected computer IDs,
  provider identity, and administrator scope; stale previews return `409` before mutation.
- `GET /group-policy/changes` and `GET /group-policy/changes/{id}` expose paginated history and
  complete result/rollback evidence.
- `POST /group-policy/changes/{id}/rollback` restores the transaction's exact server-created
  backup and requires an `Idempotency-Key` header. Client-supplied backup references are ignored.

Only registry-policy set/remove actions are currently supported. GPO creation, link changes,
WMI/security filters, and broad target expressions are rejected. See
`docs/GROUP_POLICY_WRITE_PROVIDER.md`.

## Stability

Existing `/api/v1` behavior is preview until the error, idempotency, webhook, and compatibility
policy is frozen. Breaking changes require a new API version and a documented migration period.

Approval commits in production require a justification. Approval policy supports a deadline,
expiry, maintenance-window reference, reboot policy, emergency flag, optional durable template,
and two-person control. Templates supply relative deadlines and policy only where the request did
not explicitly override a field. Dry-run impact includes catalog/group/device counts, known content bytes,
supersedence and content-readiness warnings, and an explicit unknown reboot-impact state.

Approval promotion is an administrative workflow over ordinary WUA deployments, not a new wire
action. It requires deployment-ring source/targets, explicit update IDs and justification. Only
effective source approvals are eligible. Conflicting target states block by default; explicit
override is audited. A copied two-person policy requires a new independent target co-signature.

Guarded undo operates only on the latest ordinary approval decision. Preview returns the exact
before/after policy and history ID; commit requires that ID and checks it in the approval update
transaction. Stale previews and history that predates retained previous-policy evidence are refused.

Directory connection settings are available through `GET /api/v1/directory/settings` and
`PUT /api/v1/directory/settings`. Writes require Global Administrator, require a justification,
are audited, apply to the running directory provider, and persist the bind secret with Windows
DPAPI without returning it. Restart the service after enabling directory integration so the
scheduled synchronization worker adopts the new interval.

## Direct Deployments

The direct-deployment API accepts only immutable server-owned task templates. It never accepts
raw script text from a browser.

- `GET /api/v1/deployment/task-templates`
- `GET /api/v1/deployment/task-templates/{template_id}`
- `POST /api/v1/deployments/direct/dry-run`
- `POST /api/v1/deployments/direct`
- `GET /api/v1/deployments/{deployment_id}`
- `GET /api/v1/deployments/{deployment_id}/targets`
- `POST /api/v1/deployments/{deployment_id}/cancel`
- `POST /api/v1/deployments/{deployment_id}/retry`

Dry-run resolves immutable directory computer IDs, applies administrator resource scope, and
returns the exact target set, provider readiness, warnings, blocked reasons, and a SHA-256
preview hash. Submission requires that hash, a justification, and an `Idempotency-Key` header.
Cancel and retry also require a justification and idempotency key.

Deployment target states are `pending`, `running`, `successful`, `failed`, `cancelled`, and
`unreachable`. Deployment state can additionally be `queued` or `partial`. The generic job is
reported `completed` only when every target is successful; partial deployments produce a failed
job with explicit per-target results. Output is bounded and credential-like values are redacted.

The production provider uses WinRM HTTPS under the server process identity and is disabled by
default. Enabling it requires an explicit DNS suffix allowlist and a delegated service identity;
the API returns `direct-deployment-provider-disabled` instead of accepting work when unavailable.
