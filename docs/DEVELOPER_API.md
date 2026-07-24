# Update Services Developer API Guide

This guide is the human-readable integration contract for the Python Update Services administrative API. The live machine-readable route contract is available from `GET /api/openapi.json`; the WebUI also exposes a downloadable copy under **Administration > Developer API**.

## 1. Listener and base URL

The server has two separate HTTP surfaces:

| Surface | Default | Intended use |
|---|---|---|
| WSUS/WebUI listener | `https://SERVER:8443` | Windows Update Agent protocols, content, WebUI, and same-origin `/ui-api/v1` aliases |
| Administrative API listener | `http://127.0.0.1:8081` | Canonical `/api/v1` developer API, OpenAPI, and interactive documentation |

Use the administrative listener for integrations. It is loopback-only by default. If remote integration is required, bind it only to a private management address, enable TLS, restrict it with firewall/VPN policy, and use a named API token. Do not expose the administrative listener to the public internet.

The `/ui-api/v1` routes on port 8443 are backend aliases used by the WebUI. They are useful for same-origin UI extensions but are not the canonical external integration surface.

Examples below use:

```text
http://127.0.0.1:8081/api/v1
```

## 2. Authentication

Except for local and AD login exchanges, every administrative request requires one of these headers:

```http
Authorization: Bearer TOKEN
```

or:

```http
X-Admin-Token: TOKEN
```

`Authorization` is preferred. Supported credential types are:

- `wsusr_...`: named API token for automation. This is the recommended integration credential.
- `wsusa_...`: short-lived Update Services local-account or Active Directory session.
- OIDC bearer token when OIDC authentication is configured.
- Bootstrap token in controlled lab/bootstrap mode only.

Never embed the bootstrap token in an application. Create a named API token under **Administration > API Tokens**, select only the required roles/scopes, set an expiration when practical, and store the one-time secret in the organization's secret manager.

### API-token creation

`POST /api/v1/auth/tokens` requires `rbac:manage`. The plaintext token is returned only once.

```json
{
  "name": "CMDB compliance reader",
  "subject": "local:integration-owner",
  "roles": ["Compliance Viewer"],
  "scopes": [],
  "expires_at": "2027-01-01T00:00:00Z",
  "justification": "Read scoped compliance data for the CMDB dashboard"
}
```

Revoke a token with `DELETE /api/v1/auth/tokens/{token_id}` and a JSON body containing `reason`.

## 3. Authorization and resource scope

Authentication identifies the caller. Authorization evaluates both the caller's roles and assigned computer scope.

| Role | Typical integration use |
|---|---|
| Global Administrator | Full server and RBAC control; avoid for routine integrations |
| Patch Administrator | Catalog, content, computers, synchronization, compliance, and reporting |
| Approval Manager | Approval workflows and approval-related compliance |
| Compliance Viewer | Read-only update/computer/compliance/report integrations |
| Audit Viewer | Audit and administrative evidence collection |
| Helpdesk Operator | Client troubleshooting and approved onboarding operations |
| System Operator | Synchronization, directory, scope, operations, and reports |
| Read-only Viewer | Broad read-only operational visibility |

An administrator with **All Update Services** has no limiting resource-scope assignment. A scoped administrator is limited by the union of assigned:

- Active Directory OU distinguished names;
- Active Directory security-group DNs or SIDs;
- WSUS computer-group IDs.

Out-of-scope objects return `403`, even when the caller otherwise has the required role permission. Use `GET /api/v1/auth/me` to inspect the effective roles, permissions, and resource scope associated with the current token.

## 4. Request conventions

### JSON

Mutation endpoints normally require:

```http
Content-Type: application/json
Accept: application/json
```

Unknown fields are rejected by most write schemas. Timestamps must be ISO 8601 and include a timezone, preferably UTC with `Z`.

### Actor and justification

The authenticated principal is always the authoritative actor. Some legacy schemas still require an `actor` property; supply a descriptive integration name, but do not rely on that value for identity or authorization.

High-impact operations require `justification`. Make it specific enough to identify the change ticket, deployment window, or business reason.

### Correlation IDs

Every administrative response contains:

```http
X-Correlation-ID: UUID
```

Log this value. It connects the caller's request to server traffic, audit, error, and job evidence. A caller may provide `X-Correlation-ID`; incoming values are bounded and retained separately from the server-generated ID.

### Request size and rate limiting

The live limits are returned by `GET /api/v1/config`:

- `max_admin_request_body_bytes` controls the maximum body size;
- `admin_requests_per_minute` controls per-client request rate.

Rate-limited requests return `429` with `Retry-After`. Clients should use exponential backoff with jitter and must not retry non-idempotent requests blindly.

## 5. Collection query contract

Collection endpoints support a bounded subset of:

| Parameter | Meaning |
|---|---|
| `page` | One-based page number |
| `page_size` | Usually 1–200 |
| `q` or `search` | Server-side search text |
| `sort` | Endpoint-specific allowlisted field |
| `order` | `asc` or `desc` |
| resource filters | Endpoint-specific exact filters such as `state`, `group_id`, or `enabled` |

Typical response:

```json
{
  "items": [],
  "page": 1,
  "page_size": 50,
  "total": 0,
  "page_count": 0,
  "search": "",
  "sort": "updated_at",
  "order": "desc",
  "filters": {}
}
```

Do not assume every endpoint accepts every sort or filter. Unsupported query names return `400` rather than being silently ignored. Continue paging until `page * page_size >= total`; do not assume a short page means the dataset is immutable while synchronization is running.

## 6. Errors and status codes

Errors use an `error` string and can include bounded `details`:

```json
{
  "error": "management approval validation failed",
  "details": []
}
```

| Status | Meaning and client behavior |
|---|---|
| `200` | Successful read/update or successful dry run |
| `201` | Resource or committed change created |
| `202` | Asynchronous job accepted; poll the returned job ID |
| `204` | Successful deletion with no body |
| `400` | Malformed query/header/body or missing idempotency key |
| `401` | Missing, invalid, expired, or revoked credential; do not retry unchanged |
| `403` | Authenticated but missing permission or outside assigned scope |
| `404` | Resource not found or not visible to this scope |
| `409` | State conflict, stale preview, duplicate identity, or disabled capability |
| `413` | Request exceeds configured body limit |
| `422` | Schema or business validation failure |
| `429` | Rate limit; honor `Retry-After` |
| `500/502/503` | Server/provider failure; capture the correlation ID before bounded retry |

## 7. Preview, commit, and idempotency

High-impact workflows use a Microsoft-style review/commit sequence:

1. Read current objects and IDs.
2. Submit the dry-run/preview endpoint.
3. Review exact targets, warnings, blocked reasons, content bytes, and policy.
4. Commit the same selection with justification.
5. Poll the returned job/resource and review audit evidence.

Direct deployments and Group Policy changes require an `Idempotency-Key` header and the exact preview hash. Generate a UUID per intended business operation and reuse it only when safely retrying the same payload.

```http
Idempotency-Key: 03e9644a-6aac-45d9-86d6-28bb938ae967
```

A key reused with a different payload returns `409`.

## 8. Common integration examples

### Python session

```python
import os
import requests

base = "http://127.0.0.1:8081/api/v1"
session = requests.Session()
session.headers.update({
    "Authorization": f"Bearer {os.environ['WSUS_API_TOKEN']}",
    "Accept": "application/json",
})

response = session.get(f"{base}/auth/me", timeout=30)
response.raise_for_status()
print(response.json())
print("correlation:", response.headers.get("X-Correlation-ID"))
```

### PowerShell session

```powershell
$base = 'http://127.0.0.1:8081/api/v1'
$headers = @{ Authorization = "Bearer $env:WSUS_API_TOKEN" }
$me = Invoke-RestMethod -Uri "$base/auth/me" -Headers $headers
$me.roles
```

### curl health and readiness

```bash
curl --fail-with-body \
  -H "Authorization: Bearer $WSUS_API_TOKEN" \
  http://127.0.0.1:8081/api/v1/ready
```

### Enumerate needed updates

```python
params = {
    "page": 1,
    "page_size": 100,
    "sort": "title",
    "order": "asc",
    "applicability": "needed",
}
updates = session.get(f"{base}/updates", params=params, timeout=60)
updates.raise_for_status()
for update in updates.json()["items"]:
    print(update["id"], update["title"])
```

### Preview and apply approvals

Use catalog update GUIDs and persisted WSUS group IDs. The authenticated principal, not the supplied `actor`, is written as the authoritative actor.

```python
payload = {
    "update_ids": ["00000000-0000-0000-0000-000000000001"],
    "group_ids": [12],
    "state": "approved",
    "actor": "cmdb-patch-integration",
    "source": "developer-api",
    "justification": "CHG012345 pilot approval",
    "reboot_policy": "respect_client_policy",
    "apply_to_children": False,
}

preview = session.post(f"{base}/approvals/dry-run", json=payload, timeout=60)
preview.raise_for_status()
impact = preview.json()
if impact.get("blocked_reasons"):
    raise RuntimeError(impact["blocked_reasons"])

commit = session.post(f"{base}/approvals", json=payload, timeout=60)
commit.raise_for_status()
```

Never use a group approval to decline an update globally. Use the dedicated global update-state route exposed by the live route catalog.

### Poll an asynchronous job

```python
import time

job_id = accepted_response.json()["job_id"]
while True:
    job_response = session.get(f"{base}/jobs/{job_id}", timeout=30)
    job_response.raise_for_status()
    job = job_response.json()
    if job["state"] in {"completed", "failed", "cancelled"}:
        break
    time.sleep(2)
```

Use bounded polling intervals and an overall deadline. Queue acceptance is not execution success; inspect the final job result and related per-target resources.

## 9. Endpoint families

The live **Administration > Developer API** page lists every registered route, required permission, operation ID, and resource family. Major families are:

- Identity and access: `/auth/*`, `/admin/scopes/*`
- Directory and onboarding: `/directory/*`
- Computers and groups: `/hosts/*`, `/clients/*`, `/groups/*`
- Updates and approvals: `/updates/*`, `/approvals/*`, `/approval-templates/*`, `/automatic-approval-rules/*`
- Synchronization and content: `/synchronization/*`, `/sync/options`, `/update-categories`, `/content/*`
- Compliance and reports: `/compliance/*`, `/reports/*`
- Operations: `/jobs/*`, `/remediations/*`, `/troubleshooting/*`
- Audit and evidence: `/audit/*`, `/traffic/*`, `/captures/*`, `/sessions/*`, `/evidence/*`, `/replay/*`
- Group Policy: `/group-policy/*`

Because prefix routes perform operation dispatch from the trailing path, consult the live OpenAPI document and route catalog rather than constructing unlisted suffixes.

## 10. Compatibility and integration rules

- Treat `/api/v1` as the versioned contract. Do not call internal Python modules or the SQLite/PostgreSQL database directly.
- Ignore unknown response fields so additive server upgrades remain compatible.
- Do not send unknown request fields; most write schemas forbid them.
- Persist stable IDs, not display names, where an endpoint supplies both.
- Re-read the target before a destructive or high-impact mutation.
- Use dry-run and preview hashes where available.
- Log correlation IDs, object IDs, job IDs, and the integration's change/ticket reference.
- Do not infer installation success from approval or queue acceptance. Use host-update state, compliance, job, and deployment-target results.
- The server has no general webhook contract yet. Use bounded polling for asynchronous work.
- Review the live OpenAPI document after every server upgrade and run a non-production contract test before enabling writes.

## 11. Discovery resources

| Resource | Purpose |
|---|---|
| `GET /api/v1/developer/routes` | Live route, operation, permission, plugin, and family catalog |
| `GET /api/v1/developer/openapi` | Authenticated downloadable OpenAPI document |
| `GET /api/openapi.json` | Canonical FastAPI OpenAPI document on the admin listener |
| `GET /api/docs` | Interactive FastAPI documentation on the admin listener |
| `GET /api/v1/auth/me` | Effective caller identity, roles, permissions, and scope |
| `GET /api/v1/auth/roles` | Role definitions and permissions |
| `GET /api/v1/config` | Redacted live limits and listener configuration |
| `GET /api/v1/capabilities` | Enabled/disabled server capabilities |
| `GET /api/v1/version` | Server version |

## 12. WSUS protocol implementation

The administrative API is only the control plane. It is not used by Windows Update Agent and it is not the upstream synchronization protocol. Developers reproducing the complete service should read [WSUS_PROTOCOL_IMPLEMENTATION.md](WSUS_PROTOCOL_IMPLEMENTATION.md), which documents the missing implementation layer between the Microsoft MS-WSUSSS/MS-WUSP wire contracts and a working server: operation sequencing, durable population, per-client catalog projection, identity correlation, content authorization, report qualification, recovery, and project-observed WUA behavior.

The same material is available in the WebUI under **Administration > Protocol Architecture** and **Help > WSUS protocol implementation details**.
