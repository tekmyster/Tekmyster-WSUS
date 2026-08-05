# User Guide

Tekmyster WSUS 0.9.0-beta.4 is a beta Windows-compatible WSUS server written in Python for non-Windows server platforms. This guide explains the daily operator workflow in the web console and points to the backend process required to build the Microsoft synchronization path.

Do not treat this project as a complete Microsoft WSUS replacement yet. Compatibility is limited to the tested matrix in [COMPATIBILITY.md](COMPATIBILITY.md).

## Access

The web console is served by the WSUS listener:

- Local lab: `http://127.0.0.1:8080/ui/`
- Default container deployment: `https://<server>:8443/ui/`

The console calls `/ui-api/v1/*` on the same listener. Administrative routes require an authenticated principal. On a new local-authentication deployment, open **Connection > Complete first-run administrator setup**, enter the one-time setup token configured on the server, and choose the first local administrator credentials. No default credentials exist. Private management networks can use the loopback/private-network bootstrap exchange, administrators can paste an issued bearer token, and named administrators can use **Connection > Sign in with a local administrator account** or **Sign in with Active Directory**. OIDC deployments use an identity-provider-issued bearer token because the backend does not currently expose an interactive browser authorization flow.

Tokens are session-only by default. Select **Remember on this browser** only when persistent browser storage is acceptable under local security policy. The console never reveals a token after connection and clears stale credentials after `401 Unauthorized`. A `403 Forbidden` response keeps the session and reports that the current principal lacks permission for the requested object or action.

![Overview screen](screenshots/overview.png)

## Operator Workflow

1. Open the console and connect.
   Use private-network bootstrap, an issued bearer token, or Active Directory sign-in. A healthy connection shows `Connected`, `Service ready` or `Service reachable`, and `Console data loaded.`

2. Check Overview.
   Use the Overview page for readiness, last synchronization, client counts, compliance counts, content warnings, and recent administrative actions.

3. Configure products, classifications, languages, and content mode.
   Open Options to control which Microsoft update categories are synchronized and how content is delivered.

4. Synchronize metadata.
   Open Synchronizations and select `Synchronize Now`, or let the configured scheduler run. Review last run status, selected products, classifications, languages, and synchronization history.

5. Review updates.
   Open Updates to search the catalog, review approval state, inspect download status, and approve or decline updates for target groups.

6. Manage computers and groups.
   Use Computers, Directory, and Computer Groups to inspect managed hosts, domain and non-domain clients, deployment rings, and scoped ownership.

7. Monitor reports and compliance.
   Use Reports for compliance summaries, snapshots, exports, and scheduled reports.

8. Investigate failures.
   Use Troubleshooting for client errors, failed updates, synchronization errors, content errors, event log evidence, and advanced diagnostics.

9. Review administration.
   Use Administration for users and roles, scoped administrators, API tokens, audit logs, server health, plugins, and advanced diagnostics.

## Updates

The Updates page is the primary update approval and download workspace.

![Updates screen](screenshots/updates.png)

Use this page to:

- Search by title, KB, or update ID.
- Filter by approval state, product, classification, severity, and download status.
- Review catalog, selected, downloaded, and expected-byte counts.
- Approve or decline selected updates.
- Preview and commit download-selection changes.
- Open an update detail page for metadata, content, applicability, and approval evidence.

Approval changes are audited. Select updates, choose **Approve** or **Decline**, select one or more computer groups, set the approval action and optional deadline/reboot policy, provide the required justification, and choose **Preview**. **Apply Approval** remains unavailable until the exact current selection has a successful preview. Changing the selection or form invalidates that preview.

## Options

The Options page maps to WSUS-style synchronization settings.

![Options screen](screenshots/options.png)

Use this page to:

- Select products and product families.
- Select classifications such as Security Updates or Critical Updates.
- Select metadata languages.
- Choose content delivery behavior.

Content delivery modes are:

- `local`: the server downloads, verifies, stores, and serves selected files.
- `microsoft_update`: the server manages metadata and approvals, but clients download approved files from Microsoft Update.
- `on_demand_cache`: clients receive this server's content URL; cache misses trigger bounded, verified fetches from Microsoft content hosts.

Changing options does not silently download all content. Use previews and content jobs to verify expected impact.

The connected-client Windows version helper selects exact catalog products only. It does not inherit unrelated or legacy products merely because they belong to a broad Windows family. Products that correspond to connected clients but are absent from the synchronized catalog remain visible and disabled with an explanation.

## Synchronizations

The Synchronizations page monitors metadata import from Microsoft Update.

![Synchronizations screen](screenshots/synchronizations.png)

Use this page to:

- Queue a manual synchronization.
- Review current and last run status.
- Confirm selected products, classifications, and languages.
- Navigate back to product/classification and file/language options.
- Review synchronization history when records exist.

The backend persists synchronization state only after a complete import phase. Interrupted runs are recovered by the scheduler and logged as jobs and audit events.

## Computers And Directory

The Computers page uses the connected Active Directory hierarchy as its primary selection surface. The actual domain is the root; organizational units, containers, nested branches, and computers remain under their directory parents. Distinguished names appear only in details, not as tree labels.

Use the tree to:

- Expand and collapse domain branches without losing selection.
- Search by computer name, FQDN, OU, operating system, IP address, or WSUS client ID.
- Filter by domain state, management state, update state, operating system, group, contact age, and enabled state.
- Select computers individually, by range, or through a parent branch checkbox.
- Review checked, unchecked, and indeterminate parent states.
- Open matched computer properties from the context menu.
- Preview Group Policy or direct-script deployment for the selected computers.

The console does not classify servers from hostnames. It uses normalized directory/backend attributes where supplied and otherwise shows a neutral computer type. Directory credentials stay on the server and are never returned to the browser.

Deployment **Apply** remains disabled until the exact target/method/task configuration passes Preview. Queue acceptance is not reported as execution success. Live per-computer pending, running, success, failure, cancelled, unreachable, error, and output states are shown when the backend supplies them. See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for provider limitations.

## Troubleshooting

The Troubleshooting page is the first stop for operational investigation.

![Troubleshooting screen](screenshots/troubleshooting.png)

Use this page to:

- Review failed updates and client errors.
- Inspect synchronization errors.
- Inspect content errors and missing files.
- Open event/audit evidence.
- Open advanced diagnostics.

For deeper evidence, use the authenticated admin API endpoints for logs, captures, audit integrity, traffic, protocol status, and troubleshooting bundles. See [ENDPOINTS.md](ENDPOINTS.md).

## Administration

The Administration page is the control plane for access, audit, and server state.

![Administration screen](screenshots/administration.png)

Use this page to:

- Add and edit local administrator accounts and validated Active Directory users under **Users and Roles**.
- Assign one or more Update Services roles, including Global Administrator, Patch Administrator, Approval Manager, reporting/viewer, helpdesk, and system-operation roles.
- Grant access to **All Update Services** or restrict an administrator to selected OUs, Active Directory security groups, and WSUS computer groups.
- Preview the effective access summary before saving and record a required audit justification.
- Enable or disable an administrator; role, password, and enabled-state changes revoke that administrator's existing application sessions.
- Use **Scoped Administrators** for advanced scope-only maintenance.
- Create and revoke API tokens.
- Open **Developer API** for the canonical base URL, authentication and request contracts, copyable Python/PowerShell examples, error handling, OpenAPI download, and the live permission-aware endpoint catalog.
- Open **Protocol Architecture** for the upstream MS-WSUSSS sequence, durable metadata-population pipeline, per-client MS-WUSP exchange, content/reporting boundaries, implementation-gap ledger, and live protocol status. Use [WSUS_PROTOCOL_IMPLEMENTATION.md](WSUS_PROTOCOL_IMPLEMENTATION.md) when reproducing or extending the service.
- Review audit logs.
- Check server health and plugin inventory.
- Open advanced diagnostics.

Production deployments should keep the admin listener restricted to localhost, VPN, or a private management network even though the web console is served from the WSUS listener.

Developers should start with [DEVELOPER_API.md](DEVELOPER_API.md) and use the canonical `/api/v1` routes on the administrative listener. The `/ui-api/v1` paths are same-origin WebUI aliases and are not the external integration contract.

To add or edit an administrator, open **Administration > Users and Roles** and follow the four-page wizard: **Account**, **Roles**, **Computer Scope**, and **Confirmation**. For a domain user, select **Find**, then choose a result returned by Active Directory; free-form domain identities are not accepted. On Computer Scope, choose **Select OUs...** or **Select Groups...** for a Microsoft-style searchable, multi-select directory object picker. You may instead type distinguished names manually, one per line; values entered manually that are not present in the synchronized directory are preserved when the picker is applied. Review the effective-access summary, provide the audit justification, and select **Finish**. Local passwords require at least 12 characters and are stored only as PBKDF2-SHA256 hashes. Domain passwords remain in Active Directory and are never stored by this server.

## Programmatic Administration

Administrators should use the WebUI for normal operations. For approved automation, use the documented administrative API and the retained `scripts/invoke-admin-api.ps1` request helper. Open **Administration > Developer API** or see [DEVELOPER_API.md](DEVELOPER_API.md) for authentication, scopes, examples, and the live endpoint catalog.

## Connect Windows Clients

Configure Windows Update policy by Group Policy or your established device-management platform. Set both **Specify intranet Microsoft update service location** values to the Tekmyster WSUS client URL, distribute the issuing TLS certificate to the computer trust store when an internal CA is used, and assign client-side targeting only when that mode is enabled. Confirm the computer appears in **Computers** after its first detection cycle. See [GROUP_POLICY_SETTINGS.md](GROUP_POLICY_SETTINGS.md) and the WebUI Help connection section for the full workflow.

## Daily Checks

- Confirm `/health` on the WSUS listener.
- Confirm `/api/v1/ready` on the admin listener.
- Review Synchronizations for failed or stale runs.
- Review Content Status for missing or failed downloads.
- Review Audit Log for denied authentication or authorization.
- Review Troubleshooting for client, content, and synchronization failures.
- Run a controlled client scan before expanding approvals to broader groups.

## Related Documentation

- [Microsoft backend replication process](MICROSOFT_BACKEND_REPLICATION_PROCESS.md)
- [WSUS protocol and data-pipeline implementation](WSUS_PROTOCOL_IMPLEMENTATION.md)
- [Installation](installation.md)
- [Configuration](configuration.md)
- [Container deployment and updates](container-deployment.md)
- [Endpoints](ENDPOINTS.md)
- [Security model](SECURITY_MODEL.md)
- [Known limitations](KNOWN_LIMITATIONS.md)
