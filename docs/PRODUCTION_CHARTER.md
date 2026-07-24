# Production Corporate WSUS Alternative Charter

## Product Boundary

The target product is a corporate update-management service that autonomously synchronizes
Microsoft update metadata, applies administrator-owned product/classification/language and
approval policy, downloads and verifies selected content, and serves compatible Windows Update
Agent clients. Windows clients initiate scans and reports; the server does not claim a push
connection to Windows Update Agent.

Every capability is labeled as one of:

- **Supported**: production implementation, documentation, monitoring, recovery, and required
  real-client validation are complete.
- **Preview**: implemented behind explicit opt-in but missing one or more production gates.
- **Lab only**: research/capture behavior that is disabled in production mode.
- **Unsupported**: rejected explicitly and retained as an observable compatibility gap.

## Acceptance Workstreams

### Identity And Security

- [ ] Active Directory/LDAP integration and OIDC or SAML enterprise sign-in.
- [ ] Optional Entra ID through standards-based OIDC, including IdP-enforced MFA.
- [ ] Group-to-role mapping for Global Administrator, Patch Administrator, Approval Manager,
  Compliance Viewer, Audit Viewer, Helpdesk Operator, System Operator, and Read-only Viewer.
- [ ] Named identity for sensitive actions; scoped, expiring, rotatable, revocable automation
  tokens; configurable session lifetime; login/logout/failure/privilege/API audit.
- [ ] CSRF-safe browser flow, secure cookies when cookies are used, input/output controls,
  TLS, rate limits, secret storage, capture authorization, redaction, dependency/security scans,
  encrypted backups, and least-privilege service identities.
- [ ] Shared bootstrap token disabled by default and forbidden in production mode.

### Microsoft Synchronization And Content

- [ ] Scheduled/manual/incremental synchronization from Microsoft Update with retry/backoff,
  a singleton lease, interrupted-run recovery, history, errors, product/classification/language
  selection, revisions, supersedence, cleanup, proxy, and strict TLS validation.
- [ ] Feasibility-qualified upstream WSUS source and supported disconnected import packages.
- [ ] Policy-controlled content retrieval from allowlisted domains with proxy, throttling,
  maintenance windows, size controls, resumable jobs, digest/signature verification, quarantine,
  cleanup, readiness tracking, and local/network/object-storage provider contracts.
- [ ] Reliable full and byte-range serving; unverified or unauthorized content is never exposed.

### Windows Client Compatibility

- [ ] Correct identity, cookies, synchronization, reporting, applicability, download, install,
  reboot, and failure behavior for supported WUA protocol versions.
- [ ] Safe capture and explicit faults for unknown operations without degrading supported clients.
- [ ] Real-client fixtures and cold/warm/detection/download/install/failure/reboot/post-install/
  supersedence/decline/unknown-operation tests for Windows Server 2016, 2019, 2022, and 2025,
  Windows 10 Enterprise/LTSC, and Windows 11 Enterprise.

### Devices, Targeting, And Approvals

- [ ] Durable identity and inventory, duplicate-ID detection, stale/retired lifecycle, manual and
  dynamic groups, deployment rings, pilot/production rollout, AD OU/group mapping, and import/export.
- [ ] Manual approve/decline/not-approved states, expiry, deadlines, staged promotion, templates,
  justification, optional two-person control, emergency path, maintenance/reboot awareness,
  exact dry runs, conflict detection, history, and technically safe undo.

### Compliance, Reporting, And Remediation

- [ ] Per-device/update/group/ring evidence-qualified compliance with Installed, Needed, Failed,
  Not applicable, Unknown, Pending download/install/reboot, Superseded, Declined, and Not approved.
- [ ] Timestamped snapshots, trends, executive/security/failure/unknown/stale/reboot dashboards,
  CSV/JSON/PDF exports, scheduled reports, and report API.
- [ ] Failed/stale/duplicate/missing-content/sync/reporting remediation, retry/requeue/recalculate,
  expiring business exceptions, status tracking, PowerShell export, notifications, and optional
  ticketing/remote-trigger integrations.

### Platform And Operations

- [ ] PostgreSQL production storage, forward migrations, indexes, durable job queue/workers,
  concurrent client handling, scalable content serving, health/ready/metrics, alerts, HA guidance,
  tested encrypted backup/restore, DR, and upgrade/rollback.
- [ ] Validated deployment tiers for 500, 5,000, and 50,000+ devices.
- [ ] AD/LDAP, GPO inventory/drift, proxy, syslog/SIEM, REST/OpenAPI, webhooks, SMTP, TLS lifecycle,
  PowerShell, and documented SCCM/MECM, Intune, Entra, Power BI, ServiceNow/Jira, Splunk/Sentinel
  coexistence posture.

### Administration And API

- [ ] Production UI for dashboard, devices, groups, rings, updates, approvals/history, compliance,
  reports, synchronization, content, jobs, alerts, audit, settings, RBAC, system health, and
  troubleshooting with paging/filtering/saved views/exports and visible unknown state.
- [ ] Versioned REST API with named identity, scoped tokens, server-side pagination/filter/sort,
  idempotency keys, correlation IDs, consistent errors, rate limits, audit, and webhooks.

### Migration And Documentation

- [ ] Import feasible WSUS groups, selections, approvals, and metadata; document GPO repointing,
  pilot migration, coexistence, and rollback.
- [ ] Architecture, installation, upgrade, backup/restore, hardening, RBAC, administrator,
  troubleshooting, API, client matrix, limitations, migration, and DR guides.

## Immediate Roadmap

1. Enforce production/lab separation; implement OIDC identity/RBAC/scoped tokens and durable audit.
2. Complete PostgreSQL schema and operational foundations, autonomous synchronization, and
   verified content lifecycle.
3. Connect effective approvals and deployment state to the WUA catalog and complete compliance.
4. Expand real-client validation and enterprise reporting, backup, directory, GPO, and integration
   workstreams.
5. Execute functional, security/data-integrity, and production-operability QA for each release gate.

## Production Definition Of Done

The product is not represented as a production WSUS alternative until every acceptance criterion
in the user-approved charter and `TASK_LIST.md` is complete, supported Windows clients pass real
end-to-end tests, backup/restore and upgrade/rollback drills pass, security review has no unresolved
release-blocking finding, and remaining limitations are explicitly documented.
