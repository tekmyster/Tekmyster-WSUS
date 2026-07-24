# Production UI Workflow Design

The frontend is an operational console, not a marketing surface. Every table is backed by real
server pagination/filtering/sorting and shows unknown, failed, stale, and unsupported state.

## Primary Workflows

1. Synchronization setup: choose upstream/proxy, products, classifications, and languages; preview
   revision count and bytes; save; start or schedule sync; inspect errors and history.
2. Update selection: default to all matching updates, explicitly deselect exceptions, preview
   content impact, commit selection, start download, and inspect verification/quarantine state.
3. Deployment: select updates and rings/groups, enter justification/deadline/reboot policy,
   preview devices/content/conflicts/risk, satisfy optional second approval, then commit.
4. Devices: search inventory, inspect identity/evidence/scan/report state, resolve duplicate IDs,
   manage groups/tags, and open remediation.
5. Compliance: move from executive totals to group/device/update evidence; unknown remains a
   first-class actionable bucket; export or schedule a report.
6. Operations: inspect jobs, sync/content health, alerts, audit integrity, service metrics, and
   privileged troubleshooting evidence.

## Access Behavior

Navigation and actions are permission-aware, but backend authorization remains authoritative.
Production sign-in uses OIDC authorization code with PKCE or a same-site backend session design;
the current pasted bearer-token field is lab-only and must not ship as the production login flow.
