# Production Gap Analysis

Last updated: 2026-07-17. Scores are engineering readiness estimates, not Microsoft certification.

| Area | Current state | Score | Release-blocking gaps |
|---|---|---:|---|
| Enterprise identity | OIDC signature/issuer/audience validation, group-role mapping, eight roles, scoped revocable API tokens, named audit, current JWT security release | 6.0/10 | Browser PKCE/session flow, LDAP/SAML provider, privilege-change workflow, IdP matrix |
| Production modes | Production rejects bootstrap auth, SQLite, missing TLS, and disabled scheduling | 7.0/10 | Secret-manager provider, configuration policy tests in deployed container |
| PostgreSQL | SQLAlchemy PostgreSQL path, non-superuser SCRAM contract at Alembic 0017, credential-safe operational scripts, versioned logical archives, and exact 50-table current-head restore parity | 8.3/10 | PITR, replication/failover, encrypted-media restore drill, capacity tests and production retention policy |
| Microsoft synchronization | Scheduled/manual two-phase sync, complete 81,826-revision baseline, zero-fetch exact reuse, bounded streaming relationship reconciliation, safe anchors, retry/backoff, audited restart recovery, authenticated queued/active cancellation, proxy/TLS, filters, evidence, and bounded authentic 136.22 MB metadata support | 6.8/10 | Multi-publication-window cycles, cleanup lifecycle, upstream WSUS matrix, distributed lease and in-flight HTTP interruption |
| Content | Selection previews, allowlisted fetch, bounded bytes, redirect controls, digest plus Windows Authenticode policy, physical quarantine, range serving, client authorization | 6.5/10 | Catalog-signature edge cases, async workers, throttle/windows, cleanup, shared/object storage and broad package matrix |
| WUA compatibility | Core SOAP workflow, cookies, 200-item batching, dependency closure, changed/out-of-scope deployments, reporting capture | 5.0/10 | Full abstract-data-model behavior and required OS cold/warm/download/install/report matrix |
| Approvals | Durable justification/deadline/expiry/reboot/maintenance policy, relative-deadline templates, conflict-aware deployment-ring promotion, guarded latest-decision undo, emergency path, two-person control, impact warnings, history and effective targeting | 6.6/10 | Maintenance enforcement, distributed-writer concurrency validation and reference parity |
| Compliance | Evidence-qualified eleven-state model, immutable snapshot trends/deltas, hash-verified JSON/CSV/PDF exports, durable scheduled-report jobs/retention, expiring exceptions, and idempotent remediation cases | 6.7/10 | Calendar/notification schedules, distributed recovery and real install evidence breadth |
| Devices/groups | Inventory, identities, duplicate actions, manual groups/rings, validated dynamic rules and exact materialized membership | 5.5/10 | Scheduled evaluation, retirement, AD mapping, import/export, scale validation |
| Audit/security | Named API access audit, redaction, RBAC, hash chain and integrity check, rate/body bounds | 5.5/10 | External append-only sink, retention/legal hold, CSRF browser architecture, deep security review |
| Operations/HA | Health/readiness/metrics, Compose production-test topology, audited in-process job recovery, PostgreSQL logical restore evidence, and a full-integrity 28.1 GB live SQLite baseline backup | 4.2/10 | Distributed durable queue, alerts, HA, PITR/DR, upgrade/rollback drill, 500/5K/50K load tiers |
| UI | Concurrent frontend work uses real management API | 4.0/10 | OIDC browser flow, complete operational views, accessibility and end-to-end workflows |

## WSUS Parity Boundary

The service is already more explicit than WSUS about evidence and unknown states, but it is not
yet a production replacement. Weighted corporate readiness is approximately 6.4/10. The release
blockers are real WUA breadth, end-to-end content and install reporting, advanced approval
semantics, enterprise operations, and HA/DR. SCCM/MECM and
Intune coexistence is planned; dual policy authority over the same device is not supported.
