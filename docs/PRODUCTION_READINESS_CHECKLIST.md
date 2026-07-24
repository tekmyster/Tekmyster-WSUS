# Production Readiness Checklist

No unchecked release gate may be described as supported.

- [ ] OIDC/Entra production tenant, MFA policy, role mappings, break-glass and token rotation tested.
- [ ] PostgreSQL migration 0017+, indexes, TLS, HA, PITR, encrypted backup and isolated restore pass.
- [x] PostgreSQL 17 head `0017_approval_undo_history` non-superuser contract, credential-safe script smoke, and logical backup/isolated restore exact 50-table comparison pass.
- [ ] Scheduled incremental Microsoft synchronization and interrupted recovery pass repeatedly.
- [ ] Selected content downloads, signature/digest verification, quarantine, cleanup and serving pass across the package matrix. Digest, Windows Authenticode, quarantine, authorization and range paths have focused coverage.
- [ ] Required Windows client/server compatibility matrix passes end to end.
- [ ] Approval rings, promotion, template CRUD, maintenance enforcement, concurrent changes and undo pass. Deadline, expiry, justification, conflicts and distinct second-person control have automated coverage.
- [ ] Full evidence-qualified compliance and broad real-client evidence pass. Snapshots/trends, exports, interval schedules/background jobs/retention, expiring exceptions, and remediation case contracts have focused SQLite and PostgreSQL coverage.
- [ ] AD/GPO, PowerShell, SIEM/webhook/SMTP and certificate operations meet their support tier.
- [ ] Health, metrics, alerts, runbooks, HA, DR, upgrade and rollback drills pass.
- [ ] 500, 5,000 and 50,000+ device load tiers meet documented SLOs.
- [ ] Three-pass QA and independent security review have no unresolved release blocker.
- [ ] WSUS pilot migration, coexistence boundaries and rollback are approved and rehearsed.
- [ ] Known limitations and supported/preview/lab/unsupported labels are published.
