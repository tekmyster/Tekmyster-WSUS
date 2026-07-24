# Production-Test Readiness And Three-Pass QA

Last verified: 2026-07-17. A score of 10 means complete Microsoft WSUS-equivalent behavior. The 9/10 values below are preserved as historical scores for explicitly bounded lab scopes; they are not current corporate-production ratings. Current corporate ratings are maintained in `TASK_LIST.md` and `docs/PRODUCTION_GAP_ANALYSIS.md`.

## Readiness Scorecard

| Workstream | Scoped production-test readiness | Claimed boundary | Full Microsoft parity |
|---|---:|---|---:|
| Microsoft synchronization compatibility | 9.0/10 | Explicit, allowlisted MS-WSUSSS probe, complete 81,826-revision baseline, and transactional import | 6.8/10 |
| Client/version compatibility breadth | 9.0/10 | Six exact x64 fixtures; no extrapolation to nearby builds | 3.5/10 |
| Production persistence and deployment | 9.0/10 | PostgreSQL 17/Alembic, Docker/Linux evidence, logical backup/restore | 8.3/10 |
| Group Policy addon | 9.0/10 | Read-only inventory, RSoP evidence, effective policy, drift, and opt-in bounded writes | 5.5/10 |
| PowerShell management addon | 9.0/10 | Implemented authenticated admin API, package `0.15.0` | 6.9/10 |
| Observed WUA protocol workflow | 9.0/10 | Exact bounded fixtures plus one end-to-end install | 5.0/10 |
| Metadata, content, and approvals | 9.0/10 | Authentic fixture/content, templates, ring promotion, guarded undo, and evidence-qualified approvals | 7.2/10 |
| Products, classifications, and content selection | 9.0/10 | Authentic Microsoft hierarchy/filter, durable selection, bounded verified content jobs | 6.0/10 |

The bounded historical scopes passed their stated three-pass gates. Against the current corporate charter, weighted overall readiness is approximately 6.4/10. The full Microsoft metadata baseline and restart recovery are now proven, but real-client breadth, production IdP validation, HA/PITR, multi-publication-window synchronization, and broad content/install evidence still block a production-support claim.

## Three-Pass Results

| Workstream | Pass 1: contract/static | Pass 2: integration/failure | Pass 3: live/recovery | Result |
|---|---|---|---|---|
| Microsoft synchronization | Cancellation/recovery plus XML/size/redirect/allowlist contracts | Direct Microsoft sweep: 192 HTTP-200 exchanges, 18,628 revisions, 40,606,001 response bytes | Job 19 completed all 81,826 revisions; bounded reconciliation parsed 81,826 software records with zero errors, and restart recovery preserved completion while failing stale jobs explicitly | Pass for first-baseline production testing |
| Client breadth | Six compact golden contracts and three compatibility-evidence tests | Cold controlled scan for Server 2016/2019/2022/2025 and Windows 10/11 | Warm scan and exact rollback for every row; Server 2022 repeated after final listener refresh | Pass for six exact builds |
| Persistence | Schema/migration tests and PostgreSQL disposable integration | PostgreSQL non-superuser contract at `0017_approval_undo_history`; SQLite/PostgreSQL behavior checks | 155,880-byte logical archive restored in one transaction with exact 50-table parity | Pass for production testing |
| Group Policy | Provider, transaction, precedence, drift, dry-run, and write-denial tests | Three read-only domain inventory passes: 47 computers, 3 GPOs, 2 links | Client-local RSoP hash plus empty effective-policy ledger; packaged module API verification | Pass in read-only scope |
| PowerShell | Parser clean and 35 Pester contracts | Version `0.15.0` package built and checksummed | Named identity, dry-run/commit safeguards, paging, jobs, synchronization cancellation, reports, remediation, templates, promotion, and undo contracts | Pass for implemented API |
| Observed WUA workflow | SOAP/golden/negative/property contracts | Exact cold scan workflows across protocols 1.40, 2.0, 2.32, 2.50, and 2.90 | Warm workflows, append-only bundles, rollback, and fresh Server 2022 repeat | Pass for exact matrix |
| Metadata/content/approvals | Offline parser, relationship, content, range, approval, reconciliation, template, promotion, and undo tests | Authentic Microsoft records staged; durable conflict/policy previews and PostgreSQL approval contracts | Authentic KB4589208 discovery/download/install/reboot/post-scan plus guarded recovery evidence | Pass in bounded fixture scope |
| Products/classifications/content selection | Schema, filter-shape, hierarchy, parser, URL allowlist, byte-bound, atomic-stage, and digest contracts | SQLite and PostgreSQL restart persistence; exact previews; selection/content jobs and failure states | Microsoft accepted a 134-product/two-classification `GetConfig=false` filter and returned 81,826 revisions; one 2,039,400-byte file was fetched and SHA-1 verified | Pass in controlled production-test scope |

## Current Automated Gate

- Python: `111 passed`, `1 skipped`, and `6 subtests passed`.
- PostgreSQL 17 current-head integration: `1 passed` at `0017_approval_undo_history`; the 155,880-byte custom archive restored in one transaction with exact parity across all 50 public tables and retained the migration head. The credential-safe operational backup/restore scripts passed a separate empty-database service-file smoke on the same 50-table schema family.
- Ruff: clean across the repository.
- mypy: clean across 29 source files.
- PowerShell: parser clean; 35 Pester 6.0 tests passed.
- PowerShell package: `dist/WSUSResearch-0.15.0.zip`; the checksum is recorded in `docs/POWERSHELL_MANAGEMENT.md`.
- Runtime dependency audit: no known vulnerabilities after upgrading PyJWT to 2.13.0.
- Live report QA: global snapshot plus PDF generation/download passed with stored size and SHA-256 validation and no internal path disclosure.
- Scheduled-report QA: atomic due claims, named run-now requests, background jobs, JSON/CSV generation, bounded retention, OpenAPI/RBAC, and immutable trend deltas pass on SQLite; schedule persistence/trend reads pass on PostgreSQL.
- Final live SQLite backup: 28,100,706,304 bytes, full integrity `ok`, schema 17, zero active jobs, and SHA-256 `d11638f962494d8e1d03f585f610b2db4a73dca0f60f80e07f4bebc8de4f3c7f`.

## External And Deliberate Boundaries

- Native Windows Server 2022 WSUS remains in `Categories`, `0/16193`, while Microsoft supplies identities rejected by SUSDB as `invalid update identity in XML`. A direct bounded MS-WSUSSS sweep succeeds, so this is retained as upstream/native evidence rather than hidden as local success.
- A WUA-to-reference WSUS semantic differential has not been captured. Server-to-server reference and Microsoft evidence exists, but it does not substitute for that client differential.
- Scheduled/manual sync now runs autonomously and the 81,826-revision baseline plus one exact-reuse cycle are complete. Repeated incrementals across future publication windows, BITS/resumable transfer, replica deployments, reporting rollup, controlled domain GPO mutation, HA/failover, and broad multi-update installation remain outside the production-support claim.
