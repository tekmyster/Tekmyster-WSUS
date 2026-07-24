# PostgreSQL Deployment

PostgreSQL is the normal production-test and integration backend. SQLite remains supported only for lightweight local tests and capture portability where backend differences are immaterial.

## Controls

- SQLAlchemy 2.x supplies pooled, pre-pinged connections for SQLite and PostgreSQL.
- Alembic applies transactional production migrations before Store startup.
- Health and configuration return a credential-free database identity.
- The Compose deployment waits for PostgreSQL health and requires explicit secrets and a database URL.
- The application role is non-superuser, cannot create databases or roles, and owns only its application database.
- The local integration server binds PostgreSQL only to loopback. External production deployments must use a private network and TLS or a managed PostgreSQL service.

## Migration

`tools/migrate_database.py` copies an existing SQLite Store to an initialized PostgreSQL database in foreign-key order. The destination must be empty unless `--replace` is explicitly supplied. It preserves IDs, resets PostgreSQL sequences, and compares row counts and canonical SHA-256 values for every copied table inside a transaction.

```powershell
$env:WSUS_RESEARCH_DATABASE_URL = 'postgresql+psycopg://...'
python tools/migrate_database.py --source work\wsus-research.sqlite3 --output work\migration-report.json
```

Back up the source and destination before `--replace`. A failed copy transaction rolls back the destination. Keep the source SQLite database unchanged until application restart, API parity, PowerShell checks, and recovery restart all pass.

## Recovery Evidence

On 2026-07-16 PostgreSQL 17 produced a custom-format logical backup of the integration database, restored it into an isolated database, and matched migration revision `0004_policy_observation_ledger` plus synchronization, capture, GPO, and policy-ledger row counts exactly. The 3,120,054-byte backup is `work/postgres-backup/wsus_research-20260716.qa.dump` with SHA-256 `34f7c6d1f689f1e443bffe40b403e9ccaa92e28d98d0ddefd7ccd698d6b04035`. The isolated restore database was removed after verification.

The Products/Classifications/content-selection slice was subsequently validated from an empty PostgreSQL 17 schema at Alembic head `0005_sync_content_options`.

On 2026-07-16, current head `0010_content_signature_quarantine` passed the complete PostgreSQL 17 Store integration contract as a dedicated non-superuser SCRAM role. A 130,685-byte custom-format logical backup was restored into an isolated database at the same head; all 42 public table row counts matched, and the restore database was removed. The backup is `work/postgres-backup/wsus_research-0010-20260716.qa.dump` with SHA-256 `f7c8e4235a1a83ac50ac955fa47dd14c6242cf58c73c27056cd47ba3c4de29dd`. The temporary loopback-only bootstrap exception was removed, `pg_hba.conf` was restored to SHA-256 `ef22bb9557eb84f3dbedbb3219120ee95028fc7ada5f1d2fcc16d7f05d41eabf`, and passwordless superuser access was rejected after reload.

Head `0011_group_policy_change_transactions` subsequently passed PostgreSQL integration and produced `work/postgres-backup/wsus_research-0011-20260716.qa.dump` (134,808 bytes, SHA-256 `9cc5b7fb3a67e9374995b7d9e1291725b00081350cfc2758f923137fa054fa59`). Current head `0012_compliance_snapshots_reports` passes the same non-superuser Store contract. Its custom archive is `work/postgres-backup/wsus_research-0012-20260716.qa.dump` (142,062 bytes, SHA-256 `a6015e518d8a2419416b0ff0b2428ec8a9bac6354dfea24cf2df67b5306e7187`); `pg_restore --list` confirms both new tables, their data entries, sequences, indexes, primary keys, and report-to-snapshot foreign key. A separate full restore drill at `0012` is still required before promoting the backup gate beyond production testing.

Current head `0013_synchronization_identity_reuse` also passes the dedicated PostgreSQL contract. Archive `work/postgres-backup/wsus_research-0013-20260716.qa.dump` is 142,164 bytes with SHA-256 `9b584fbdf67400bbbdca14e55e32d97818725ce8e3811df96fd0ffa879bd29a4`; its catalog contains the synchronization-run table/data/sequence objects carrying the new reuse counter. A clean, single-transaction restore into the dedicated QA database retained exact row-count parity across all 45 public tables, restored Alembic head `0013_synchronization_identity_reuse`, and retained the reuse column.

Head `0014_operations_workflows` passes the same dedicated non-superuser PostgreSQL 17 Store contract. Archive `work/postgres-backup/wsus_research-0014-20260717.qa.dump` is 148,016 bytes with SHA-256 `f5590a99e79c3dfaabb5fa44c5be744d9fda52390a4d15b86ead3f3999507096`. A clean isolated restore retained exact row-count parity across all 48 public tables and restored migration head `0014_operations_workflows`, including dynamic-group rules, compliance exceptions, and remediation items.

Current head `0015_report_schedules_trends` passes the complete non-superuser contract including report-schedule persistence and trend reads. Archive `work/postgres-backup/wsus_research-0015-20260717.qa.dump` is 152,238 bytes with SHA-256 `d6000f82db9ffe5a1890fb8a6deaecf2a03e67b77ed49f63ee1233845112407e`. A single-transaction isolated restore retained exact parity across all 49 public tables and the migration head. The operational scripts in `scripts/Backup-WSUSResearch.ps1` and `scripts/Restore-WSUSResearch.ps1` then passed a separate service-file authenticated smoke with a 152,064-byte archive, hash `3f054e5e599b3855341dadd3b3955aa0e47b31dd8603bc469180517363f2efe2`, empty-database enforcement, revision verification, and 49 restored tables. See `docs/BACKUP_RESTORE.md`.

Head `0016_approval_templates` passes the same non-superuser contract including template create and reopen-query persistence. Archive `work/postgres-backup/wsus_research-0016-20260717.qa.dump` is 155,706 bytes with SHA-256 `3afab6aaad325ee8b27d4504fe9e695ac649d667c1d458e4b2a3af6eb4b36c61`. Its single-transaction isolated restore preserved the migration head and exact parity across all 50 public tables; the isolated database was removed after verification.

Head `0017_approval_undo_history` adds prior-policy evidence and passes a real decline/plan/guarded-restore sequence under the non-superuser role. Archive `work/postgres-backup/wsus_research-0017-20260717.qa.dump` is 155,880 bytes with SHA-256 `b5a38c1630e59d3a64cc5392a2440799bb67e79910381cd484e519f614045133`. A single-transaction isolated restore retained the migration head and exact parity across all 50 public tables; the isolated database was removed.

This proves current-head logical backup/restore for the production-test dataset. Replication, point-in-time recovery, failover, encryption-at-rest policy, and capacity sizing remain deployment-specific production work.
