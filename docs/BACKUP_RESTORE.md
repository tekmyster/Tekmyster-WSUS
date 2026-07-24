# Backup And Restore

Production database backup uses PostgreSQL custom-format logical archives. Credentials belong in a
protected PostgreSQL service definition and password file; they are never accepted as script
arguments or written to the backup manifest.

## Backup Set

A recoverable deployment needs independently protected copies of:

1. PostgreSQL, including metadata, approvals, inventory, compliance, jobs, and audit records.
2. Verified update content. At enterprise scale this should use storage-native snapshots or object
   versioning; the backup script can produce a digest manifest but does not duplicate content.
3. Report exports when retention policy requires the generated artifacts in addition to their
   database metadata.
4. Application configuration, TLS private keys, OIDC/API-token secrets, PostgreSQL service files,
   and GPO backups. Store secrets in the enterprise secret manager, not in the database archive.

## Create

Configure `pg_service.conf` and the platform password file for a least-privilege backup identity,
then run:

```powershell
.\scripts\Backup-WSUSResearch.ps1 `
  -PgService wsus_research_backup `
  -BackupRoot E:\ProtectedBackups\WSUSResearch `
  -ConfigPath C:\ProgramData\WSUSResearch\config.json `
  -ContentRoot D:\WSUSContent `
  -IncludeContentManifest
```

The script writes into a partial directory, verifies the current Alembic revision, hashes the
archive and optional files, writes `manifest.json`, and only then renames the backup to its final
UTC timestamp. It does not include secrets.

## Restore Drill

Create a new empty database and a PostgreSQL service entry pointing to it. Supply the archive hash
through a separate operator-controlled channel:

```powershell
.\scripts\Restore-WSUSResearch.ps1 `
  -TargetPgService wsus_research_restore_drill `
  -BackupPath E:\ProtectedBackups\WSUSResearch\20260717T120000Z `
  -ExpectedDatabaseSha256 <64-hex-digest> `
  -Confirmation RESTORE_TO_EMPTY_DATABASE
```

Restore refuses non-empty databases, validates both the operator digest and manifest digest, runs
`pg_restore` in one transaction, and checks the restored migration revision. It deliberately does
not restore content or secrets. Validate table counts, application readiness, audit-chain
integrity, report download hashes, selected content hashes, and a read-only API smoke before using
the restored database.

## Production Controls

- Encrypt backup media with enterprise-managed keys and restrict access outside patch-admin roles.
- Use PostgreSQL physical backups plus WAL archiving for point-in-time recovery in addition to
  logical archives. Test the actual HA/PITR platform; these scripts do not claim PITR.
- Use immutable or retention-locked storage where policy requires tamper resistance.
- Record backup ID, hashes, recovery point, recovery time, operator, restore target, and test result.
- Restore into isolation first. Never use the restore script against a populated production
  database and never treat a successful `pg_restore` alone as an application recovery pass.

## Current Evidence

Schema `0017_approval_undo_history` passed a PostgreSQL 17 non-superuser contract and a clean,
single-transaction isolated restore with exact table-count parity across all 50 public tables. This
is production-test evidence, not a substitute for encrypted media, WAL/PITR, failover, and measured
recovery drills on the final deployment platform.
