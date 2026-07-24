# PostgreSQL Deployment

PostgreSQL is the normal production-test and integration backend. SQLite remains supported only for lightweight local tests and capture portability where backend differences are immaterial.

## Controls

- SQLAlchemy 2.x supplies pooled, pre-pinged connections for SQLite and PostgreSQL.
- Alembic applies transactional production migrations before Store startup.
- Health and configuration return a credential-free database identity.
- The Compose deployment waits for PostgreSQL health and requires explicit secrets and a database URL.
- The application role is non-superuser, cannot create databases or roles, and owns only its application database.
- The local integration server binds PostgreSQL only to loopback. External production deployments must use a private network and TLS or a managed PostgreSQL service.

## Deployment and Schema Migration

Set `WSUS_RESEARCH_DATABASE_URL` to a dedicated PostgreSQL database before the first start. The application applies its Alembic schema migrations automatically during startup. Use a non-superuser SCRAM-authenticated application role and restrict network access to the application hosts.

The runtime package does not include a SQLite-to-PostgreSQL conversion utility. For an existing SQLite pilot, retain the original database, deploy a new PostgreSQL instance, and use a reviewed data-migration process appropriate to the site before switching production traffic.

## Backup and Recovery

Use `scripts/Backup-WSUSResearch.ps1` and `scripts/Restore-WSUSResearch.ps1` for PostgreSQL logical backup and controlled restore. Perform a restore drill after every material schema upgrade and before expanding deployment. See [BACKUP_RESTORE.md](BACKUP_RESTORE.md).

Replication, point-in-time recovery, failover, encryption-at-rest policy, and capacity sizing remain deployment-specific production responsibilities.
