[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9_.-]+$')]
    [string]$TargetPgService,

    [Parameter(Mandatory)]
    [string]$BackupPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[a-fA-F0-9]{64}$')]
    [string]$ExpectedDatabaseSha256,

    [Parameter(Mandatory)]
    [ValidateSet('RESTORE_TO_EMPTY_DATABASE')]
    [string]$Confirmation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$pgRestore = (Get-Command pg_restore -ErrorAction Stop).Source
$psql = (Get-Command psql -ErrorAction Stop).Source
$root = (Resolve-Path -LiteralPath $BackupPath -ErrorAction Stop).Path
$manifestPath = Join-Path $root 'manifest.json'
$archive = Join-Path $root 'database.dump'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.schema_version -ne 'wsus-research-backup-v1') {
    throw 'Unsupported WSUS Research backup manifest'
}
$observedHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($observedHash -ne $ExpectedDatabaseSha256.ToLowerInvariant()) {
    throw 'Database archive SHA-256 does not match the operator-supplied value'
}
if ($observedHash -ne [string]$manifest.database.sha256) {
    throw 'Database archive SHA-256 does not match the backup manifest'
}

$previousService = $env:PGSERVICE
try {
    $env:PGSERVICE = $TargetPgService
$preflightSql = @'
SELECT count(*) FROM information_schema.tables
WHERE table_schema = 'public' AND table_type = 'BASE TABLE';
'@
    $existing = (& $psql --tuples-only --no-align --set=ON_ERROR_STOP=1 `
        --command=$preflightSql).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw 'Target database preflight query failed'
    }
    if ([int]$existing -ne 0) {
        throw 'Restore is allowed only into an empty target database'
    }

    & $pgRestore --exit-on-error --single-transaction --no-owner --no-privileges `
        --dbname="service=$TargetPgService" $archive
    if ($LASTEXITCODE -ne 0) {
        throw "pg_restore failed with exit code $LASTEXITCODE"
    }
$verificationSql = @'
SELECT version_num || '|' ||
       (SELECT count(*) FROM information_schema.tables
        WHERE table_schema = 'public' AND table_type = 'BASE TABLE')
FROM alembic_version;
'@
    $verification = (& $psql --tuples-only --no-align --set=ON_ERROR_STOP=1 `
        --command=$verificationSql).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $verification) {
        throw 'Restored database verification failed'
    }
    $parts = $verification.Split('|')
    if ($parts[0] -ne [string]$manifest.migration_revision) {
        throw 'Restored migration revision does not match the backup manifest'
    }
    [ordered]@{
        target_pg_service = $TargetPgService
        migration_revision = $parts[0]
        public_table_count = [int]$parts[1]
        database_sha256 = $observedHash
        verified = $true
        content_restored = $false
        secrets_restored = $false
    } | ConvertTo-Json -Depth 4
}
finally {
    $env:PGSERVICE = $previousService
}
