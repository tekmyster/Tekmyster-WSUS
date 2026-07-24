[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9_.-]+$')]
    [string]$PgService,

    [Parameter(Mandatory)]
    [string]$BackupRoot,

    [string]$ConfigPath,
    [string]$ContentRoot,
    [switch]$IncludeContentManifest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$pgDump = (Get-Command pg_dump -ErrorAction Stop).Source
$psql = (Get-Command psql -ErrorAction Stop).Source
$root = [IO.Path]::GetFullPath($BackupRoot)
[IO.Directory]::CreateDirectory($root) | Out-Null
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$staging = Join-Path $root ".$stamp.partial"
$final = Join-Path $root $stamp
if (Test-Path -LiteralPath $staging -PathType Any -ErrorAction SilentlyContinue) {
    throw "Backup staging path already exists: $staging"
}
if (Test-Path -LiteralPath $final -PathType Any -ErrorAction SilentlyContinue) {
    throw "Backup destination already exists: $final"
}
[IO.Directory]::CreateDirectory($staging) | Out-Null

$previousService = $env:PGSERVICE
try {
    $env:PGSERVICE = $PgService
    $archive = Join-Path $staging 'database.dump'
    & $pgDump --format=custom --file=$archive --no-owner --no-privileges
    if ($LASTEXITCODE -ne 0) {
        throw "pg_dump failed with exit code $LASTEXITCODE"
    }
    $migration = (& $psql --tuples-only --no-align --set=ON_ERROR_STOP=1 `
        --command='SELECT version_num FROM alembic_version;').Trim()
    if ($LASTEXITCODE -ne 0 -or -not $migration) {
        throw 'Unable to read the Alembic migration revision after backup'
    }

    $configRecord = $null
    if ($ConfigPath) {
        $resolvedConfig = (Resolve-Path -LiteralPath $ConfigPath -ErrorAction Stop).Path
        $configCopy = Join-Path $staging 'application-config.json'
        Copy-Item -LiteralPath $resolvedConfig -Destination $configCopy
        $configRecord = [ordered]@{
            file = 'application-config.json'
            sha256 = (Get-FileHash -LiteralPath $configCopy -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }

    $contentRecords = @()
    if ($IncludeContentManifest) {
        if (-not $ContentRoot) {
            throw 'ContentRoot is required with IncludeContentManifest'
        }
        $resolvedContent = (Resolve-Path -LiteralPath $ContentRoot -ErrorAction Stop).Path
        $contentRecords = @(
            Get-ChildItem -LiteralPath $resolvedContent -File -Recurse | ForEach-Object {
                [ordered]@{
                    path = [IO.Path]::GetRelativePath($resolvedContent, $_.FullName)
                    bytes = $_.Length
                    sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                }
            }
        )
    }

    $archiveItem = Get-Item -LiteralPath $archive
    $manifest = [ordered]@{
        schema_version = 'wsus-research-backup-v1'
        created_at = [DateTime]::UtcNow.ToString('o')
        pg_service = $PgService
        migration_revision = $migration
        database = [ordered]@{
            file = 'database.dump'
            bytes = $archiveItem.Length
            sha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        configuration = $configRecord
        content_manifest_root = if ($IncludeContentManifest) { $ContentRoot } else { $null }
        content_files = $contentRecords
        secrets_included = $false
    }
    $manifestPath = Join-Path $staging 'manifest.json'
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding utf8NoBOM
    Move-Item -LiteralPath $staging -Destination $final
    [ordered]@{
        backup_path = $final
        migration_revision = $migration
        database_bytes = $archiveItem.Length
        database_sha256 = $manifest.database.sha256
        content_file_count = $contentRecords.Count
        secrets_included = $false
    } | ConvertTo-Json -Depth 4
}
catch {
    if (Test-Path -LiteralPath $staging -PathType Container -ErrorAction SilentlyContinue) {
        $failure = Join-Path $staging 'FAILED.txt'
        $_.Exception.Message | Set-Content -LiteralPath $failure -Encoding utf8NoBOM
    }
    throw
}
finally {
    $env:PGSERVICE = $previousService
}
