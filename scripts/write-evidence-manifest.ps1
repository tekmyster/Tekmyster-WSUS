param(
    [string]$ArtifactDirectory = "artifacts",
    [string]$OutputPath = "artifacts\evidence-manifest-20260716.json"
)

$ErrorActionPreference = "Stop"
$artifactRoot = (Resolve-Path -LiteralPath $ArtifactDirectory).Path
$outputFullPath = [IO.Path]::GetFullPath((Join-Path (Get-Location) $OutputPath))
$entries = @(
    Get-ChildItem -LiteralPath $artifactRoot -File -Recurse |
        Where-Object { [IO.Path]::GetFullPath($_.FullName) -ne $outputFullPath } |
        Sort-Object FullName |
        ForEach-Object {
            [pscustomobject]@{
                path = [IO.Path]::GetRelativePath((Get-Location).Path, $_.FullName).Replace('\', '/')
                size = $_.Length
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
)
$manifest = [ordered]@{
    schema_version = "wsus-research-evidence-manifest-v1"
    created_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    algorithm = "SHA-256"
    entry_count = $entries.Count
    entries = $entries
}
$parent = Split-Path -Parent $outputFullPath
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $outputFullPath -Encoding UTF8
Get-FileHash -LiteralPath $outputFullPath -Algorithm SHA256
