[CmdletBinding()]
param([string]$OutputDirectory = 'dist')

$ErrorActionPreference = 'Stop'
$moduleRoot = Resolve-Path 'powershell\WSUSResearch'
$manifest = Test-ModuleManifest (Join-Path $moduleRoot 'WSUSResearch.psd1')
$version = $manifest.Version.ToString()
$output = Join-Path (Resolve-Path (New-Item -ItemType Directory -Force $OutputDirectory)) "WSUSResearch-$version.zip"
if (Test-Path $output) { Remove-Item -LiteralPath $output -Force }
Compress-Archive -Path (Join-Path $moduleRoot '*') -DestinationPath $output -CompressionLevel Optimal
$hash = Get-FileHash -LiteralPath $output -Algorithm SHA256
[ordered]@{
    module = $manifest.Name
    version = $version
    path = $hash.Path
    bytes = (Get-Item $hash.Path).Length
    sha256 = $hash.Hash.ToLowerInvariant()
} | ConvertTo-Json
