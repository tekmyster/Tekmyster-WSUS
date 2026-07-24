param(
    [string]$DestinationRoot = "work\reference\kb4589208",
    [string]$ContentDir = "work\content",
    [switch]$StageContent
)

$ErrorActionPreference = "Stop"

$sourceUrl = "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/updt/2021/01/windows10.0-kb4589208-v2-x64_fa90a4bdc1da0f5758cdfa53c58187d9fc894fa0.msu"
$expectedMsuSha1 = "fa90a4bdc1da0f5758cdfa53c58187d9fc894fa0"
$expectedPackageXmlSha256 = "a10cc04a47d46f4e51bcedbe620ad75ad9f410238cdf68db4187f5c3ba8f8b0a"
$expectedContentSha1 = "c7af21cdf923f050a3dc8e7924c0245ee651da56"
$approvedUpdateId = "6ff42e10-9088-4141-af0e-826fa7eee8c5"

$root = [IO.Path]::GetFullPath((Join-Path (Get-Location) $DestinationRoot))
$expanded = Join-Path $root "expanded"
$firstLayer = Join-Path $expanded "wsusscan"
$fixture = Join-Path $firstLayer "inner"
$msu = Join-Path $root "windows10.0-kb4589208-v2-x64_fa90a4bdc1da0f5758cdfa53c58187d9fc894fa0.msu"

New-Item -ItemType Directory -Path $root, $expanded, $firstLayer, $fixture -Force | Out-Null
if (-not (Test-Path -LiteralPath $msu)) {
    Invoke-WebRequest -Uri $sourceUrl -OutFile $msu -TimeoutSec 120
}

$msuSha1 = (Get-FileHash -LiteralPath $msu -Algorithm SHA1).Hash.ToLowerInvariant()
if ($msuSha1 -ne $expectedMsuSha1) {
    throw "MSU SHA-1 mismatch: expected $expectedMsuSha1, got $msuSha1"
}

& expand.exe -F:* $msu $expanded | Out-Null
& expand.exe -F:* (Join-Path $expanded "WSUSSCAN.cab") $firstLayer | Out-Null
& expand.exe -F:* (Join-Path $firstLayer "wsusscan.cab") $fixture | Out-Null

$packageXml = Join-Path $fixture "package.xml"
$packageXmlSha256 = (Get-FileHash -LiteralPath $packageXml -Algorithm SHA256).Hash.ToLowerInvariant()
if ($packageXmlSha256 -ne $expectedPackageXmlSha256) {
    throw "package.xml SHA-256 mismatch: expected $expectedPackageXmlSha256, got $packageXmlSha256"
}

[xml]$package = Get-Content -LiteralPath $packageXml -Raw
$revisionCount = @($package.OfflineSyncPackage.Updates.Update).Count
if ($revisionCount -ne 645) {
    throw "Unexpected revision count: expected 645, got $revisionCount"
}

$topCore = Get-Content -LiteralPath (Join-Path $fixture "core\2859") -Raw
if ($topCore -notlike "*$approvedUpdateId*") {
    throw "Expected approved update identity was not found in core revision 2859"
}

$contentCab = Join-Path $expanded "Windows10.0-KB4589208-v2-x64_PSFX.cab"
$contentSha1 = (Get-FileHash -LiteralPath $contentCab -Algorithm SHA1).Hash.ToLowerInvariant()
if ($contentSha1 -ne $expectedContentSha1) {
    throw "Content CAB SHA-1 mismatch: expected $expectedContentSha1, got $contentSha1"
}

$manifest = [ordered]@{
    format = "wsus-research-offline-fixture-v1"
    source = "Microsoft Update Catalog package metadata"
    source_url = $sourceUrl
    prepared_at = (Get-Date).ToUniversalTime().ToString("o")
    package_file = (Split-Path -Leaf $msu)
    package_length = (Get-Item -LiteralPath $msu).Length
    package_sha1 = $msuSha1
    package_xml_sha256 = $packageXmlSha256
    revision_count = $revisionCount
    approved_update_id = $approvedUpdateId
    approved_compact_revision_id = 2859
    bundle_compact_revision_id = 2858
    content_sha1 = $contentSha1
    content_staged = [bool]$StageContent
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $fixture "fixture-manifest.json") -Encoding UTF8

if ($StageContent) {
    $contentRoot = [IO.Path]::GetFullPath((Join-Path (Get-Location) $ContentDir))
    New-Item -ItemType Directory -Path $contentRoot -Force | Out-Null
    Copy-Item -LiteralPath $contentCab -Destination (Join-Path $contentRoot "$contentSha1.cab") -Force
}

[pscustomobject]@{
    FixturePath = $fixture
    RevisionCount = $revisionCount
    ApprovedUpdateId = $approvedUpdateId
    PackageSha1 = $msuSha1
    PackageXmlSha256 = $packageXmlSha256
    ContentSha1 = $contentSha1
    ContentStaged = [bool]$StageContent
} | Format-List
