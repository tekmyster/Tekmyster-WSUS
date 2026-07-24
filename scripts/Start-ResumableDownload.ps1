[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^https://')]
    [string]$Url,

    [Parameter(Mandatory)]
    [string]$OutputPath,

    [string]$StatePath,

    [string]$LogPrefix
)

$ErrorActionPreference = 'Stop'

$resolvedOutput = [System.IO.Path]::GetFullPath($OutputPath)
$outputDirectory = Split-Path -Parent $resolvedOutput
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null

if (-not $StatePath) {
    $StatePath = "$resolvedOutput.download.json"
}
if (-not $LogPrefix) {
    $LogPrefix = $resolvedOutput
}

$quotedOutput = '"' + $resolvedOutput.Replace('"', '\"') + '"'
$arguments = @(
    '--location'
    '--fail'
    '--retry', '5'
    '--retry-delay', '5'
    '--continue-at', '-'
    '--output', $quotedOutput
    $Url
)

$process = Start-Process -FilePath "$env:SystemRoot\System32\curl.exe" `
    -ArgumentList $arguments `
    -RedirectStandardOutput "$LogPrefix.stdout.log" `
    -RedirectStandardError "$LogPrefix.stderr.log" `
    -WindowStyle Hidden `
    -PassThru

$state = [ordered]@{
    pid = $process.Id
    url = $Url
    output = $resolvedOutput
    started_at = (Get-Date).ToString('o')
}
$state | ConvertTo-Json | Set-Content -LiteralPath $StatePath -Encoding utf8
$state
