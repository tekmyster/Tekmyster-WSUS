[CmdletBinding()]
param(
    [int]$Port = 8443,
    [int]$StartupTimeoutSeconds = 90
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$healthUrl = "https://127.0.0.1:$Port/health"
$bootstrapUrl = "https://127.0.0.1:$Port/ui-api/v1/bootstrap-token"
$listener = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop |
    Select-Object -First 1
$oldProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
if (-not $oldProcess -or -not $oldProcess.CommandLine) {
    throw "Could not inspect the process listening on port $Port."
}

$token = (Invoke-RestMethod -Uri $bootstrapUrl -SkipCertificateCheck).access_token
if (-not $token) {
    throw 'Could not obtain the existing loopback bootstrap token.'
}

$apiTokenPepper = $null
if (Test-Path (Join-Path $root 'work\current-server.json')) {
    $state = Get-Content -Raw (Join-Path $root 'work\current-server.json') | ConvertFrom-Json
    if ($state.ApiTokenPepperProtected) {
        $securePepper = ConvertTo-SecureString -String $state.ApiTokenPepperProtected
        $pepperPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePepper)
        try {
            $apiTokenPepper = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pepperPointer)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pepperPointer)
        }
    }
}

$commandLine = $oldProcess.CommandLine
$executable = [regex]::Match($commandLine, '^"([^"]+)"').Groups[1].Value
if (-not $executable) {
    throw 'The listener executable could not be parsed.'
}
$argumentText = $commandLine.Substring($commandLine.IndexOf('"', 1) + 1).Trim()

$env:WSUS_RESEARCH_ADMIN_TOKEN = $token
$previousApiTokenPepper = $env:WSUS_RESEARCH_API_TOKEN_PEPPER
if ($apiTokenPepper) {
    $env:WSUS_RESEARCH_API_TOKEN_PEPPER = $apiTokenPepper
}
try {
    Stop-Process -Id $oldProcess.ProcessId -Force
    Wait-Process -Id $oldProcess.ProcessId -ErrorAction SilentlyContinue
    $newProcess = Start-Process -FilePath $executable -ArgumentList $argumentText `
        -WorkingDirectory $root -WindowStyle Hidden -PassThru
} finally {
    if ($null -eq $previousApiTokenPepper) {
        Remove-Item Env:\WSUS_RESEARCH_API_TOKEN_PEPPER -ErrorAction SilentlyContinue
    } else {
        $env:WSUS_RESEARCH_API_TOKEN_PEPPER = $previousApiTokenPepper
    }
    $apiTokenPepper = $null
}

$deadline = (Get-Date).AddSeconds($StartupTimeoutSeconds)
do {
    Start-Sleep -Seconds 1
    try {
        $health = Invoke-RestMethod -Uri $healthUrl -SkipCertificateCheck -TimeoutSec 3
    } catch {
        $health = $null
    }
} until ($health -or $newProcess.HasExited -or (Get-Date) -gt $deadline)

if (-not $health) {
    throw "Listener failed to start; exited=$($newProcess.HasExited), code=$($newProcess.ExitCode)."
}

$statePath = Join-Path $root 'work\current-server.json'
if (Test-Path $statePath) {
    $state = Get-Content -Raw $statePath | ConvertFrom-Json
    $state.Pid = $newProcess.Id
    $state | ConvertTo-Json -Compress | Set-Content -LiteralPath $statePath -Encoding ASCII
}

[pscustomobject]@{
    old_process = $oldProcess.ProcessId
    new_process = $newProcess.Id
    listener = $health.listener
    status = $health.status
}
