[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$StatePath,
    [string]$ServerHostName = 'wsus.example.test',
    [string]$ServerAddress = '192.0.2.10',
    [ValidateRange(1, 65535)][int]$ServerPort = 8443,
    [string]$CertificatePath = 'work\certs\wsus-research.crt',
    [string]$OutputDirectory,
    [ValidateRange(0, 300)][int]$BetweenScansSeconds = 3
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$clientScriptPath = Join-Path $PSScriptRoot 'windows-wsus-lab-client.ps1'
$listenerStatePath = Join-Path $projectRoot 'work\current-server.json'

function ConvertTo-PlainText {
    param([Parameter(Mandatory)][string]$ProtectedValue)

    $secure = ConvertTo-SecureString $ProtectedValue
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function Get-AdminContext {
    $listener = Get-Content -LiteralPath $listenerStatePath -Raw | ConvertFrom-Json
    $secureToken = ConvertTo-SecureString $listener.AdminTokenProtected
    $credential = [pscredential]::new('admin', $secureToken)
    [pscustomobject]@{
        BaseUrl = $listener.AdminUrl.TrimEnd('/')
        Headers = @{ Authorization = "Bearer $($credential.GetNetworkCredential().Password)" }
    }
}

function Invoke-AdminGet {
    param([Parameter(Mandatory)][string]$Path)

    Invoke-RestMethod -Method Get -Uri ($admin.BaseUrl + '/' + $Path.TrimStart('/')) -Headers $admin.Headers
}

function Invoke-RemoteSearch {
    param([Parameter(Mandatory)][System.Management.Automation.Runspaces.PSSession]$Session)

    Invoke-Command -Session $Session -ScriptBlock {
        $stopwatch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $agent = New-Object -ComObject Microsoft.Update.AgentInfo
            $updateSession = New-Object -ComObject Microsoft.Update.Session
            $searcher = $updateSession.CreateUpdateSearcher()
            $searcher.ServerSelection = 1
            $result = $searcher.Search("IsInstalled=0 and Type='Software'")
            $stopwatch.Stop()
            [ordered]@{
                status = 'succeeded'
                result_code = [int]$result.ResultCode
                update_count = [int]$result.Updates.Count
                duration_seconds = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
                wua_version = $agent.GetInfo('ProductVersionString')
                updates = @(
                    for ($index = 0; $index -lt $result.Updates.Count; $index++) {
                        $update = $result.Updates.Item($index)
                        [ordered]@{
                            id = $update.Identity.UpdateID
                            revision = $update.Identity.RevisionNumber
                            title = $update.Title
                            downloaded = $update.IsDownloaded
                        }
                    }
                )
                observed_at = (Get-Date).ToUniversalTime().ToString('o')
            }
        }
        catch {
            $stopwatch.Stop()
            [ordered]@{
                status = 'failed'
                hresult = $_.Exception.HResult
                error = $_.Exception.Message
                duration_seconds = [Math]::Round($stopwatch.Elapsed.TotalSeconds, 3)
                observed_at = (Get-Date).ToUniversalTime().ToString('o')
            }
        }
    }
}

function Test-RemoteRollback {
    param([Parameter(Mandatory)][System.Management.Automation.Runspaces.PSSession]$Session)

    Invoke-Command -Session $Session -ScriptBlock {
        param($ExpectedHostName, $RemoteStatePath)

        $wu = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
        $au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
        $hostMappingPresent = [bool](Get-Content 'C:\Windows\System32\drivers\etc\hosts' -ErrorAction SilentlyContinue |
            Select-String -SimpleMatch $ExpectedHostName)
        $experimentState = Get-Content -LiteralPath $RemoteStatePath -Raw | ConvertFrom-Json
        $thumbprint = $experimentState.imported_certificate_thumbprint
        $certificatePresent = [bool]($thumbprint -and (Test-Path "Cert:\LocalMachine\Root\$thumbprint"))
        [ordered]@{
            experiment_status = $experimentState.status
            wu_server = $wu.WUServer
            status_server = $wu.WUStatusServer
            use_wu_server = $au.UseWUServer
            host_mapping_present = $hostMappingPresent
            experiment_certificate_present = $certificatePresent
            verified = (
                $experimentState.status -eq 'rolled_back' -and
                -not $wu.WUServer -and
                -not $wu.WUStatusServer -and
                $null -eq $au.UseWUServer -and
                -not $hostMappingPresent -and
                -not $certificatePresent
            )
            observed_at = (Get-Date).ToUniversalTime().ToString('o')
        }
    } -ArgumentList $ServerHostName, 'C:\Windows\Temp\wsus-research-policy-backup.reg.state.json'
}

foreach ($requiredPath in @($StatePath, $CertificatePath, $clientScriptPath, $listenerStatePath)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) {
        throw "Required path does not exist: $requiredPath"
    }
}

$state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
$computerName = [string]$state.computer_name
$clientAddress = [string]$state.ip_address
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $projectRoot "work\windows-lab\$computerName"
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$admin = Get-AdminContext
$captureResponseBefore = Invoke-AdminGet "api/v1/captures?client_address=$clientAddress&limit=1000"
$captureIdsBefore = @(foreach ($capture in $captureResponseBefore) { [int]$capture.id })
$password = ConvertTo-PlainText $state.password_protected
$credential = [pscredential]::new(
    "$computerName\$($state.administrator)",
    (ConvertTo-SecureString $password -AsPlainText -Force)
)
$password = $null
$trustedHostsPath = 'WSMan:\localhost\Client\TrustedHosts'
$originalTrustedHosts = (Get-Item -LiteralPath $trustedHostsPath).Value
$trustedHosts = @($originalTrustedHosts -split ',' | Where-Object { $_ }) + $clientAddress
$session = $null
$pointed = $false
$rollback = $null
$runError = $null
$coldCaptureIds = @()
$startedAt = (Get-Date).ToUniversalTime()
$runId = $startedAt.ToString('yyyyMMddTHHmmssfffZ')
$remoteScript = 'C:\Windows\Temp\windows-wsus-lab-client.ps1'
$remoteCertificate = 'C:\Windows\Temp\wsus.example.test.cer'

try {
    Set-Item -LiteralPath $trustedHostsPath -Value (($trustedHosts | Sort-Object -Unique) -join ',') -Force
    $session = New-PSSession -ComputerName $clientAddress -Credential $credential -Authentication Negotiate
    Copy-Item -LiteralPath $clientScriptPath -Destination $remoteScript -ToSession $session -Force
    Copy-Item -LiteralPath $CertificatePath -Destination $remoteCertificate -ToSession $session -Force
    Invoke-Command -Session $session -ScriptBlock {
        param($ScriptPath, $Url, $HostName, $HostAddress, $Certificate)
        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
        & $ScriptPath -Action point -ServerUrl $Url -HostName $HostName -HostAddress $HostAddress `
            -TrustedRootCertificatePath $Certificate
    } -ArgumentList $remoteScript, "https://$ServerHostName`:$ServerPort", $ServerHostName, $ServerAddress, $remoteCertificate | Out-Null
    $pointed = $true
    Start-Sleep -Seconds 3
    $cold = Invoke-RemoteSearch -Session $session
    Start-Sleep -Seconds 1
    $coldCaptureResponse = Invoke-AdminGet "api/v1/captures?client_address=$clientAddress&limit=1000"
    $coldCaptureIds = @(
        foreach ($capture in $coldCaptureResponse) {
            if ([int]$capture.id -notin $captureIdsBefore) {
                [int]$capture.id
            }
        }
    )
    if ($BetweenScansSeconds) {
        Start-Sleep -Seconds $BetweenScansSeconds
    }
    $warm = Invoke-RemoteSearch -Session $session
}
catch {
    $runError = $_.Exception.Message
}
finally {
    if ($session -and $pointed) {
        try {
            Invoke-Command -Session $session -ScriptBlock {
                param($ScriptPath)
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
                & $ScriptPath -Action rollback
            } -ArgumentList $remoteScript | Out-Null
            $rollback = Test-RemoteRollback -Session $session
        }
        catch {
            $rollback = [ordered]@{ verified = $false; error = $_.Exception.Message }
        }
    }
    if ($session) {
        Remove-PSSession -Session $session
    }
    Set-Item -LiteralPath $trustedHostsPath -Value $originalTrustedHosts -Force
}

Start-Sleep -Seconds 2
$captureResponseAfter = Invoke-AdminGet "api/v1/captures?client_address=$clientAddress&limit=1000"
$captures = @(
    foreach ($capture in $captureResponseAfter) {
        if ([int]$capture.id -notin $captureIdsBefore) {
            $capture
        }
    }
) | Sort-Object id
$sessionIds = @($captures | Where-Object session_id | Select-Object -ExpandProperty session_id -Unique)
$bundles = foreach ($sessionId in $sessionIds) {
    $bundle = Invoke-AdminGet "api/v1/capture-bundles/export?session_id=$sessionId"
    $bundlePath = Join-Path $OutputDirectory "session-$sessionId-protocol-capture-bundle-$runId.json"
    $bundle | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath "$bundlePath.tmp" -Encoding UTF8
    Move-Item -LiteralPath "$bundlePath.tmp" -Destination $bundlePath -Force
    [ordered]@{
        session_id = [int]$sessionId
        path = $bundlePath
        sha256 = (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

$document = [ordered]@{
    schema_version = 1
    run_id = $runId
    computer_name = $computerName
    client_address = $clientAddress
    started_at = $startedAt.ToString('o')
    completed_at = (Get-Date).ToUniversalTime().ToString('o')
    cold = $cold
    warm = $warm
    captures = @($captures | Select-Object id, session_id, created_at, status, path, protocol_area, soap_action, request_sha256, response_sha256, headers)
    capture_count = $captures.Count
    cold_capture_ids = @($coldCaptureIds | Sort-Object)
    warm_capture_ids = @($captures | Where-Object { [int]$_.id -notin $coldCaptureIds } | Select-Object -ExpandProperty id)
    session_ids = $sessionIds
    bundles = @($bundles)
    rollback = $rollback
    error = $runError
    succeeded = (
        -not $runError -and
        $cold.status -eq 'succeeded' -and
        $warm.status -eq 'succeeded' -and
        $captures.Count -gt 0 -and
        @($captures | Where-Object status -ne 200).Count -eq 0 -and
        $rollback.verified
    )
}
$resultPath = Join-Path $OutputDirectory "protocol-run-$runId.json"
$document | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath "$resultPath.tmp" -Encoding UTF8
Move-Item -LiteralPath "$resultPath.tmp" -Destination $resultPath -Force
$latestPath = Join-Path $OutputDirectory 'protocol-run.json'
Copy-Item -LiteralPath $resultPath -Destination $latestPath -Force
$document

if (-not $document.succeeded) {
    exit 1
}
