param(
    [Parameter(Mandatory = $true)]
    [string[]]$ComputerName,

    [Parameter(Mandatory = $true)]
    [string[]]$ClientAddress,

    [string]$ServerHostName = "wsus.example.test",
    [string]$ServerAddress = "192.0.2.10",
    [int]$ServerPort = 8443,
    [string]$CertificatePath = "work\certs\wsus-research.crt",
    [string]$RemoteTempPath = "C:\Windows\Temp",
    [switch]$RestartPrototype,
    [switch]$TriggerScan,
    [pscredential]$Credential
)

$ErrorActionPreference = "Stop"

if ($ComputerName.Count -ne $ClientAddress.Count) {
    throw "-ComputerName and -ClientAddress must contain the same number of entries."
}

if (-not (Test-Path -LiteralPath $CertificatePath)) {
    throw "Certificate file not found: $CertificatePath"
}

$clientScript = Join-Path $PSScriptRoot "windows-wsus-lab-client.ps1"
if (-not (Test-Path -LiteralPath $clientScript)) {
    throw "Client script not found: $clientScript"
}

$serverUrl = "https://$ServerHostName`:$ServerPort"

if ($RestartPrototype) {
    $restartScript = Join-Path $PSScriptRoot "Restart-WSUSResearchLocal.ps1"
    if (-not (Test-Path -LiteralPath $restartScript)) {
        throw "Prototype restart script not found: $restartScript"
    }
    & $restartScript -Port $ServerPort
}

$results = foreach ($target in $ComputerName) {
    $session = $null
    try {
        $sessionArgs = @{ ComputerName = $target }
        if ($Credential) {
            $sessionArgs.Credential = $Credential
        }
        $session = New-PSSession @sessionArgs

        $remoteScript = Join-Path $RemoteTempPath "windows-wsus-lab-client.ps1"
        $remoteCert = Join-Path $RemoteTempPath "wsus-research.cer"
        Copy-Item -LiteralPath $clientScript -Destination $remoteScript -ToSession $session -Force
        Copy-Item -LiteralPath $CertificatePath -Destination $remoteCert -ToSession $session -Force

        $output = Invoke-Command -Session $session -ScriptBlock {
            param($ScriptPath, $Url, $HostName, $HostAddress, $CertPath, $Scan)
            & $ScriptPath `
                -Action point `
                -ServerUrl $Url `
                -HostName $HostName `
                -HostAddress $HostAddress `
                -TrustedRootCertificatePath $CertPath `
                -TriggerScan:$Scan
        } -ArgumentList $remoteScript, $serverUrl, $ServerHostName, $ServerAddress, $remoteCert, $TriggerScan

        [pscustomobject]@{
            ComputerName = $target
            Status = "configured"
            Output = ($output -join "`n")
        }
    } catch {
        [pscustomobject]@{
            ComputerName = $target
            Status = "failed"
            Output = $_.Exception.Message
        }
    } finally {
        if ($session) {
            Remove-PSSession -Session $session
        }
    }
}

$results | Format-List
