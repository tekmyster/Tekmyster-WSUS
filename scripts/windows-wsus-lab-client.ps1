param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("backup", "point", "detect", "rollback", "status")]
    [string]$Action,

    [string]$ServerUrl,
    [string]$HostName,
    [string]$HostAddress,
    [string]$TrustedRootCertificatePath,
    [switch]$TriggerScan,
    [string]$BackupPath = "C:\Windows\Temp\wsus-research-policy-backup.reg"
)

$ErrorActionPreference = "Stop"
$wuPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
$auPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
$wuPolicyReg = "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
$hostsPath = "C:\Windows\System32\drivers\etc\hosts"
$statePath = "$BackupPath.state.json"

function Require-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script in an elevated PowerShell session."
    }
}

function Save-ExperimentState {
    param([Parameter(Mandatory)]$State)

    $temporaryPath = "$statePath.tmp"
    $State | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temporaryPath -Encoding UTF8
    Move-Item -LiteralPath $temporaryPath -Destination $statePath -Force
}

function Get-ExperimentState {
    if (-not (Test-Path -LiteralPath $statePath)) {
        throw "Experiment state not found: $statePath"
    }
    Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
}

function Get-RegistryValueSnapshot {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)

    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    $valueExists = $null -ne $key -and $key.GetValueNames() -contains $Name
    [ordered]@{
        path = $Path
        name = $Name
        path_existed = $null -ne $key
        value_existed = $valueExists
        value_kind = if ($valueExists) { $key.GetValueKind($Name).ToString() } else { $null }
        value = if ($valueExists) { $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') } else { $null }
    }
}

function Backup-Policy {
    if (Test-Path -LiteralPath $statePath) {
        $existingState = Get-ExperimentState
        if ($existingState.status -ne 'rolled_back') {
            throw "An active experiment state already exists at $statePath. Roll it back before creating another baseline."
        }
    }
    if (Test-Path -LiteralPath $wuPolicy) {
        reg.exe export $wuPolicyReg $BackupPath /y | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Registry export failed with exit code $LASTEXITCODE."
        }
    }
    $registryValues = @(
        Get-RegistryValueSnapshot -Path $wuPolicy -Name 'WUServer'
        Get-RegistryValueSnapshot -Path $wuPolicy -Name 'WUStatusServer'
        Get-RegistryValueSnapshot -Path $auPolicy -Name 'UseWUServer'
        Get-RegistryValueSnapshot -Path $auPolicy -Name 'DetectionFrequencyEnabled'
        Get-RegistryValueSnapshot -Path $auPolicy -Name 'DetectionFrequency'
    )
    $state = [ordered]@{
        schema_version = 1
        status = 'backed_up'
        created_at = (Get-Date).ToUniversalTime().ToString('o')
        registry_values = $registryValues
        hosts_original_base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($hostsPath))
        hosts_modified_sha256 = $null
        imported_certificate_thumbprint = $null
        certificate_was_preexisting = $false
        server_url = $ServerUrl
        host_name = $HostName
        host_address = $HostAddress
        rolled_back_at = $null
    }
    Save-ExperimentState -State $state
    Write-Output "Backed up the exact WSUS experiment state to $statePath"
}

function Add-TrustedRootCertificate {
    if (-not $TrustedRootCertificatePath) {
        return
    }
    if (-not (Test-Path -LiteralPath $TrustedRootCertificatePath)) {
        throw "Certificate file not found: $TrustedRootCertificatePath"
    }
    $candidate = Get-PfxCertificate -FilePath $TrustedRootCertificatePath
    $preexisting = Test-Path -LiteralPath "Cert:\LocalMachine\Root\$($candidate.Thumbprint)"
    $cert = Import-Certificate -FilePath $TrustedRootCertificatePath -CertStoreLocation "Cert:\LocalMachine\Root"
    $state = Get-ExperimentState
    $state.imported_certificate_thumbprint = $cert.Thumbprint
    $state.certificate_was_preexisting = $preexisting
    Save-ExperimentState -State $state
    Write-Output "Trusted root certificate thumbprint: $($cert.Thumbprint)"
}

function Set-HostsMapping {
    if (-not $HostName -and -not $HostAddress) {
        return
    }
    if (-not $HostName -or -not $HostAddress) {
        throw "-HostName and -HostAddress must be provided together."
    }
    $escapedHost = [regex]::Escape($HostName)
    $hostLines = Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue | Where-Object {
        $_ -notmatch "(^|\s)$escapedHost(\s|$)" -and $_ -notmatch "wsus-research temporary"
    }
    $hostLines += "$HostAddress $HostName # wsus-research temporary"
    Set-Content -LiteralPath $hostsPath -Value $hostLines -Encoding ASCII -Force
    $state = Get-ExperimentState
    $state.hosts_modified_sha256 = (Get-FileHash -LiteralPath $hostsPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Save-ExperimentState -State $state
    Write-Output "Updated hosts mapping for $HostName -> $HostAddress"
}

function Restore-ExperimentState {
    $state = Get-ExperimentState
    if ($state.hosts_modified_sha256) {
        $currentHash = (Get-FileHash -LiteralPath $hostsPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($currentHash -ne $state.hosts_modified_sha256) {
            throw 'The hosts file changed after this experiment was configured. Refusing to overwrite concurrent changes.'
        }
        [IO.File]::WriteAllBytes($hostsPath, [Convert]::FromBase64String($state.hosts_original_base64))
    }

    if ($state.imported_certificate_thumbprint -and -not $state.certificate_was_preexisting) {
        Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($state.imported_certificate_thumbprint)" -Force -ErrorAction SilentlyContinue
    }

    foreach ($record in $state.registry_values) {
        if ($record.value_existed) {
            New-Item -Path $record.path -Force | Out-Null
            New-ItemProperty -LiteralPath $record.path -Name $record.name -Value $record.value -PropertyType $record.value_kind -Force | Out-Null
        } else {
            Remove-ItemProperty -LiteralPath $record.path -Name $record.name -ErrorAction SilentlyContinue
        }
    }
    $paths = @($state.registry_values | Where-Object { -not $_.path_existed } | Select-Object -ExpandProperty path -Unique | Sort-Object Length -Descending)
    foreach ($path in $paths) {
        $key = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
        if ($key -and $key.GetValueNames().Count -eq 0 -and $key.GetSubKeyNames().Count -eq 0) {
            Remove-Item -LiteralPath $path -Force
        }
    }

    $state.status = 'rolled_back'
    $state.rolled_back_at = (Get-Date).ToUniversalTime().ToString('o')
    Save-ExperimentState -State $state
    Restart-Service wuauserv -Force
    Write-Output "Restored the exact pre-experiment state from $statePath"
}

function Show-Status {
    $wu = Get-ItemProperty -LiteralPath $wuPolicy -ErrorAction SilentlyContinue
    $au = Get-ItemProperty -LiteralPath $auPolicy -ErrorAction SilentlyContinue
    [pscustomobject]@{
        WUServer = $wu.WUServer
        WUStatusServer = $wu.WUStatusServer
        UseWUServer = $au.UseWUServer
        DetectionFrequencyEnabled = $au.DetectionFrequencyEnabled
        DetectionFrequency = $au.DetectionFrequency
    } | Format-List
}

Require-Admin

switch ($Action) {
    "backup" {
        Backup-Policy
        Show-Status
    }
    "point" {
        if (-not $ServerUrl) {
            throw "-ServerUrl is required for Action=point, for example https://wsus-research.local:8443"
        }
        $baselineCreated = $false
        try {
            Backup-Policy
            $baselineCreated = $true
            Add-TrustedRootCertificate
            Set-HostsMapping
            New-Item -Path $wuPolicy -Force | Out-Null
            New-Item -Path $auPolicy -Force | Out-Null
            New-ItemProperty -LiteralPath $wuPolicy -Name WUServer -Value $ServerUrl -PropertyType String -Force | Out-Null
            New-ItemProperty -LiteralPath $wuPolicy -Name WUStatusServer -Value $ServerUrl -PropertyType String -Force | Out-Null
            New-ItemProperty -LiteralPath $auPolicy -Name UseWUServer -Value 1 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -LiteralPath $auPolicy -Name DetectionFrequencyEnabled -Value 1 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -LiteralPath $auPolicy -Name DetectionFrequency -Value 1 -PropertyType DWord -Force | Out-Null
            $state = Get-ExperimentState
            $state.status = 'pointed'
            Save-ExperimentState -State $state
            Restart-Service wuauserv -Force
        } catch {
            $pointError = $_
            if ($baselineCreated) {
                try { Restore-ExperimentState } catch { Write-Warning "Automatic rollback failed: $($_.Exception.Message)" }
            }
            throw $pointError
        }
        Write-Output "Pointed Windows Update policy at $ServerUrl"
        Write-Output "Rollback state: $statePath"
        Show-Status
        if ($TriggerScan) {
            & $PSCommandPath -Action detect
        }
    }
    "detect" {
        $uso = Get-Command UsoClient.exe -ErrorAction SilentlyContinue
        if ($uso) {
            UsoClient.exe StartScan
            Write-Output "Requested scan with UsoClient.exe StartScan"
        } else {
            wuauclt.exe /detectnow
            wuauclt.exe /reportnow
            Write-Output "Requested scan with wuauclt.exe"
        }
    }
    "rollback" {
        Restore-ExperimentState
        Show-Status
    }
    "status" {
        Show-Status
    }
}
