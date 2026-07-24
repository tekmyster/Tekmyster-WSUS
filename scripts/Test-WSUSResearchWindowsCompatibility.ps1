[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$StatePath,
    [string]$OutputPath = 'work\windows-lab\compatibility-inventory.json',
    [ValidateRange(0, 120)][int]$WaitForReadyMinutes = 0
)

$ErrorActionPreference = 'Stop'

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

function Test-TcpPort {
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][int]$Port)

    $client = [Net.Sockets.TcpClient]::new()
    try {
        $task = $client.ConnectAsync($ComputerName, $Port)
        $task.Wait(1000) -and $client.Connected
    }
    catch {
        $false
    }
    finally {
        $client.Dispose()
    }
}

function Wait-ForWinRM {
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][int]$Minutes)

    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        if (Test-TcpPort -ComputerName $ComputerName -Port 5985) {
            return $true
        }
        if ($Minutes -eq 0 -or (Get-Date) -ge $deadline) {
            return $false
        }
        Start-Sleep -Seconds 10
    } while ($true)
}

$states = foreach ($path in $StatePath) {
    Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
}
$addresses = @($states.ip_address | Sort-Object -Unique)
$trustedHostsPath = 'WSMan:\localhost\Client\TrustedHosts'
$originalTrustedHosts = (Get-Item -LiteralPath $trustedHostsPath).Value
$trustedHosts = @($originalTrustedHosts -split ',' | Where-Object { $_ }) + $addresses
Set-Item -LiteralPath $trustedHostsPath -Value (($trustedHosts | Sort-Object -Unique) -join ',') -Force

try {
    $results = foreach ($state in $states) {
        $ready = Wait-ForWinRM -ComputerName $state.ip_address -Minutes $WaitForReadyMinutes
        if (-not $ready) {
            [pscustomobject]@{
                computer_name = $state.computer_name
                ip_address = $state.ip_address
                status = 'unreachable'
                error = 'WinRM port 5985 did not become reachable before the deadline.'
                observed_at = (Get-Date).ToUniversalTime().ToString('o')
            }
            continue
        }

        $password = ConvertTo-PlainText -ProtectedValue $state.password_protected
        try {
            $credential = [pscredential]::new(
                "$($state.computer_name)\$($state.administrator)",
                (ConvertTo-SecureString $password -AsPlainText -Force)
            )
            $inventory = Invoke-Command -ComputerName $state.ip_address -Credential $credential -Authentication Negotiate -ScriptBlock {
                $currentVersion = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
                $wuPolicy = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
                $auPolicy = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
                $detectResult = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Detect' -ErrorAction SilentlyContinue
                $wuService = Get-Service wuauserv
                $sshdService = Get-Service sshd -ErrorAction SilentlyContinue
                $agentFile = Get-Item "$env:SystemRoot\System32\wuaueng.dll"
                $agentComVersion = try {
                    (New-Object -ComObject Microsoft.Update.AgentInfo).GetInfo('ProductVersionString')
                }
                catch {
                    $null
                }
                $activeAddresses = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                    Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' } |
                    Select-Object -ExpandProperty IPAddress
                [ordered]@{
                    reported_hostname = [Environment]::MachineName
                    os_product_name = $currentVersion.ProductName
                    os_display_version = $currentVersion.DisplayVersion
                    os_release_id = $currentVersion.ReleaseId
                    os_build = $currentVersion.CurrentBuildNumber
                    os_ubr = $currentVersion.UBR
                    architecture = $env:PROCESSOR_ARCHITECTURE
                    powershell_version = $PSVersionTable.PSVersion.ToString()
                    wua_file_version = $agentFile.VersionInfo.FileVersion
                    wua_product_version = $agentFile.VersionInfo.ProductVersion
                    wua_com_version = $agentComVersion
                    windows_update_service_status = $wuService.Status.ToString()
                    windows_update_service_start_type = $wuService.StartType.ToString()
                    last_detection_success = $detectResult.LastSuccessTime
                    wsus_policy = [ordered]@{
                        wu_server = $wuPolicy.WUServer
                        status_server = $wuPolicy.WUStatusServer
                        target_group = $wuPolicy.TargetGroup
                        target_group_enabled = $wuPolicy.TargetGroupEnabled
                        use_wu_server = $auPolicy.UseWUServer
                    }
                    ipv4_addresses = @($activeAddresses)
                    bootstrap_complete = Test-Path 'C:\Windows\Temp\wsus-lab-bootstrap-complete.txt'
                    openssh_install_error = if (Test-Path 'C:\Windows\Temp\openssh-install-error.txt') {
                        Get-Content 'C:\Windows\Temp\openssh-install-error.txt' -Raw
                    } else {
                        $null
                    }
                    sshd_status = if ($sshdService) { $sshdService.Status.ToString() } else { $null }
                    observed_at = (Get-Date).ToUniversalTime().ToString('o')
                }
            }
            [pscustomobject]@{
                computer_name = $state.computer_name
                ip_address = $state.ip_address
                status = 'ready'
                inventory = $inventory
            }
        }
        catch {
            [pscustomobject]@{
                computer_name = $state.computer_name
                ip_address = $state.ip_address
                status = 'failed'
                error = $_.Exception.Message
                observed_at = (Get-Date).ToUniversalTime().ToString('o')
            }
        }
        finally {
            $password = $null
        }
    }
}
finally {
    Set-Item -LiteralPath $trustedHostsPath -Value $originalTrustedHosts -Force
}

$document = [ordered]@{
    schema_version = 1
    generated_at = (Get-Date).ToUniversalTime().ToString('o')
    results = @($results)
}
$parent = Split-Path -Parent $OutputPath
if ($parent) {
    New-Item -ItemType Directory -Force $parent | Out-Null
}
$temporaryPath = "$OutputPath.tmp"
$document | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $temporaryPath -Encoding UTF8
Move-Item -LiteralPath $temporaryPath -Destination $OutputPath -Force
$document

if (@($results | Where-Object status -ne 'ready').Count) {
    exit 1
}
