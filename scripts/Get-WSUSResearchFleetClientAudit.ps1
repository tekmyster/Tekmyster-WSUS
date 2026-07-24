[CmdletBinding()]
param(
    [string]$ServerHostName = 'wsus.example.test',
    [string]$ServerAddress = '192.0.2.10',
    [int]$ServerPort = 8443,
    [switch]$TriggerScan,
    [switch]$SearchManagedServer,
    [int]$EventLimit = 50,
    [int]$HistoryLimit = 50,
    [int]$ScanWaitSeconds = 0
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$serverUrl = "https://${ServerHostName}:$ServerPort"
$wuPolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$auPolicyPath = "$wuPolicyPath\AU"

function Get-RegistryValue {
    param([string]$Path, [string]$Name)
    $item = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    return $item.$Name
}

function Get-UpdateResultName {
    param([int]$Code)
    switch ($Code) {
        0 { 'NotStarted' }
        1 { 'InProgress' }
        2 { 'Succeeded' }
        3 { 'SucceededWithErrors' }
        4 { 'Failed' }
        5 { 'Aborted' }
        default { "Unknown($Code)" }
    }
}

function Get-ServerSelectionName {
    param($Code)
    switch ([int]$Code) {
        0 { 'Default' }
        1 { 'ManagedServer' }
        2 { 'WindowsUpdate' }
        3 { 'Other' }
        default { "Unknown($Code)" }
    }
}

function Format-HResult {
    param([int64]$Code)
    '0x{0:X8}' -f ([uint32]($Code -band 0xFFFFFFFFL))
}

function Test-PendingReboot {
    $pending = New-Object System.Collections.Generic.List[string]
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $pending.Add('ComponentBasedServicing')
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $pending.Add('WindowsUpdate')
    }
    $sessionManager = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if ($sessionManager.PendingFileRenameOperations) { $pending.Add('PendingFileRenameOperations') }
    [ordered]@{ required = $pending.Count -gt 0; reasons = @($pending) }
}

function Get-LastSuccessTimes {
    $base = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results'
    $result = [ordered]@{}
    foreach ($operation in @('Detect', 'Download', 'Install')) {
        $result[$operation.ToLowerInvariant()] = Get-RegistryValue -Path "$base\$operation" -Name 'LastSuccessTime'
    }
    $result
}

function Get-UpdateHistory {
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'WSUS Research Fleet Audit'
        $searcher = $session.CreateUpdateSearcher()
        $count = [Math]::Min($HistoryLimit, $searcher.GetTotalHistoryCount())
        if ($count -le 0) { return @() }
        @($searcher.QueryHistory(0, $count) | ForEach-Object {
            [ordered]@{
                date = $_.Date.ToUniversalTime().ToString('o')
                title = $_.Title
                operation = [int]$_.Operation
                result_code = [int]$_.ResultCode
                result = Get-UpdateResultName -Code ([int]$_.ResultCode)
                hresult = Format-HResult -Code $_.HResult
                server_selection = Get-ServerSelectionName -Code $_.ServerSelection
                service_id = if ($_.UpdateIdentity) { $_.UpdateIdentity.UpdateID } else { $null }
            }
        })
    } catch {
        @([ordered]@{ error = $_.Exception.Message })
    }
}

function Get-RecentUpdateEvents {
    try {
        @(Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'
            StartTime = (Get-Date).AddDays(-30)
        } -MaxEvents $EventLimit -ErrorAction Stop | ForEach-Object {
            [ordered]@{
                time = $_.TimeCreated.ToUniversalTime().ToString('o')
                id = $_.Id
                level = $_.LevelDisplayName
                message = $_.Message
            }
        })
    } catch {
        @([ordered]@{ error = $_.Exception.Message })
    }
}

function Invoke-ManagedSearch {
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'WSUS Research Managed Search'
        $searcher = $session.CreateUpdateSearcher()
        $searcher.ServerSelection = 1
        $started = Get-Date
        $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
        $updates = @($result.Updates | ForEach-Object {
            [ordered]@{
                update_id = $_.Identity.UpdateID
                revision = $_.Identity.RevisionNumber
                title = $_.Title
                type = [string]$_.Type
                downloaded = [bool]$_.IsDownloaded
                mandatory = [bool]$_.IsMandatory
                reboot_behavior = [string]$_.InstallationBehavior.RebootBehavior
                kb_ids = @($_.KBArticleIDs)
                max_download_bytes = [int64]$_.MaxDownloadSize
            }
        })
        [ordered]@{
            attempted = $true
            succeeded = $true
            started_at = $started.ToUniversalTime().ToString('o')
            completed_at = (Get-Date).ToUniversalTime().ToString('o')
            server_selection = 'ManagedServer'
            result_code = [int]$result.ResultCode
            update_count = $updates.Count
            updates = $updates
            warnings = @($result.Warnings | ForEach-Object { $_.Message })
        }
    } catch {
        [ordered]@{
            attempted = $true
            succeeded = $false
            completed_at = (Get-Date).ToUniversalTime().ToString('o')
            server_selection = 'ManagedServer'
            error = $_.Exception.Message
            hresult = if ($_.Exception.HResult) { Format-HResult -Code $_.Exception.HResult } else { $null }
        }
    }
}

if ($TriggerScan) {
    if (Get-Command UsoClient.exe -ErrorAction SilentlyContinue) {
        & UsoClient.exe StartScan
        & UsoClient.exe RefreshSettings
    } else {
        & wuauclt.exe /resetauthorization /detectnow
        & wuauclt.exe /reportnow
    }
    if ($ScanWaitSeconds -gt 0) { Start-Sleep -Seconds $ScanWaitSeconds }
}

$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem
$network = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object {
    [ordered]@{
        description = $_.Description
        ip_addresses = @($_.IPAddress)
        default_gateways = @($_.DefaultIPGateway)
        dns_servers = @($_.DNSServerSearchOrder)
    }
})
$policy = [ordered]@{
    wu_server = Get-RegistryValue -Path $wuPolicyPath -Name 'WUServer'
    status_server = Get-RegistryValue -Path $wuPolicyPath -Name 'WUStatusServer'
    use_wu_server = Get-RegistryValue -Path $auPolicyPath -Name 'UseWUServer'
    target_group = Get-RegistryValue -Path $wuPolicyPath -Name 'TargetGroup'
    target_group_enabled = Get-RegistryValue -Path $wuPolicyPath -Name 'TargetGroupEnabled'
    detection_frequency_hours = Get-RegistryValue -Path $auPolicyPath -Name 'DetectionFrequency'
}

$dns = try {
    $addresses = @([Net.Dns]::GetHostAddresses($ServerHostName) | ForEach-Object { $_.IPAddressToString })
    [ordered]@{ succeeded = $true; addresses = $addresses; expected_address_present = $addresses -contains $ServerAddress }
} catch {
    [ordered]@{ succeeded = $false; error = $_.Exception.Message; addresses = @(); expected_address_present = $false }
}
$tcp = Test-NetConnection -ComputerName $ServerHostName -Port $ServerPort -WarningAction SilentlyContinue
$http = try {
    $response = Invoke-WebRequest -Uri "$serverUrl/health" -UseBasicParsing -TimeoutSec 15
    [ordered]@{ succeeded = $true; status_code = [int]$response.StatusCode; body = $response.Content }
} catch {
    [ordered]@{ succeeded = $false; error = $_.Exception.Message; hresult = if ($_.Exception.HResult) { Format-HResult -Code $_.Exception.HResult } else { $null } }
}
$services = @(Get-Service wuauserv,bits,cryptsvc -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{ name = $_.Name; status = [string]$_.Status; start_type = [string]$_.StartType }
})
$hotfixes = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Select-Object -First 60 | ForEach-Object {
    [ordered]@{ hotfix_id = $_.HotFixID; description = $_.Description; installed_on = [string]$_.InstalledOn; installed_by = $_.InstalledBy }
})
$fqdn = try { [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } catch { $env:COMPUTERNAME }
$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$managedSearch = if ($SearchManagedServer) { Invoke-ManagedSearch } else { [ordered]@{ attempted = $false } }

$result = [ordered]@{
    schema_version = 1
    observed_at = (Get-Date).ToUniversalTime().ToString('o')
    identity = [ordered]@{
        computer_name = $env:COMPUTERNAME
        fqdn = $fqdn
        domain = $computer.Domain
        domain_role = [int]$computer.DomainRole
        manufacturer = $computer.Manufacturer
        model = $computer.Model
        os_caption = $os.Caption
        os_version = $os.Version
        os_build = $os.BuildNumber
        architecture = $os.OSArchitecture
        last_boot = $os.LastBootUpTime.ToUniversalTime().ToString('o')
        current_user = $currentIdentity
    }
    network = $network
    configured_server = $serverUrl
    policy = $policy
    attachment = [ordered]@{
        policy_matches = $policy.wu_server -eq $serverUrl -and $policy.status_server -eq $serverUrl -and [int]$policy.use_wu_server -eq 1
        dns = $dns
        tcp_8443 = [ordered]@{ succeeded = [bool]$tcp.TcpTestSucceeded; remote_address = [string]$tcp.RemoteAddress }
        trusted_https_health = $http
    }
    services = $services
    last_success = Get-LastSuccessTimes
    reboot = Test-PendingReboot
    hotfixes = $hotfixes
    update_history = Get-UpdateHistory
    recent_update_events = Get-RecentUpdateEvents
    managed_search = $managedSearch
}

$result | ConvertTo-Json -Depth 12
