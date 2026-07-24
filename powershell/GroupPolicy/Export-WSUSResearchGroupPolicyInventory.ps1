[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string[]]$EffectiveComputer = @(),
    [string]$RsopDirectory,
    [string]$Actor = [Security.Principal.WindowsIdentity]::GetCurrent().Name
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -ErrorAction Stop
Import-Module GroupPolicy -ErrorAction Stop

$domain = Get-ADDomain
$domainName = $domain.DNSRoot
$domainDn = $domain.DistinguishedName
$warnings = [Collections.Generic.List[string]]::new()

$policyNames = @{
    WUServer = 'Specify intranet Microsoft update service location'
    WUStatusServer = 'Specify intranet Microsoft update service location'
    UpdateServiceUrlAlternate = 'Specify intranet Microsoft update service location'
    UseWUServer = 'Specify intranet Microsoft update service location'
    TargetGroup = 'Enable client-side targeting'
    TargetGroupEnabled = 'Enable client-side targeting'
    NoAutoUpdate = 'Configure Automatic Updates'
    AUOptions = 'Configure Automatic Updates'
    ScheduledInstallDay = 'Configure Automatic Updates'
    ScheduledInstallTime = 'Configure Automatic Updates'
    DetectionFrequency = 'Automatic Updates detection frequency'
    DetectionFrequencyEnabled = 'Automatic Updates detection frequency'
    DoNotConnectToWindowsUpdateInternetLocations = 'Do not connect to any Windows Update Internet locations'
    AcceptTrustedPublisherCert = 'Allow signed updates from an intranet Microsoft update service location'
    NoAutoRebootWithLoggedOnUsers = 'No auto-restart with logged on users'
    ExcludeWUDriversInQualityUpdate = 'Do not include drivers with Windows Updates'
    DisableDualScan = 'Do not allow update deferral policies to cause scans against Windows Update'
    SetPolicyDrivenUpdateSourceForDriverUpdates = 'Specify source service for driver updates'
    SetPolicyDrivenUpdateSourceForFeatureUpdates = 'Specify source service for feature updates'
    SetPolicyDrivenUpdateSourceForQualityUpdates = 'Specify source service for quality updates'
    SetPolicyDrivenUpdateSourceForOtherUpdates = 'Specify source service for other updates'
    DeferFeatureUpdatesPeriodInDays = 'Select when feature updates are received'
    DeferQualityUpdatesPeriodInDays = 'Select when quality updates are received'
    PauseFeatureUpdatesStartTime = 'Pause feature updates starting'
    PauseQualityUpdatesStartTime = 'Pause quality updates starting'
    TargetReleaseVersion = 'Select the target feature update version'
    TargetReleaseVersionInfo = 'Select the target feature update version'
    ProductVersion = 'Select the target feature update version'
    ConfigureDeadlineForFeatureUpdates = 'Feature update compliance deadline'
    ConfigureDeadlineForQualityUpdates = 'Quality update compliance deadline'
    ConfigureDeadlineGracePeriod = 'Quality update deadline grace period'
    ConfigureDeadlineGracePeriodForFeatureUpdates = 'Feature update deadline grace period'
    ConfigureDeadlineNoAutoReboot = 'Deadline auto-restart behavior'
    ConfigureDeadlineNoAutoRebootForFeatureUpdates = 'Feature deadline auto-restart behavior'
    ConfigureDeadlineNoAutoRebootForQualityUpdates = 'Quality deadline auto-restart behavior'
    SetActiveHours = 'Turn off auto-restart during active hours'
    ActiveHoursStart = 'Active hours start'
    ActiveHoursEnd = 'Active hours end'
    AllowMUUpdateService = 'Install updates for other Microsoft products'
    SetDisableUXWUAccess = 'Remove access to use all Windows Update features'
    SetDisablePauseUXAccess = 'Remove access to pause updates'
}

$keys = @(
    'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
    'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
)

$gpoRecords = [Collections.Generic.List[object]]::new()
$settingRecords = [Collections.Generic.List[object]]::new()
$settingByGpo = @{}
$gpos = @(Get-GPO -All -Domain $domainName)
foreach ($gpo in $gpos) {
    $permissions = @(
        Get-GPPermission -Guid $gpo.Id -All -Domain $domainName -ErrorAction SilentlyContinue |
            ForEach-Object {
                [ordered]@{
                    trustee = $_.Trustee.Name
                    trustee_sid = $_.Trustee.Sid.Value
                    permission = "$($_.Permission)"
                    inherited = [bool]$_.Inherited
                }
            }
    )
    $gpoRecords.Add([ordered]@{
        id = $gpo.Id.Guid
        display_name = $gpo.DisplayName
        owner = $gpo.Owner
        status = "$($gpo.GpoStatus)"
        creation_time = $gpo.CreationTime.ToUniversalTime().ToString('o')
        modification_time = $gpo.ModificationTime.ToUniversalTime().ToString('o')
        wmi_filter = if ($gpo.WmiFilter) { "$($gpo.WmiFilter.Name)" } else { $null }
        raw = @{ permissions = $permissions; description = $gpo.Description }
    })
    foreach ($key in $keys) {
        try {
            $values = @(Get-GPRegistryValue -Guid $gpo.Id -Key $key -Domain $domainName -ErrorAction Stop)
        }
        catch {
            if ($_.Exception.Message -notmatch 'not.*found|does not exist|cannot find') {
                $warnings.Add("$($gpo.Id): $($key): $($_.Exception.Message)")
            }
            continue
        }
        foreach ($value in $values | Where-Object { $_.HasValue -and $_.ValueName }) {
            $hive = if ("$($value.Hive)" -match 'LocalMachine') { 'HKLM' } else { 'HKCU' }
            $registryKey = "$($value.KeyPath)"
            $record = [ordered]@{
                gpo_id = $gpo.Id.Guid
                policy_name = $policyNames["$($value.ValueName)"]
                registry_hive = $hive
                registry_key = $registryKey
                value_name = "$($value.ValueName)"
                value_type = "$($value.Type)"
                value = $value.Value
            }
            $settingRecords.Add($record)
            $gpoKey = "$($gpo.Id.Guid.ToString().ToLowerInvariant())|$hive|$registryKey|$($value.ValueName)"
            $settingByGpo[$gpoKey] = $record
        }
    }
}

$computerRecords = @(
    Get-ADComputer -Filter * -Properties DNSHostName,DistinguishedName,OperatingSystem,OperatingSystemVersion,Enabled,ObjectGuid |
        ForEach-Object {
            [ordered]@{
                object_guid = $_.ObjectGuid.Guid
                sam_account_name = $_.SamAccountName
                dns_host_name = $_.DNSHostName
                distinguished_name = $_.DistinguishedName
                operating_system = $_.OperatingSystem
                operating_system_version = $_.OperatingSystemVersion
                enabled = [bool]$_.Enabled
                raw = @{}
            }
        }
)

$scopes = @($domainDn) + @(Get-ADOrganizationalUnit -Filter * | Select-Object -ExpandProperty DistinguishedName)
$linkRecords = [Collections.Generic.List[object]]::new()
foreach ($scope in $scopes) {
    try {
        $inheritance = Get-GPInheritance -Target $scope -Domain $domainName -ErrorAction Stop
        foreach ($link in @($inheritance.GpoLinks)) {
            $linkRecords.Add([ordered]@{
                gpo_id = $link.GpoId.Guid
                scope_dn = $scope
                link_order = [int]$link.Order
                enabled = "$($link.Enabled)" -eq 'True'
                enforced = "$($link.Enforced)" -eq 'True'
                block_inheritance = "$($inheritance.GpoInheritanceBlocked)" -eq 'Yes'
            })
        }
    }
    catch {
        $warnings.Add("Inheritance $($scope): $($_.Exception.Message)")
    }
}

$effectiveRecords = [Collections.Generic.List[object]]::new()
foreach ($computerName in $EffectiveComputer) {
    $rsopPath = $null
    $deleteRsopPath = $false
    try {
        $computer = Get-ADComputer -Identity $computerName -Properties DistinguishedName,ObjectGuid
        $scope = $computer.DistinguishedName.Substring($computer.DistinguishedName.IndexOf(',') + 1)
        while ($scope -like 'CN=*') {
            $scope = $scope.Substring($scope.IndexOf(',') + 1)
        }
        $inheritance = Get-GPInheritance -Target $scope -Domain $domainName
        $appliedGpoIds = $null
        $rsopEvidence = [ordered]@{ status = 'not-collected'; applied_gpo_ids = @() }
        try {
            $providedRsopPath = if ($RsopDirectory) {
                Join-Path $RsopDirectory "$computerName.xml"
            } else { $null }
            if ($providedRsopPath -and (Test-Path -LiteralPath $providedRsopPath)) {
                $rsopPath = $providedRsopPath
                $rsopSource = 'client-local-gpresult'
            }
            else {
                $rsopPath = Join-Path $env:TEMP "wsus-research-rsop-$([guid]::NewGuid().ToString('N')).xml"
                $deleteRsopPath = $true
                Get-GPResultantSetOfPolicy -Computer $computerName -ReportType Xml -Path $rsopPath -ErrorAction Stop
                $rsopSource = 'remote-Get-GPResultantSetOfPolicy'
            }
            $rsopBytes = [IO.File]::ReadAllBytes($rsopPath)
            [xml]$rsop = [IO.File]::ReadAllText($rsopPath)
            $knownGpoIds = @($gpos | ForEach-Object { $_.Id.Guid.ToString().ToLowerInvariant() })
            $appliedGpoIds = @(
                foreach ($node in $rsop.SelectNodes("//*[local-name()='GPO']")) {
                    foreach ($match in [regex]::Matches(
                        $node.OuterXml,
                        '(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
                    )) {
                        $candidate = $match.Value.ToLowerInvariant()
                        if ($candidate -in $knownGpoIds) { $candidate }
                    }
                }
            ) | Sort-Object -Unique
            $sha256 = [Security.Cryptography.SHA256]::Create()
            try { $rsopSha256 = $sha256.ComputeHash($rsopBytes) }
            finally { $sha256.Dispose() }
            $rsopEvidence = [ordered]@{
                status = 'captured'
                source = $rsopSource
                applied_gpo_ids = @($appliedGpoIds)
                sha256 = -join ($rsopSha256 | ForEach-Object { $_.ToString('x2') })
            }
        }
        catch {
            $appliedGpoIds = $null
            $rsopEvidence = [ordered]@{
                status = 'unavailable'
                applied_gpo_ids = @()
                error = $_.Exception.Message
            }
            $warnings.Add("RSoP $($computerName): $($_.Exception.Message)")
        }
        finally {
            if ($deleteRsopPath -and $rsopPath) {
                Remove-Item -LiteralPath $rsopPath -Force -ErrorAction SilentlyContinue
            }
        }
        $computerRecord = $computerRecords | Where-Object object_guid -eq $computer.ObjectGuid.Guid | Select-Object -First 1
        if ($computerRecord) { $computerRecord.raw.rsop = $rsopEvidence }
        $seen = @{}
        $precedence = 0
        foreach ($link in @($inheritance.InheritedGpoLinks)) {
            $linkId = $link.GpoId.Guid.ToString().ToLowerInvariant()
            if ($null -ne $appliedGpoIds -and $linkId -notin $appliedGpoIds) { continue }
            $precedence++
            $prefix = "$linkId|"
            foreach ($key in @($settingByGpo.Keys | Where-Object { $_.StartsWith($prefix) })) {
                $setting = $settingByGpo[$key]
                $settingKey = '{0}/{1}/{2}' -f $setting.registry_hive, $setting.registry_key.Replace('\', '/'), $setting.value_name
                if (-not $seen.ContainsKey($settingKey)) {
                    $effectiveRecords.Add([ordered]@{
                        computer_guid = $computer.ObjectGuid.Guid
                        setting_key = $settingKey
                        value = $setting.value
                        source_gpo_id = $link.GpoId.Guid
                        precedence = $precedence
                    })
                    $seen[$settingKey] = $true
                }
            }
        }
        $evidenceMethod = if ($null -ne $appliedGpoIds) {
            'RSoP-applied GPOs plus Get-GPInheritance precedence'
        } else {
            'Get-GPInheritance precedence without RSoP filtering'
        }
        $warnings.Add("Effective policy for $computerName uses $evidenceMethod and requires client-observation comparison.")
    }
    catch {
        $warnings.Add("Effective policy $($computerName): $($_.Exception.Message)")
    }
}

$result = [ordered]@{
    schema_version = 'group-policy-inventory-v1'
    collected_at = (Get-Date).ToUniversalTime().ToString('o')
    domain_name = $domainName
    collector = $env:COMPUTERNAME
    actor = $Actor
    source = 'microsoft-grouppolicy-powershell-provider'
    evidence_state = 'directory-observed'
    computers = $computerRecords
    gpos = @($gpoRecords)
    links = @($linkRecords)
    settings = @($settingRecords)
    effective_policy = @($effectiveRecords)
    warnings = @($warnings)
}

$parent = Split-Path -Parent $OutputPath
if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Get-Item -LiteralPath $OutputPath | Select-Object FullName,Length,LastWriteTime
