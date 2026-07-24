Set-StrictMode -Version Latest

$script:Connection = $null

function ConvertFrom-WSUSResearchSecureString {
    [CmdletBinding()]
    param([Parameter(Mandatory)][Security.SecureString]$SecureString)

    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
    try {
        [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function Assert-WSUSResearchConnection {
    if ($null -eq $script:Connection) {
        throw 'Not connected. Run Connect-WSUSResearchServer first.'
    }
}

function Get-WSUSResearchActor {
    Assert-WSUSResearchConnection
    if (-not $script:Connection.Principal -or -not $script:Connection.Principal.subject) {
        throw 'The connected server did not return a named authenticated principal.'
    }
    [string]$script:Connection.Principal.subject
}

function New-WSUSResearchQuery {
    [CmdletBinding()]
    param([hashtable]$Values)

    $parts = foreach ($key in $Values.Keys) {
        $value = $Values[$key]
        if ($null -ne $value -and "$value" -ne '') {
            '{0}={1}' -f [Uri]::EscapeDataString("$key"), [Uri]::EscapeDataString("$value")
        }
    }
    $parts -join '&'
}

function Invoke-WSUSResearchRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PUT', 'DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [object]$Body
    )

    Assert-WSUSResearchConnection
    $token = ConvertFrom-WSUSResearchSecureString $script:Connection.Token
    try {
        $parameters = @{
            Method = $Method
            Uri = '{0}{1}' -f $script:Connection.BaseUri, $Path
            Headers = @{ Authorization = "Bearer $token" }
            TimeoutSec = $script:Connection.TimeoutSec
            ErrorAction = 'Stop'
        }
        if ($null -ne $Body) {
            $parameters.ContentType = 'application/json'
            $parameters.Body = $Body | ConvertTo-Json -Depth 30 -Compress
        }
        if ($script:Connection.SkipCertificateCheck) {
            $parameters.SkipCertificateCheck = $true
        }
        if ($script:Connection.Proxy) {
            $parameters.Proxy = $script:Connection.Proxy
        }
        Invoke-RestMethod @parameters
    }
    catch {
        $statusCode = $null
        $responseText = $null
        if ($_.Exception.PSObject.Properties.Name -contains 'Response' -and $_.Exception.Response) {
            $statusCode = [int]$_.Exception.Response.StatusCode
            try {
                $responseText = $_.ErrorDetails.Message
            }
            catch {
                $responseText = $null
            }
        }
        $message = "WSUS Research API request failed: $Method $Path"
        if ($statusCode) { $message += " (HTTP $statusCode)" }
        if ($responseText) { $message += ": $responseText" }
        $exception = [InvalidOperationException]::new($message, $_.Exception)
        $record = [Management.Automation.ErrorRecord]::new(
            $exception,
            'WSUSResearchApiRequestFailed',
            [Management.Automation.ErrorCategory]::InvalidOperation,
            $Path
        )
        $PSCmdlet.ThrowTerminatingError($record)
    }
    finally {
        $token = $null
    }
}

function Get-WSUSResearchCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$Page = 1,
        [ValidateRange(1, 200)][int]$PageSize = 50,
        [string]$Search,
        [string]$Sort,
        [ValidateSet('asc', 'desc')][string]$Order = 'asc',
        [hashtable]$Filter = @{},
        [switch]$All,
        [switch]$IncludeEnvelope
    )

    do {
        $query = @{ page = $Page; page_size = $PageSize; search = $Search; sort = $Sort; order = $Order }
        foreach ($key in $Filter.Keys) { $query[$key] = $Filter[$key] }
        $encoded = New-WSUSResearchQuery $query
        $response = Invoke-WSUSResearchRequest -Method GET -Path "$Path`?$encoded"
        if ($IncludeEnvelope) { $response } else { $response.items }
        $Page++
    } while ($All -and $Page -le [int]$response.page_count)
}

function Connect-WSUSResearchServer {
    <# .SYNOPSIS Connects to the authenticated WSUS Research administrative API. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Uri]$Uri,
        [Parameter(Mandatory)][Security.SecureString]$Token,
        [ValidateRange(1, 300)][int]$TimeoutSec = 30,
        [Uri]$Proxy,
        [switch]$SkipCertificateCheck
    )

    $isLoopback = $Uri.IsLoopback -or $Uri.Host -in @('127.0.0.1', '::1', 'localhost')
    if ($Uri.Scheme -ne 'https' -and -not $isLoopback) {
        throw 'Non-loopback administrative API connections require HTTPS.'
    }
    $script:Connection = [pscustomobject]@{
        BaseUri = $Uri.AbsoluteUri.TrimEnd('/')
        Token = $Token.Copy()
        TimeoutSec = $TimeoutSec
        Proxy = $Proxy
        SkipCertificateCheck = [bool]$SkipCertificateCheck
    }
    try {
        $health = Get-WSUSResearchHealth
        $principal = Invoke-WSUSResearchRequest GET '/api/v1/auth/me'
        $script:Connection | Add-Member -NotePropertyName Principal -NotePropertyValue $principal
        [pscustomobject]@{
            BaseUri = $script:Connection.BaseUri
            Subject = $principal.subject
            DisplayName = $principal.display_name
            Roles = @($principal.roles)
            Scopes = @($principal.scopes)
            AuthMethod = $principal.auth_method
            Health = $health
        }
    }
    catch {
        $script:Connection = $null
        throw
    }
}

function Disconnect-WSUSResearchServer {
    [CmdletBinding()]
    param()
    $script:Connection = $null
}

function Get-WSUSResearchHealth { [CmdletBinding()] param() Invoke-WSUSResearchRequest GET '/api/v1/health' }
function Get-WSUSResearchCurrentUser {
    [CmdletBinding()]
    param([switch]$Refresh)
    Assert-WSUSResearchConnection
    if ($Refresh) {
        $script:Connection.Principal = Invoke-WSUSResearchRequest GET '/api/v1/auth/me'
    }
    $script:Connection.Principal
}
function Get-WSUSResearchApiToken {
    [CmdletBinding()]
    param([string]$Subject)
    $query = if ($Subject) { '?subject={0}' -f [Uri]::EscapeDataString($Subject) } else { '' }
    $response = Invoke-WSUSResearchRequest GET "/api/v1/auth/tokens$query"
    $response.items
}
function New-WSUSResearchApiToken {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Name,
        [string]$Subject,
        [string[]]$Role = @(),
        [string[]]$Scope = @(),
        [Nullable[datetime]]$ExpiresAt,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Justification
    )
    if (-not $Subject) { $Subject = Get-WSUSResearchActor }
    if ($PSCmdlet.ShouldProcess($Subject, "Create scoped API token '$Name'")) {
        $response = Invoke-WSUSResearchRequest POST '/api/v1/auth/tokens' @{
            name = $Name
            subject = $Subject
            roles = $Role
            scopes = $Scope
            expires_at = if ($null -ne $ExpiresAt) { $ExpiresAt.Value.ToUniversalTime().ToString('o') } else { $null }
            justification = $Justification
        }
        $secureToken = ConvertTo-SecureString -String $response.token -AsPlainText -Force
        $result = $response | Select-Object * -ExcludeProperty token
        $result | Add-Member -NotePropertyName SecureToken -NotePropertyValue $secureToken
        $result
    }
}
function Revoke-WSUSResearchApiToken {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TokenId,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Reason
    )
    if ($PSCmdlet.ShouldProcess($TokenId, 'Revoke API token')) {
        Invoke-WSUSResearchRequest DELETE "/api/v1/auth/tokens/$TokenId" @{ reason = $Reason }
    }
}
function Get-WSUSResearchCapability { [CmdletBinding()] param() Invoke-WSUSResearchRequest GET '/api/v1/capabilities' }
function Get-WSUSResearchProtocolStatus { [CmdletBinding()] param() Invoke-WSUSResearchRequest GET '/api/v1/protocol/status' }
function Get-WSUSResearchSynchronizationStatus { [CmdletBinding()] param() Invoke-WSUSResearchRequest GET '/api/v1/synchronization/status' }
function Start-WSUSResearchSynchronization {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param()
    if ($PSCmdlet.ShouldProcess('Microsoft Update synchronization', 'Queue synchronization')) {
        Invoke-WSUSResearchRequest POST '/api/v1/synchronization/run'
    }
}
function Stop-WSUSResearchSynchronization {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$JobId,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Reason
    )
    if ($PSCmdlet.ShouldProcess("synchronization job $JobId", 'Request bounded cancellation')) {
        Invoke-WSUSResearchRequest POST "/api/v1/synchronization/jobs/$JobId/cancel" @{
            reason = $Reason
        }
    }
}
function Get-WSUSResearchContentStatus { [CmdletBinding()] param() Invoke-WSUSResearchRequest GET '/api/v1/content/status' }
function Start-WSUSResearchContentDownload {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [string[]]$UpdateId = @(),
        [switch]$AllowNetworkFetch,
        [ValidateRange(1, 5368709120)][long]$MaxDownloadBytes = 104857600,
        [string]$Source = 'powershell-module'
    )
    $target = if ($UpdateId.Count) { "$($UpdateId.Count) explicitly selected update(s)" } else { 'all server-selected updates' }
    if ($PSCmdlet.ShouldProcess($target, 'Verify and download update content')) {
        Invoke-WSUSResearchRequest POST '/api/v1/content/download-jobs' @{
            update_ids = $UpdateId
            actor = (Get-WSUSResearchActor)
            source = $Source
            allow_network_fetch = [bool]$AllowNetworkFetch
            max_download_bytes = $MaxDownloadBytes
        }
    }
}
function Get-WSUSResearchPlugin {
    [CmdletBinding()]
    param()
    $response = Invoke-WSUSResearchRequest GET '/api/v1/plugins'
    foreach ($item in $response) { $item }
}
function Get-WSUSResearchCompliance {
    [CmdletBinding()]
    param(
        [ValidateSet('global', 'group', 'host', 'update', 'classification')][string]$ScopeType = 'global',
        [string]$ScopeId,
        [switch]$Trend,
        [Nullable[datetime]]$Since,
        [ValidateRange(2, 1000)][int]$Limit = 100
    )
    $query = @{ scope_type = $ScopeType; scope_id = $ScopeId }
    if ($Trend) {
        $query.limit = $Limit
        if ($null -ne $Since) { $query.since = $Since.Value.ToUniversalTime().ToString('o') }
        Invoke-WSUSResearchRequest GET "/api/v1/compliance/trends?$(New-WSUSResearchQuery $query)"
    }
    else {
        Invoke-WSUSResearchRequest GET "/api/v1/compliance/summary?$(New-WSUSResearchQuery $query)"
    }
}

function Get-WSUSResearchReportExport {
    [CmdletBinding()]
    param([int]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'created_at', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/reports/exports/$Id" }
    else { Get-WSUSResearchCollection -Path '/api/v1/reports/exports' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function New-WSUSResearchReportExport {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param(
        [ValidateSet('compliance_summary', 'security_compliance')][string]$ReportType = 'compliance_summary',
        [Parameter(Mandatory)][ValidateSet('json', 'csv', 'pdf')][string]$Format,
        [ValidateSet('global', 'group', 'host', 'update', 'classification')][string]$ScopeType = 'global',
        [string]$ScopeId,
        [string]$Title,
        [string]$Source = 'powershell-module'
    )
    if ($PSCmdlet.ShouldProcess("$ScopeType $ScopeId", "Create $Format compliance export")) {
        Invoke-WSUSResearchRequest POST '/api/v1/reports/exports' @{
            report_type = $ReportType; format = $Format; scope_type = $ScopeType
            scope_id = $ScopeId; title = $Title; source = $Source
        }
    }
}

function Get-WSUSResearchReportSchedule {
    [CmdletBinding()]
    param([int]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'next_run_at', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/reports/schedules/$Id" }
    else { Get-WSUSResearchCollection -Path '/api/v1/reports/schedules' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function New-WSUSResearchReportSchedule {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][string]$Name,
        [ValidateSet('compliance_summary', 'security_compliance')][string]$ReportType = 'compliance_summary',
        [Parameter(Mandatory)][ValidateSet('json', 'csv', 'pdf')][string[]]$Format,
        [ValidateSet('global', 'group', 'host', 'update', 'classification')][string]$ScopeType = 'global',
        [string]$ScopeId,
        [string]$Title,
        [ValidateRange(15, 525600)][int]$IntervalMinutes = 1440,
        [Nullable[datetime]]$NextRunAt,
        [ValidateRange(1, 1000)][int]$RetentionCount = 30,
        [bool]$Enabled = $true
    )
    if ($PSCmdlet.ShouldProcess($Name, 'Create scheduled compliance report')) {
        Invoke-WSUSResearchRequest POST '/api/v1/reports/schedules' @{
            name = $Name; enabled = $Enabled; report_type = $ReportType; formats = $Format
            scope_type = $ScopeType; scope_id = $ScopeId; title = $Title
            interval_minutes = $IntervalMinutes
            next_run_at = if ($null -ne $NextRunAt) { $NextRunAt.Value.ToUniversalTime().ToString('o') } else { $null }
            retention_count = $RetentionCount
        }
    }
}

function Set-WSUSResearchReportSchedule {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][int]$Id,
        [string]$Name,
        [Nullable[bool]]$Enabled,
        [ValidateSet('compliance_summary', 'security_compliance')][string]$ReportType,
        [ValidateSet('json', 'csv', 'pdf')][string[]]$Format,
        [ValidateSet('global', 'group', 'host', 'update', 'classification')][string]$ScopeType,
        [string]$ScopeId,
        [string]$Title,
        [ValidateRange(15, 525600)][int]$IntervalMinutes,
        [Nullable[datetime]]$NextRunAt,
        [ValidateRange(1, 1000)][int]$RetentionCount
    )
    $body = @{}
    $mapping = @{ Name = 'name'; Enabled = 'enabled'; ReportType = 'report_type'; Format = 'formats'; ScopeType = 'scope_type'; ScopeId = 'scope_id'; Title = 'title'; IntervalMinutes = 'interval_minutes'; RetentionCount = 'retention_count' }
    foreach ($key in $mapping.Keys) {
        if ($PSBoundParameters.ContainsKey($key)) { $body[$mapping[$key]] = $PSBoundParameters[$key] }
    }
    if ($PSBoundParameters.ContainsKey('NextRunAt')) {
        $body.next_run_at = $NextRunAt.Value.ToUniversalTime().ToString('o')
    }
    if (-not $body.Count) { throw 'At least one report schedule field must be supplied.' }
    if ($PSCmdlet.ShouldProcess("report schedule $Id", 'Update schedule')) {
        Invoke-WSUSResearchRequest PUT "/api/v1/reports/schedules/$Id" $body
    }
}

function Start-WSUSResearchReportSchedule {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][int]$Id)
    if ($PSCmdlet.ShouldProcess("report schedule $Id", 'Run now')) {
        Invoke-WSUSResearchRequest POST "/api/v1/reports/schedules/$Id/run"
    }
}

function Remove-WSUSResearchReportSchedule {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][int]$Id)
    if ($PSCmdlet.ShouldProcess("report schedule $Id", 'Delete schedule')) {
        Invoke-WSUSResearchRequest DELETE "/api/v1/reports/schedules/$Id"
    }
}

function Get-WSUSResearchRemediation {
    [CmdletBinding()]
    param([int]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'updated_at', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/remediations/$Id" }
    else { Get-WSUSResearchCollection -Path '/api/v1/remediations' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function Start-WSUSResearchRemediationDiscovery {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param([ValidateRange(1, 3650)][int]$StaleAfterDays = 30, [ValidateRange(1, 5000)][int]$MaxItems = 1000)
    if ($PSCmdlet.ShouldProcess('operational evidence', 'Discover remediation cases')) {
        Invoke-WSUSResearchRequest POST '/api/v1/remediations/discover' @{
            stale_after_days = $StaleAfterDays; max_items = $MaxItems
        }
    }
}

function Set-WSUSResearchRemediation {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][int]$Id,
        [ValidateSet('open', 'in_progress', 'resolved', 'suppressed')][string]$State,
        [ValidateSet('info', 'low', 'medium', 'high', 'critical')][string]$Severity,
        [string]$Owner,
        [string]$Reason,
        [Nullable[datetime]]$SuppressionExpiresAt
    )
    $body = @{}
    foreach ($key in @('State', 'Severity', 'Owner', 'Reason')) {
        if ($PSBoundParameters.ContainsKey($key)) { $body[$key.ToLowerInvariant()] = $PSBoundParameters[$key] }
    }
    if ($null -ne $SuppressionExpiresAt) { $body.suppression_expires_at = $SuppressionExpiresAt.Value.ToUniversalTime().ToString('o') }
    if (-not $body.Count) { throw 'At least one remediation field must be supplied.' }
    if ($PSCmdlet.ShouldProcess("remediation $Id", 'Update remediation state')) {
        Invoke-WSUSResearchRequest PUT "/api/v1/remediations/$Id" $body
    }
}

function Get-WSUSResearchComplianceException {
    [CmdletBinding()]
    param([int]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'created_at', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/compliance/exceptions/$Id" }
    else { Get-WSUSResearchCollection -Path '/api/v1/compliance/exceptions' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function New-WSUSResearchComplianceException {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateSet('host', 'update', 'host_update', 'group')][string]$ScopeType,
        [int]$HostId,
        [string]$UpdateId,
        [int]$GroupId,
        [Parameter(Mandatory)][string]$Reason,
        [Parameter(Mandatory)][string]$Justification,
        [Parameter(Mandatory)][datetime]$ExpiresAt,
        [string]$EvidenceReference
    )
    if ($PSCmdlet.ShouldProcess("$ScopeType compliance evidence", 'Create expiring exception')) {
        Invoke-WSUSResearchRequest POST '/api/v1/compliance/exceptions' @{
            scope_type = $ScopeType; host_id = if ($HostId) { $HostId } else { $null }
            update_id = $UpdateId; group_id = if ($GroupId) { $GroupId } else { $null }
            reason = $Reason; justification = $Justification
            expires_at = $ExpiresAt.ToUniversalTime().ToString('o')
            evidence_reference = $EvidenceReference
        }
    }
}

function Revoke-WSUSResearchComplianceException {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][int]$Id, [Parameter(Mandatory)][string]$Reason)
    if ($PSCmdlet.ShouldProcess("compliance exception $Id", 'Revoke exception')) {
        Invoke-WSUSResearchRequest POST "/api/v1/compliance/exceptions/$Id/revoke" @{ reason = $Reason }
    }
}

function Get-WSUSResearchHost {
    [CmdletBinding()]
    param(
        [int]$Id,
        [int]$Page = 1,
        [ValidateRange(1, 200)][int]$PageSize = 50,
        [string]$Search,
        [string]$Sort = 'last_contacted_at',
        [ValidateSet('asc', 'desc')][string]$Order = 'desc',
        [hashtable]$Filter = @{},
        [switch]$All,
        [switch]$IncludeEnvelope
    )
    if ($PSBoundParameters.ContainsKey('Id')) {
        Invoke-WSUSResearchRequest GET "/api/v1/hosts/$Id"
    } else {
        Get-WSUSResearchCollection -Path '/api/v1/hosts' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
    }
}

function Get-WSUSResearchGroup {
    [CmdletBinding()]
    param([int]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'name', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/groups/$Id" }
    else { Get-WSUSResearchCollection -Path '/api/v1/groups' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function Get-WSUSResearchUpdate {
    [CmdletBinding()]
    param([string]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'arrival_date', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($Id) { Invoke-WSUSResearchRequest GET "/api/v1/updates/$([Uri]::EscapeDataString($Id))" }
    else { Get-WSUSResearchCollection -Path '/api/v1/updates' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function Get-WSUSResearchApproval {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'updated_at', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Get-WSUSResearchCollection -Path '/api/v1/approvals' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchApprovalTemplate {
    [CmdletBinding()]
    param([int]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'name', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/approval-templates/$Id" }
    else { Get-WSUSResearchCollection -Path '/api/v1/approval-templates' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function Get-WSUSResearchSavedView {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'updated_at', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Get-WSUSResearchCollection -Path '/api/v1/saved-views' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchJob {
    [CmdletBinding()]
    param([int]$Id, [int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'created_at', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/jobs/$Id" }
    else { Get-WSUSResearchCollection -Path '/api/v1/jobs' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope }
}

function Wait-WSUSResearchJob {
    <# .SYNOPSIS Waits for a persisted job to reach a terminal state. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$Id,
        [ValidateRange(1, 86400)][int]$TimeoutSeconds = 600,
        [ValidateRange(1, 300)][int]$PollIntervalSeconds = 2,
        [switch]$NoProgress
    )

    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    try {
        while ($true) {
            $job = Get-WSUSResearchJob -Id $Id
            $state = if ($job.PSObject.Properties.Name -contains 'state') {
                [string]$job.state
            } else {
                [string]$job.status
            }
            if ($state -in @('completed', 'failed', 'cancelled', 'blocked')) {
                return $job
            }
            if ($stopwatch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                throw [TimeoutException]::new("Job $Id did not reach a terminal state within $TimeoutSeconds seconds.")
            }
            if (-not $NoProgress) {
                $activity = if ($job.PSObject.Properties.Name -contains 'type') {
                    "Waiting for WSUS Research $($job.type) job"
                } else {
                    'Waiting for WSUS Research job'
                }
                Write-Progress -Activity $activity -Status "Job $Id is $state"
            }
            Start-Sleep -Seconds $PollIntervalSeconds
        }
    }
    finally {
        $stopwatch.Stop()
        if (-not $NoProgress) {
            Write-Progress -Activity 'Waiting for WSUS Research job' -Completed
        }
    }
}

function Get-WSUSResearchCapture {
    [CmdletBinding()]
    param([int]$Id, [ValidateRange(1, 1000)][int]$Limit = 100)
    if ($PSBoundParameters.ContainsKey('Id')) { Invoke-WSUSResearchRequest GET "/api/v1/captures/$Id" }
    else {
        $response = Invoke-WSUSResearchRequest GET "/api/v1/captures?limit=$Limit"
        foreach ($item in $response) { $item }
    }
}

function Get-WSUSResearchExperiment {
    [CmdletBinding()]
    param([int]$Limit = 100)
    $response = Invoke-WSUSResearchRequest GET "/api/v1/experiments?limit=$Limit"
    foreach ($item in $response) { $item }
}

function Get-WSUSResearchEvidence {
    [CmdletBinding()]
    param([int]$Limit = 100)
    $response = Invoke-WSUSResearchRequest GET "/api/v1/evidence?limit=$Limit"
    foreach ($item in $response) { $item }
}

function New-WSUSResearchGroup {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][string]$Name, [ValidateSet('wsus', 'dynamic', 'deployment_ring')][string]$Type = 'wsus', [string]$Description = '', [Parameter(Mandatory)][string]$Actor)
    if ($PSCmdlet.ShouldProcess($Name, 'Create WSUS Research group')) {
        Invoke-WSUSResearchRequest POST '/api/v1/groups' @{ name = $Name; type = $Type; description = $Description; actor = $Actor }
    }
}

function Add-WSUSResearchGroupMember {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][int]$GroupId, [Parameter(Mandatory)][int[]]$HostId, [Parameter(Mandatory)][string]$Actor)
    if ($PSCmdlet.ShouldProcess("group $GroupId", "Add hosts: $($HostId -join ', ')")) {
        Invoke-WSUSResearchRequest POST "/api/v1/groups/$GroupId/members" @{ host_ids = $HostId; actor = $Actor }
    }
}

function Remove-WSUSResearchGroupMember {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][int]$GroupId, [Parameter(Mandatory)][int]$HostId)
    if ($PSCmdlet.ShouldProcess("host $HostId in group $GroupId", 'Remove group membership')) {
        Invoke-WSUSResearchRequest DELETE "/api/v1/groups/$GroupId/members/$HostId"
    }
}

function Test-WSUSResearchApproval {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$UpdateId,
        [Parameter(Mandatory)][int[]]$GroupId,
        [ValidateSet('approved', 'declined', 'not-approved')][string]$State = 'approved',
        [string]$Actor,
        [string]$Source = 'powershell-module',
        [string]$Justification,
        [Nullable[datetime]]$DeadlineAt,
        [Nullable[datetime]]$ExpiresAt,
        [string]$MaintenanceWindow,
        [ValidateSet('respect_client_policy', 'allow_restart', 'suppress_restart')]
        [string]$RebootPolicy,
        [switch]$Emergency,
        [switch]$RequiresSecondApproval,
        [string]$TemplateName
    )
    if (-not $Actor) { $Actor = Get-WSUSResearchActor }
    $body = @{
        update_ids = $UpdateId
        group_ids = $GroupId
        state = $State
        actor = $Actor
        source = $Source
        justification = $Justification
        deadline_at = if ($null -ne $DeadlineAt) { $DeadlineAt.Value.ToUniversalTime().ToString('o') } else { $null }
        expires_at = if ($null -ne $ExpiresAt) { $ExpiresAt.Value.ToUniversalTime().ToString('o') } else { $null }
        maintenance_window = $MaintenanceWindow
        template_name = $TemplateName
    }
    if ($PSBoundParameters.ContainsKey('RebootPolicy')) { $body.reboot_policy = $RebootPolicy }
    if ($PSBoundParameters.ContainsKey('Emergency')) { $body.emergency = [bool]$Emergency }
    if ($PSBoundParameters.ContainsKey('RequiresSecondApproval')) { $body.requires_second_approval = [bool]$RequiresSecondApproval }
    Invoke-WSUSResearchRequest POST '/api/v1/approvals/dry-run' $body
}

function Set-WSUSResearchApproval {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string[]]$UpdateId,
        [Parameter(Mandatory)][int[]]$GroupId,
        [ValidateSet('approved', 'declined', 'not-approved')][string]$State = 'approved',
        [string]$Actor,
        [string]$Source = 'powershell-module',
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Justification,
        [Nullable[datetime]]$DeadlineAt,
        [Nullable[datetime]]$ExpiresAt,
        [string]$MaintenanceWindow,
        [ValidateSet('respect_client_policy', 'allow_restart', 'suppress_restart')]
        [string]$RebootPolicy,
        [switch]$Emergency,
        [switch]$RequiresSecondApproval,
        [string]$TemplateName
    )
    if (-not $Actor) { $Actor = Get-WSUSResearchActor }
    $policy = @{
        Justification = $Justification
        DeadlineAt = $DeadlineAt
        ExpiresAt = $ExpiresAt
        MaintenanceWindow = $MaintenanceWindow
        TemplateName = $TemplateName
    }
    if ($PSBoundParameters.ContainsKey('RebootPolicy')) { $policy.RebootPolicy = $RebootPolicy }
    if ($PSBoundParameters.ContainsKey('Emergency')) { $policy.Emergency = $Emergency }
    if ($PSBoundParameters.ContainsKey('RequiresSecondApproval')) { $policy.RequiresSecondApproval = $RequiresSecondApproval }
    $impact = Test-WSUSResearchApproval -UpdateId $UpdateId -GroupId $GroupId -State $State -Actor $Actor -Source $Source @policy
    if (@($impact.blocked_reasons).Count -gt 0) { throw "Approval is blocked: $($impact.blocked_reasons -join '; ')" }
    $target = "$($impact.affected_update_count) update(s), $($impact.affected_group_count) group(s), $($impact.affected_host_count) host(s)"
    if ($PSCmdlet.ShouldProcess($target, "Set approval state to $State")) {
        $body = @{
            update_ids = $UpdateId
            group_ids = $GroupId
            state = $State
            actor = $Actor
            source = $Source
            justification = $Justification
            deadline_at = if ($null -ne $DeadlineAt) { $DeadlineAt.Value.ToUniversalTime().ToString('o') } else { $null }
            expires_at = if ($null -ne $ExpiresAt) { $ExpiresAt.Value.ToUniversalTime().ToString('o') } else { $null }
            maintenance_window = $MaintenanceWindow
            template_name = $TemplateName
        }
        if ($PSBoundParameters.ContainsKey('RebootPolicy')) { $body.reboot_policy = $RebootPolicy }
        if ($PSBoundParameters.ContainsKey('Emergency')) { $body.emergency = [bool]$Emergency }
        if ($PSBoundParameters.ContainsKey('RequiresSecondApproval')) { $body.requires_second_approval = [bool]$RequiresSecondApproval }
        Invoke-WSUSResearchRequest POST '/api/v1/approvals' $body
    }
}

function Approve-WSUSResearchSecondApproval {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$Id,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Justification
    )
    if ($PSCmdlet.ShouldProcess("approval $Id", 'Record independent second approval')) {
        Invoke-WSUSResearchRequest POST "/api/v1/approvals/$Id/second-approval" @{
            justification = $Justification
        }
    }
}

function Test-WSUSResearchApprovalPromotion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$SourceGroupId,
        [Parameter(Mandatory)][int[]]$TargetGroupId,
        [Parameter(Mandatory)][string[]]$UpdateId,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Justification,
        [switch]$OverrideConflicts
    )
    Invoke-WSUSResearchRequest POST '/api/v1/approvals/promotions/dry-run' @{
        source_group_id = $SourceGroupId
        target_group_ids = $TargetGroupId
        update_ids = $UpdateId
        justification = $Justification
        override_conflicts = [bool]$OverrideConflicts
    }
}

function Start-WSUSResearchApprovalPromotion {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$SourceGroupId,
        [Parameter(Mandatory)][int[]]$TargetGroupId,
        [Parameter(Mandatory)][string[]]$UpdateId,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Justification,
        [switch]$OverrideConflicts
    )
    $preview = Test-WSUSResearchApprovalPromotion -SourceGroupId $SourceGroupId -TargetGroupId $TargetGroupId -UpdateId $UpdateId -Justification $Justification -OverrideConflicts:$OverrideConflicts
    if (@($preview.blocked_reasons).Count -gt 0) {
        throw "Approval promotion is blocked: $($preview.blocked_reasons -join '; ')"
    }
    $target = "$($preview.affected_update_count) update(s), $($preview.affected_group_count) target group(s), $($preview.affected_host_count) host(s)"
    if ($PSCmdlet.ShouldProcess($target, "Promote approvals from group $SourceGroupId")) {
        Invoke-WSUSResearchRequest POST '/api/v1/approvals/promotions' @{
            source_group_id = $SourceGroupId
            target_group_ids = $TargetGroupId
            update_ids = $UpdateId
            justification = $Justification
            override_conflicts = [bool]$OverrideConflicts
        }
    }
}

function Test-WSUSResearchApprovalUndo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$Id,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Justification
    )
    Invoke-WSUSResearchRequest POST '/api/v1/approvals/undo/dry-run' @{
        approval_id = $Id
        justification = $Justification
    }
}

function Undo-WSUSResearchApproval {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$Id,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Justification
    )
    $preview = Test-WSUSResearchApprovalUndo -Id $Id -Justification $Justification
    if (@($preview.blocked_reasons).Count -gt 0) {
        throw "Approval undo is blocked: $($preview.blocked_reasons -join '; ')"
    }
    $target = "approval $Id to state $($preview.after.state) at history $($preview.history_id)"
    if ($PSCmdlet.ShouldProcess($target, 'Undo latest approval decision')) {
        Invoke-WSUSResearchRequest POST '/api/v1/approvals/undo' @{
            approval_id = $Id
            justification = $Justification
            expected_history_id = $preview.history_id
        }
    }
}

function New-WSUSResearchApprovalTemplate {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Name,
        [string]$Description = '',
        [ValidateRange(0, 3650)][int]$DeadlineOffsetDays,
        [ValidateRange(1, 3650)][int]$ExpiryOffsetDays,
        [string]$MaintenanceWindow,
        [ValidateSet('respect_client_policy', 'allow_restart', 'suppress_restart')]
        [string]$RebootPolicy = 'respect_client_policy',
        [switch]$Emergency,
        [switch]$RequiresSecondApproval
    )
    $body = @{
        name = $Name
        description = $Description
        reboot_policy = $RebootPolicy
        emergency = [bool]$Emergency
        requires_second_approval = [bool]$RequiresSecondApproval
    }
    if ($PSBoundParameters.ContainsKey('DeadlineOffsetDays')) { $body.deadline_offset_days = $DeadlineOffsetDays }
    if ($PSBoundParameters.ContainsKey('ExpiryOffsetDays')) { $body.expiry_offset_days = $ExpiryOffsetDays }
    if ($PSBoundParameters.ContainsKey('MaintenanceWindow')) { $body.maintenance_window = $MaintenanceWindow }
    if ($PSCmdlet.ShouldProcess($Name, 'Create WSUS Research approval template')) {
        Invoke-WSUSResearchRequest POST '/api/v1/approval-templates' $body
    }
}

function Set-WSUSResearchApprovalTemplate {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$Id,
        [ValidateNotNullOrEmpty()][string]$Name,
        [string]$Description,
        [Nullable[int]]$DeadlineOffsetDays,
        [Nullable[int]]$ExpiryOffsetDays,
        [string]$MaintenanceWindow,
        [ValidateSet('respect_client_policy', 'allow_restart', 'suppress_restart')]
        [string]$RebootPolicy,
        [Nullable[bool]]$Emergency,
        [Nullable[bool]]$RequiresSecondApproval
    )
    $body = @{}
    $mapping = @{
        Name = 'name'
        Description = 'description'
        DeadlineOffsetDays = 'deadline_offset_days'
        ExpiryOffsetDays = 'expiry_offset_days'
        MaintenanceWindow = 'maintenance_window'
        RebootPolicy = 'reboot_policy'
        Emergency = 'emergency'
        RequiresSecondApproval = 'requires_second_approval'
    }
    foreach ($key in $mapping.Keys) {
        if ($PSBoundParameters.ContainsKey($key)) { $body[$mapping[$key]] = $PSBoundParameters[$key] }
    }
    if ($body.Count -eq 0) { throw 'At least one approval template field must be supplied.' }
    if ($PSCmdlet.ShouldProcess("approval template $Id", 'Update approval template')) {
        Invoke-WSUSResearchRequest PUT "/api/v1/approval-templates/$Id" $body
    }
}

function Remove-WSUSResearchApprovalTemplate {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$Id)
    if ($PSCmdlet.ShouldProcess("approval template $Id", 'Delete approval template')) {
        Invoke-WSUSResearchRequest DELETE "/api/v1/approval-templates/$Id"
    }
}

function New-WSUSResearchSavedView {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][ValidateSet('hosts', 'groups', 'updates', 'approvals', 'compliance', 'jobs')][string]$Resource, [Parameter(Mandatory)][hashtable]$TableState, [Parameter(Mandatory)][string]$Actor, [switch]$Default)
    if ($PSCmdlet.ShouldProcess($Name, 'Create saved view')) {
        Invoke-WSUSResearchRequest POST '/api/v1/saved-views' @{ name = $Name; resource = $Resource; table_state = $TableState; actor = $Actor; is_default = [bool]$Default }
    }
}

function Set-WSUSResearchSavedView {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param([Parameter(Mandatory)][int]$Id, [string]$Name, [ValidateSet('hosts', 'groups', 'updates', 'approvals', 'compliance', 'jobs')][string]$Resource, [hashtable]$TableState, [Parameter(Mandatory)][string]$Actor, [Nullable[bool]]$Default)
    $body = @{ actor = $Actor }
    foreach ($key in @('Name', 'Resource', 'TableState', 'Default')) {
        if ($PSBoundParameters.ContainsKey($key)) {
            $apiKey = @{ Name = 'name'; Resource = 'resource'; TableState = 'table_state'; Default = 'is_default' }[$key]
            $body[$apiKey] = $PSBoundParameters[$key]
        }
    }
    if ($PSCmdlet.ShouldProcess("saved view $Id", 'Update saved view')) {
        Invoke-WSUSResearchRequest PUT "/api/v1/saved-views/$Id" $body
    }
}

function Remove-WSUSResearchSavedView {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][int]$Id)
    if ($PSCmdlet.ShouldProcess("saved view $Id", 'Delete saved view')) {
        Invoke-WSUSResearchRequest DELETE "/api/v1/saved-views/$Id"
    }
}

function Export-WSUSResearchCaptureBundle {
    [CmdletBinding(DefaultParameterSetName = 'Capture')]
    param([Parameter(Mandatory, ParameterSetName = 'Capture')][int]$CaptureId, [Parameter(Mandatory, ParameterSetName = 'Session')][int]$SessionId)
    $query = if ($PSCmdlet.ParameterSetName -eq 'Capture') { "capture_id=$CaptureId" } else { "session_id=$SessionId" }
    Invoke-WSUSResearchRequest GET "/api/v1/capture-bundles/export?$query"
}

function Compare-WSUSResearchCapture {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$LeftId, [Parameter(Mandatory)][int]$RightId)
    Invoke-WSUSResearchRequest GET "/api/v1/captures/compare?left=$LeftId&right=$RightId"
}

function Invoke-WSUSResearchStrictReplay {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Request)
    Invoke-WSUSResearchRequest POST '/api/v1/replay/strict' $Request
}

function Assert-WSUSResearchGroupPolicyCapability {
    $capability = Get-WSUSResearchCapability
    if (-not $capability.admin_api.group_policy_inventory) {
        throw 'The connected server does not advertise the Group Policy addon capability.'
    }
}

function Get-WSUSResearchGroupPolicyStatus {
    [CmdletBinding()]
    param()
    Assert-WSUSResearchGroupPolicyCapability
    Invoke-WSUSResearchRequest GET '/api/v1/group-policy/status'
}

function Get-WSUSResearchGroupPolicyObject {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'display_name', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Assert-WSUSResearchGroupPolicyCapability
    Get-WSUSResearchCollection -Path '/api/v1/group-policy/gpos' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchDirectoryComputer {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'sam_account_name', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Assert-WSUSResearchGroupPolicyCapability
    Get-WSUSResearchCollection -Path '/api/v1/group-policy/computers' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchGroupPolicyLink {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'scope_dn', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Assert-WSUSResearchGroupPolicyCapability
    Get-WSUSResearchCollection -Path '/api/v1/group-policy/links' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchGroupPolicySetting {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'registry_key', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Assert-WSUSResearchGroupPolicyCapability
    Get-WSUSResearchCollection -Path '/api/v1/group-policy/settings' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchEffectivePolicy {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'setting_key', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Assert-WSUSResearchGroupPolicyCapability
    Get-WSUSResearchCollection -Path '/api/v1/group-policy/effective-policy' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchGroupPolicyDrift {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'status', [ValidateSet('asc', 'desc')][string]$Order = 'asc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Assert-WSUSResearchGroupPolicyCapability
    Get-WSUSResearchCollection -Path '/api/v1/group-policy/drift' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Get-WSUSResearchClientPolicyObservationImport {
    [CmdletBinding()]
    param([int]$Page = 1, [int]$PageSize = 50, [string]$Search, [string]$Sort = 'created_at', [ValidateSet('asc', 'desc')][string]$Order = 'desc', [hashtable]$Filter = @{}, [switch]$All, [switch]$IncludeEnvelope)
    Assert-WSUSResearchGroupPolicyCapability
    Get-WSUSResearchCollection -Path '/api/v1/group-policy/client-observation-imports' -Page $Page -PageSize $PageSize -Search $Search -Sort $Sort -Order $Order -Filter $Filter -All:$All -IncludeEnvelope:$IncludeEnvelope
}

function Import-WSUSResearchGroupPolicyInventory {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][string]$Path)
    Assert-WSUSResearchGroupPolicyCapability
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    $payload = Get-Content -LiteralPath $resolved -Raw | ConvertFrom-Json -AsHashtable -Depth 30
    if ($PSCmdlet.ShouldProcess($resolved, 'Import Group Policy inventory evidence')) {
        Invoke-WSUSResearchRequest POST '/api/v1/group-policy/imports' $payload
    }
}

function Import-WSUSResearchClientPolicyObservation {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][string]$Path)
    Assert-WSUSResearchGroupPolicyCapability
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    $payload = Get-Content -LiteralPath $resolved -Raw | ConvertFrom-Json -AsHashtable -Depth 20
    if ($PSCmdlet.ShouldProcess($resolved, 'Import client policy observation evidence')) {
        Invoke-WSUSResearchRequest POST '/api/v1/group-policy/client-observations' $payload
    }
}

function Test-WSUSResearchGroupPolicyChange {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('create_gpo', 'set_registry_value', 'remove_registry_value', 'link_gpo', 'unlink_gpo', 'set_link_state', 'set_security_filter')][string]$Action,
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][hashtable]$Changes,
        [Parameter(Mandatory)][string]$Actor,
        [Parameter(Mandatory)][string]$Reason,
        [string]$BackupReference
    )
    Assert-WSUSResearchGroupPolicyCapability
    Invoke-WSUSResearchRequest POST '/api/v1/group-policy/changes/dry-run' @{
        action = $Action
        target = $Target
        changes = $Changes
        actor = $Actor
        reason = $Reason
        backup_reference = $BackupReference
    }
}

Export-ModuleMember -Function (Get-Command -CommandType Function -Name '*-WSUSResearch*').Name
