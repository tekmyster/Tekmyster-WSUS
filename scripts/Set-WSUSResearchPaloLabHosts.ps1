[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [hashtable]$Hosts,

    [string]$EnvironmentPath = (Join-Path $env:USERPROFILE 'Desktop\all servers\PaloAlto\.env'),

    [string]$AddressGroup = 'WSUS-RESEARCH-LAB-HOSTS',

    [string]$EvidenceRoot = 'work\palo',

    [ValidateRange(30, 1800)]
    [int]$JobTimeoutSeconds = 600
)

$ErrorActionPreference = 'Stop'

function Read-EnvironmentFile {
    param([Parameter(Mandatory)][string]$Path)

    $values = @{}
    Get-Content -LiteralPath $Path | ForEach-Object {
        if ($_ -match '^\s*([^#:=]+?)\s*[:=]\s*(.*?)\s*$') {
            $values[$matches[1].Trim()] = $matches[2].Trim().Trim('"').Trim("'")
        }
    }
    $values
}

function Invoke-PanApi {
    param(
        [Parameter(Mandatory)][hashtable]$Parameters,
        [Parameter(Mandatory)][string]$OutputPath
    )

    $form = @{} + $Parameters
    $form.key = $script:ApiKey
    $response = Invoke-WebRequest -Uri $script:ApiUri -Method Post -Body $form -SkipCertificateCheck
    [IO.File]::WriteAllText($OutputPath, $response.Content, [Text.UTF8Encoding]::new($false))
    [xml]$document = $response.Content
    if ($document.response.status -ne 'success') {
        throw "PAN-OS API request failed: $($document.response.msg.InnerText)"
    }
    $document
}

function Wait-PanJob {
    param(
        [Parameter(Mandatory)][string]$JobId,
        [Parameter(Mandatory)][string]$OutputPath
    )

    $deadline = (Get-Date).AddSeconds($JobTimeoutSeconds)
    do {
        Start-Sleep -Seconds 2
        $document = Invoke-PanApi -Parameters @{
            type = 'op'
            cmd = "<show><jobs><id>$JobId</id></jobs></show>"
        } -OutputPath $OutputPath
        $job = $document.response.result.job
        if ($job.status -eq 'FIN') {
            if ($job.result -ne 'OK') {
                throw "PAN-OS job $JobId finished with result '$($job.result)': $($job.details.InnerText)"
            }
            return $job
        }
        if ((Get-Date) -ge $deadline) {
            throw "PAN-OS job $JobId did not finish within $JobTimeoutSeconds seconds."
        }
    } while ($true)
}

$environment = Read-EnvironmentFile -Path $EnvironmentPath
foreach ($required in @('host', 'api_key')) {
    if (-not $environment[$required]) {
        throw "Missing '$required' in $EnvironmentPath"
    }
}

$script:ApiUri = "https://$($environment.host)/api/"
$script:ApiKey = $environment.api_key
$devicePath = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']"
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evidenceDirectory = Join-Path $EvidenceRoot "wsus-research-lab-hosts-$stamp"
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null

Invoke-PanApi -Parameters @{
    type = 'config'
    action = 'get'
    xpath = "$devicePath/address-group/entry[@name='$AddressGroup']"
} -OutputPath (Join-Path $evidenceDirectory '01-address-group-before.xml') | Out-Null

if (-not $PSCmdlet.ShouldProcess(
    "$($environment.host):$AddressGroup",
    "Add $($Hosts.Count) source-scoped WSUS lab hosts, validate, and commit"
)) {
    return
}

$objectNames = @()
foreach ($entry in $Hosts.GetEnumerator() | Sort-Object Name) {
    if ($entry.Value -notmatch '^10\.81\.60\.(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$') {
        throw "Host '$($entry.Name)' has an address outside the lab subnet: $($entry.Value)"
    }
    $objectName = "$($entry.Name)-$($entry.Value)"
    $objectNames += $objectName
    $escapedDescription = [Security.SecurityElement]::Escape(
        'Disposable Windows compatibility client for the WSUS research lab.'
    )
    Invoke-PanApi -Parameters @{
        type = 'config'
        action = 'set'
        xpath = "$devicePath/address/entry[@name='$objectName']"
        element = "<ip-netmask>$($entry.Value)</ip-netmask><description>$escapedDescription</description>"
    } -OutputPath (Join-Path $evidenceDirectory "02-address-$($entry.Name).xml") | Out-Null
}

$members = ($objectNames | ForEach-Object {
    '<member>' + [Security.SecurityElement]::Escape($_) + '</member>'
}) -join ''
Invoke-PanApi -Parameters @{
    type = 'config'
    action = 'set'
    xpath = "$devicePath/address-group/entry[@name='$AddressGroup']/static"
    element = $members
} -OutputPath (Join-Path $evidenceDirectory '03-address-group-set.xml') | Out-Null

$validation = Invoke-PanApi -Parameters @{
    type = 'op'
    cmd = '<validate><full></full></validate>'
} -OutputPath (Join-Path $evidenceDirectory '04-validation-submit.xml')
$validationJobId = [string]$validation.response.result.job
Wait-PanJob -JobId $validationJobId -OutputPath (
    Join-Path $evidenceDirectory '05-validation-job.xml'
) | Out-Null

$commit = Invoke-PanApi -Parameters @{
    type = 'commit'
    cmd = '<commit><description>Extend source-scoped WSUS compatibility lab egress hosts</description></commit>'
} -OutputPath (Join-Path $evidenceDirectory '06-commit-submit.xml')
$commitJobId = [string]$commit.response.result.job
Wait-PanJob -JobId $commitJobId -OutputPath (
    Join-Path $evidenceDirectory '07-commit-job.xml'
) | Out-Null

Invoke-PanApi -Parameters @{
    type = 'config'
    action = 'get'
    xpath = "$devicePath/address-group/entry[@name='$AddressGroup']"
} -OutputPath (Join-Path $evidenceDirectory '08-address-group-after.xml') | Out-Null

$changes = Invoke-PanApi -Parameters @{
    type = 'op'
    cmd = '<show><config><list><changes></changes></list></config></show>'
} -OutputPath (Join-Path $evidenceDirectory '09-candidate-changes-after.xml')
$candidateChanges = [string]$changes.response.result.InnerText
if ($candidateChanges.Trim()) {
    throw 'PAN-OS candidate configuration is not clean after commit.'
}

[pscustomobject]@{
    firewall = $environment.host
    address_group = $AddressGroup
    members_added = $objectNames
    validation_job = $validationJobId
    commit_job = $commitJobId
    evidence_directory = (Resolve-Path $evidenceDirectory).Path
}
