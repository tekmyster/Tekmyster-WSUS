[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VMName,
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$VCenterEnvPath = (Join-Path $env:USERPROFILE 'Desktop\all servers\vcenter\.env')
)

$ErrorActionPreference = 'Stop'
$vcenter = @{}
Get-Content -LiteralPath $VCenterEnvPath | ForEach-Object {
    if ($_ -match '^([^#=]+)=(.*)$') {
        $vcenter[$matches[1].Trim()] = $matches[2].Trim()
    }
}

Import-Module VMware.VimAutomation.Core
$connection = $null
try {
    Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Ignore -ParticipateInCeip:$false -Confirm:$false | Out-Null
    $connection = Connect-VIServer -Server $vcenter.host -User $vcenter.user -Password $vcenter.pass -Force
    $vm = Get-VM -Name $VMName
    $taskRef = $vm.ExtensionData.CreateScreenshot_Task()
    $task = Get-View -Id $taskRef
    do {
        Start-Sleep -Milliseconds 250
        $task.UpdateViewData('Info.State', 'Info.Result', 'Info.Error')
    } while ($task.Info.State -in @('queued', 'running'))
    if ($task.Info.State -ne 'success') {
        throw $task.Info.Error.LocalizedMessage
    }

    $datastorePath = [string]$task.Info.Result
    if ($datastorePath -notmatch '^\[(?<datastore>[^]]+)\]\s*(?<relative>.+)$') {
        throw "Unexpected screenshot path: $datastorePath"
    }
    $datacenter = ($vm | Get-Datacenter).Name
    $providerPath = 'vmstore:\{0}\{1}\{2}' -f $datacenter, $matches.datastore, ($matches.relative -replace '/', '\')
    $parent = Split-Path -Parent $OutputPath
    if ($parent) {
        New-Item -ItemType Directory -Force $parent | Out-Null
    }
    Copy-DatastoreItem -Item $providerPath -Destination $OutputPath -Force -Confirm:$false
    Get-Item -LiteralPath $OutputPath
}
finally {
    if ($connection) {
        Disconnect-VIServer -Server $connection -Force -Confirm:$false
    }
}
