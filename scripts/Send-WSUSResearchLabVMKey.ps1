[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VMName,
    [Parameter(Mandatory)][ValidateSet('Up', 'Down', 'Enter', 'Space', 'Escape')][string[]]$Key,
    [string]$VCenterEnvPath = (Join-Path $env:USERPROFILE 'Desktop\all servers\vcenter\.env'),
    [ValidateRange(100, 5000)][int]$DelayMilliseconds = 350
)

$ErrorActionPreference = 'Stop'
$hidCodes = @{ Up = 0x52; Down = 0x51; Enter = 0x28; Space = 0x2c; Escape = 0x29 }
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
    foreach ($name in $Key) {
        $event = New-Object VMware.Vim.UsbScanCodeSpecKeyEvent
        $event.UsbHidCode = ([int64]$hidCodes[$name] -shl 16) -bor 7
        $spec = New-Object VMware.Vim.UsbScanCodeSpec
        $spec.KeyEvents = @($event)
        [void]$vm.ExtensionData.PutUsbScanCodes($spec)
        Start-Sleep -Milliseconds $DelayMilliseconds
    }
    [pscustomobject]@{ vm = $VMName; keys_sent = $Key; count = $Key.Count }
}
finally {
    if ($connection) {
        Disconnect-VIServer -Server $connection -Force -Confirm:$false
    }
}
