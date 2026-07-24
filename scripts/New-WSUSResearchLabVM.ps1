[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$OsIsoPath,
    [Parameter(Mandatory)][string]$AnswerIsoPath,
    [string]$VCenterEnvPath = (Join-Path $env:USERPROFILE 'Desktop\all servers\vcenter\.env'),
    [string]$VMHost = '192.0.2.100',
    [string]$Datastore = '400GB SSDs',
    [string]$Portgroup = 'Data Vlan 060',
    [string]$GuestId = 'windows2019srvNext_64Guest',
    [ValidateRange(2, 64)][int]$Cpu = 4,
    [ValidateRange(4, 512)][int]$MemoryGB = 8,
    [ValidateRange(60, 2048)][int]$DiskGB = 120,
    [switch]$Start
)

$ErrorActionPreference = 'Stop'

function Read-KeyValueFile {
    param([Parameter(Mandatory)][string]$Path)

    $values = @{}
    Get-Content -LiteralPath $Path | ForEach-Object {
        if ($_ -match '^([^#=]+)=(.*)$') {
            $values[$matches[1].Trim()] = $matches[2].Trim()
        }
    }
    foreach ($required in @('host', 'user', 'pass')) {
        if (-not $values.ContainsKey($required)) {
            throw "Missing '$required' in $Path"
        }
    }
    $values
}

Import-Module VMware.VimAutomation.Core
$connection = $null
try {
    $vcenter = Read-KeyValueFile -Path $VCenterEnvPath
    Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Ignore -ParticipateInCeip:$false -Confirm:$false | Out-Null
    $connection = Connect-VIServer -Server $vcenter.host -User $vcenter.user -Password $vcenter.pass -Force

    if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
        throw "VM '$Name' already exists."
    }
    if (-not $PSCmdlet.ShouldProcess($Name, 'Create isolated Windows compatibility VM')) {
        return
    }

    $vmHostObject = Get-VMHost -Name $VMHost
    $datastoreObject = Get-Datastore -Name $Datastore
    $portgroupObject = Get-VDPortgroup -Name $Portgroup
    $vm = New-VM -Name $Name -VMHost $vmHostObject -Datastore $datastoreObject `
        -DiskGB $DiskGB -DiskStorageFormat Thin -MemoryGB $MemoryGB -NumCpu $Cpu `
        -GuestId $GuestId -Portgroup $portgroupObject -Confirm:$false

    $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
    $spec.Firmware = 'efi'
    $taskRef = $vm.ExtensionData.ReconfigVM_Task($spec)
    Get-Task -Id ("Task-$($taskRef.Value)") | Wait-Task | Out-Null

    New-CDDrive -VM $vm -IsoPath $OsIsoPath -StartConnected:$true -Confirm:$false | Out-Null
    New-CDDrive -VM $vm -IsoPath $AnswerIsoPath -StartConnected:$true -Confirm:$false | Out-Null

    $bootSpec = New-Object VMware.Vim.VirtualMachineConfigSpec
    $bootOptions = New-Object VMware.Vim.VirtualMachineBootOptions
    $bootOptions.BootRetryEnabled = $true
    $bootOptions.BootRetryDelay = 5000
    $bootOptions.BootOrder = @(New-Object VMware.Vim.VirtualMachineBootOptionsBootableCdromDevice)
    $bootSpec.BootOptions = $bootOptions
    $taskRef = $vm.ExtensionData.ReconfigVM_Task($bootSpec)
    Get-Task -Id ("Task-$($taskRef.Value)") | Wait-Task | Out-Null
    if ($Start) {
        Start-VM -VM $vm -Confirm:$false | Out-Null
        Start-Sleep -Seconds 3
        foreach ($attempt in 1..200) {
            $event = New-Object VMware.Vim.UsbScanCodeSpecKeyEvent
            $hidCode = if ($attempt % 2) { 0x04 } else { 0x2c }
            $event.UsbHidCode = ([int64]$hidCode -shl 16) -bor 7
            $keySpec = New-Object VMware.Vim.UsbScanCodeSpec
            $keySpec.KeyEvents = @($event)
            [void]$vm.ExtensionData.PutUsbScanCodes($keySpec)
            Start-Sleep -Milliseconds 200
        }
        $enterEvent = New-Object VMware.Vim.UsbScanCodeSpecKeyEvent
        $enterEvent.UsbHidCode = ([int64]0x28 -shl 16) -bor 7
        $enterSpec = New-Object VMware.Vim.UsbScanCodeSpec
        $enterSpec.KeyEvents = @($enterEvent)
        [void]$vm.ExtensionData.PutUsbScanCodes($enterSpec)
    }

    $vm = Get-VM -Name $Name
    [pscustomobject]@{
        name = $vm.Name
        power_state = $vm.PowerState.ToString()
        firmware = $vm.ExtensionData.Config.Firmware
        cpu = $vm.NumCpu
        memory_gb = $vm.MemoryGB
        disk_gb = ($vm | Get-HardDisk | Measure-Object CapacityGB -Sum).Sum
        vm_host = $vm.VMHost.Name
        datastore = ($vm | Get-Datastore).Name
        portgroup = ($vm | Get-NetworkAdapter).NetworkName
        optical_drives = @($vm | Get-CDDrive).Count
    }
}
finally {
    if ($connection) {
        Disconnect-VIServer -Server $connection -Force -Confirm:$false
    }
}
