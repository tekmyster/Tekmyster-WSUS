[CmdletBinding()]
param(
    [Parameter(Mandatory)][int]$HostId,
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$Actor = [Security.Principal.WindowsIdentity]::GetCurrent().Name
)

$settings = [ordered]@{}
$paths = @(
    @{ Registry = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Prefix = 'HKLM/SOFTWARE/Policies/Microsoft/Windows/WindowsUpdate' },
    @{ Registry = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; Prefix = 'HKLM/SOFTWARE/Policies/Microsoft/Windows/WindowsUpdate/AU' }
)
foreach ($path in $paths) {
    $item = Get-ItemProperty -LiteralPath $path.Registry -ErrorAction SilentlyContinue
    if ($item) {
        foreach ($property in $item.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
            $settings["$($path.Prefix)/$($property.Name)"] = $property.Value
        }
    }
}

$result = [ordered]@{
    host_id = $HostId
    settings = $settings
    replace_existing = $true
    source = 'controlled-client-registry'
    evidence_state = 'client-observed'
    evidence_reference = "registry:$([Environment]::MachineName):$((Get-Date).ToUniversalTime().ToString('o'))"
    actor = $Actor
}
$parent = Split-Path -Parent $OutputPath
if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Get-Item -LiteralPath $OutputPath | Select-Object FullName,Length,LastWriteTime
