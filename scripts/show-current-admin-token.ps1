$ErrorActionPreference = "Stop"

$statePath = "work\current-server.json"
if (-not (Test-Path -LiteralPath $statePath)) {
    throw "Current server state not found: $statePath"
}

$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
if (-not $state.AdminTokenProtected) {
    throw "Current server state does not contain AdminTokenProtected."
}

$secure = ConvertTo-SecureString -String $state.AdminTokenProtected
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
}
