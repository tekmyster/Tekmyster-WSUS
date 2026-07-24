param(
    [Parameter(Mandatory)]
    [string]$Path,
    [ValidateSet("GET", "POST")]
    [string]$Method = "GET",
    [string]$Body
)

$ErrorActionPreference = "Stop"
$statePath = "work\current-server.json"
if (-not (Test-Path -LiteralPath $statePath)) {
    throw "No listener state exists at $statePath"
}
$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$secureToken = ConvertTo-SecureString -String $state.AdminTokenProtected
$credential = [PSCredential]::new("admin", $secureToken)
$token = $credential.GetNetworkCredential().Password
$headers = @{ Authorization = "Bearer $token" }
$uri = $state.AdminUrl.TrimEnd('/') + '/' + $Path.TrimStart('/')
$params = @{
    Uri = $uri
    Method = $Method
    Headers = $headers
}
if ($Method -eq "POST") {
    $params.ContentType = "application/json"
    $params.Body = if ($null -eq $Body) { "{}" } else { $Body }
}
Invoke-RestMethod @params
