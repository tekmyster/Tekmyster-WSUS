param(
    [string]$DnsName = "wsus-research.local",
    [string]$AdminDnsName = "localhost",
    [string]$IpAddress = "127.0.0.1",
    [string]$OutputDir = "certs"
)

$ErrorActionPreference = "Stop"
$out = Resolve-Path -LiteralPath "." | Select-Object -ExpandProperty Path
$certDir = if ([System.IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir
} else {
    Join-Path $out $OutputDir
}
New-Item -ItemType Directory -Force -Path $certDir | Out-Null

function New-DevelopmentCertificate {
    param(
        [string]$CommonName,
        [string]$Prefix
    )

    $keyPath = Join-Path $certDir "$Prefix.key"
    $certPath = Join-Path $certDir "$Prefix.crt"
    $configPath = Join-Path $certDir "$Prefix.openssl.cnf"

    @"
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
CN = $CommonName

[v3_req]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = $CommonName
DNS.2 = localhost
IP.1 = $IpAddress
"@ | Set-Content -LiteralPath $configPath -Encoding ascii

    openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout $keyPath -out $certPath -config $configPath
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSSL failed while generating $Prefix certificate"
    }

    return @($certPath, $keyPath)
}

$wsusPaths = New-DevelopmentCertificate -CommonName $DnsName -Prefix "wsus"
$adminPaths = New-DevelopmentCertificate -CommonName $AdminDnsName -Prefix "admin"

Write-Output "Created:"
Write-Output "  WSUS cert : $($wsusPaths[0])"
Write-Output "  WSUS key  : $($wsusPaths[1])"
Write-Output "  admin cert: $($adminPaths[0])"
Write-Output "  admin key : $($adminPaths[1])"
Write-Output ""
Write-Output "The generated filenames match the defaults in docker-compose.yml."
