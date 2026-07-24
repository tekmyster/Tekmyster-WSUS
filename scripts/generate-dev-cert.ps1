param(
    [string]$DnsName = "wsus-research.local",
    [string]$IpAddress = "127.0.0.1",
    [string]$OutputDir = "certs"
)

$ErrorActionPreference = "Stop"
$out = Resolve-Path -LiteralPath "." | Select-Object -ExpandProperty Path
$certDir = Join-Path $out $OutputDir
New-Item -ItemType Directory -Force -Path $certDir | Out-Null

$keyPath = Join-Path $certDir "wsus-research.key"
$certPath = Join-Path $certDir "wsus-research.crt"
$configPath = Join-Path $certDir "wsus-research.openssl.cnf"

@"
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
CN = $DnsName

[v3_req]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = $DnsName
IP.1 = $IpAddress
"@ | Set-Content -LiteralPath $configPath -Encoding ascii

openssl req -x509 -nodes -days 30 -newkey rsa:2048 -keyout $keyPath -out $certPath -config $configPath

Write-Output "Created:"
Write-Output "  cert: $certPath"
Write-Output "  key : $keyPath"
Write-Output ""
Write-Output "Run with:"
Write-Output "  python -m wsus_research_server --host 0.0.0.0 --port 8443 --tls-cert `"$certPath`" --tls-key `"$keyPath`""
