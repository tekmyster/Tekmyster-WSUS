[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('2016', '2022', '2025', '10-ltsc-2021', '11-25h2')][string]$Version,
    [Parameter(Mandatory)][string]$ComputerName,
    [Parameter(Mandatory)][string]$IPAddress,
    [ValidateSet('Auto', 'Server', 'Client')][string]$EditionKind = 'Auto',
    [ValidateRange(0, 100)][int]$ImageIndex = 0,
    [string]$PrefixLength = '24',
    [string]$Gateway = '192.0.2.1',
    [string[]]$DnsServer = @('192.168.1.10', '192.168.1.11'),
    [string[]]$ManagementAddress = @('192.0.2.10'),
    [string]$OutputDirectory = 'work\windows-lab'
)

$ErrorActionPreference = 'Stop'
$isClient = if ($EditionKind -eq 'Auto') { $Version -like '10-*' -or $Version -like '11-*' } else { $EditionKind -eq 'Client' }
$resolvedEditionKind = if ($isClient) { 'Client' } else { 'Server' }
$resolvedImageIndex = if ($ImageIndex) { $ImageIndex } elseif ($isClient) { 1 } else { 4 }
$administratorName = if ($isClient) { 'WSUSLabAdmin' } else { 'Administrator' }
$output = Join-Path (Resolve-Path (New-Item -ItemType Directory -Force $OutputDirectory)) $ComputerName
New-Item -ItemType Directory -Force $output | Out-Null
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
$password = ([Convert]::ToBase64String($bytes) -replace '[+/=]', 'A') + '!a9Z'
$protectedPassword = ConvertTo-SecureString $password -AsPlainText -Force | ConvertFrom-SecureString

$bootstrap = @"
`$ErrorActionPreference='Continue'
`$adapter=Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
if(`$adapter){
  Get-NetIPAddress -InterfaceIndex `$adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:`$false -ErrorAction SilentlyContinue
  Get-NetRoute -InterfaceIndex `$adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:`$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceIndex `$adapter.ifIndex -IPAddress '$IPAddress' -PrefixLength $PrefixLength -DefaultGateway '$Gateway'
  Set-DnsClientServerAddress -InterfaceIndex `$adapter.ifIndex -ServerAddresses @('$($DnsServer -join "','")')
}
Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Service WinRM -StartupType Automatic
if(-not(Get-NetFirewallRule -Name WSUSResearch-WinRM -ErrorAction SilentlyContinue)){ New-NetFirewallRule -Name WSUSResearch-WinRM -DisplayName 'WSUS Research WinRM' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 5985 -RemoteAddress @('$($ManagementAddress -join "','")') | Out-Null }
`$sshCapability=Get-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
if(`$sshCapability.State -ne 'Installed'){
  `$sshJob=Start-Job { Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 -ErrorAction Stop }
  if(Wait-Job `$sshJob -Timeout 180){ try { Receive-Job `$sshJob -ErrorAction Stop | Out-Null } catch { `$_ | Out-File C:\Windows\Temp\openssh-install-error.txt } } else { Stop-Job `$sshJob; 'OpenSSH capability installation exceeded 180 seconds.' | Out-File C:\Windows\Temp\openssh-install-error.txt }
  Remove-Job `$sshJob -Force
}
if(Get-Service sshd -ErrorAction SilentlyContinue){ Set-Service sshd -StartupType Automatic; Start-Service sshd }
`$sshRule=Get-NetFirewallRule -Name OpenSSH-Server-In-TCP -ErrorAction SilentlyContinue
if(-not `$sshRule){ `$sshRule=New-NetFirewallRule -Name OpenSSH-Server-In-TCP -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 }
`$sshRule | Set-NetFirewallRule -RemoteAddress @('$($ManagementAddress -join "','")')
Set-LocalUser -Name '$administratorName' -PasswordNeverExpires `$true
New-Item -ItemType File -Force C:\Windows\Temp\wsus-lab-bootstrap-complete.txt | Out-Null
"@
$escapedPassword = [Security.SecurityElement]::Escape($password)
$accountXml = if ($isClient) {
    "<LocalAccounts><LocalAccount xmlns:wcm=`"http://schemas.microsoft.com/WMIConfig/2002/State`" wcm:action=`"add`"><Password><Value>$escapedPassword</Value><PlainText>true</PlainText></Password><Description>WSUS compatibility lab administrator</Description><DisplayName>WSUS Lab Admin</DisplayName><Group>Administrators</Group><Name>$administratorName</Name></LocalAccount></LocalAccounts>"
}
else {
    "<AdministratorPassword><Value>$escapedPassword</Value><PlainText>true</PlainText></AdministratorPassword>"
}
$labConfigXml = if ($Version -eq '11-25h2') {
    '<RunSynchronous><RunSynchronousCommand xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" wcm:action="add"><Order>1</Order><Path>reg.exe add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand><RunSynchronousCommand xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" wcm:action="add"><Order>2</Order><Path>reg.exe add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand></RunSynchronous>'
}
else {
    ''
}

$xml = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DiskConfiguration><WillShowUI>OnError</WillShowUI><Disk wcm:action="add"><DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk><CreatePartitions><CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>100</Size></CreatePartition><CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition><CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition></CreatePartitions><ModifyPartitions><ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition><ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition></ModifyPartitions></Disk></DiskConfiguration>
      <ImageInstall><OSImage><InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>$resolvedImageIndex</Value></MetaData></InstallFrom><InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo><WillShowUI>OnError</WillShowUI></OSImage></ImageInstall>
      <UserData><AcceptEula>true</AcceptEula><FullName>WSUS Research</FullName><Organization>Example Lab</Organization></UserData>
      $labConfigXml
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><ComputerName>$ComputerName</ComputerName><TimeZone>Eastern Standard Time</TimeZone></component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale></component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><OOBE><HideEULAPage>true</HideEULAPage><HideLocalAccountScreen>true</HideLocalAccountScreen><HideOEMRegistrationScreen>true</HideOEMRegistrationScreen><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><NetworkLocation>Work</NetworkLocation><ProtectYourPC>3</ProtectYourPC></OOBE><UserAccounts>$accountXml</UserAccounts><AutoLogon><Password><Value>$escapedPassword</Value><PlainText>true</PlainText></Password><Enabled>true</Enabled><LogonCount>2</LogonCount><Username>$administratorName</Username></AutoLogon><FirstLogonCommands><SynchronousCommand xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" wcm:action="add"><Order>1</Order><Description>Configure isolated WSUS research lab management</Description><CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "`$v=Get-Volume -FileSystemLabel 'WSUSLABANSWER'; &amp; (`$v.DriveLetter+':\bootstrap.ps1')"</CommandLine></SynchronousCommand></FirstLogonCommands></component>
  </settings>
</unattend>
"@

$answer = Join-Path $output 'Autounattend.xml'
$bootstrapPath = Join-Path $output 'bootstrap.ps1'
$answerIso = Join-Path $output "$ComputerName-answer.iso"
[xml]$validatedXml = $xml
$metadataValue = [string]$validatedXml.unattend.settings[0].component[1].ImageInstall.OSImage.InstallFrom.MetaData.Value
if ($metadataValue -ne [string]$resolvedImageIndex) {
    throw "Generated answer-file image index '$metadataValue' does not match '$resolvedImageIndex'."
}
$xml | Set-Content -LiteralPath $answer -Encoding UTF8
$bootstrap | Set-Content -LiteralPath $bootstrapPath -Encoding UTF8
python tools\build_answer_iso.py $answer $answerIso | Out-Null
[ordered]@{
    version = $Version
    edition_kind = $resolvedEditionKind
    image_index = $resolvedImageIndex
    windows_11_hardware_check_bypass = ($Version -eq '11-25h2')
    computer_name = $ComputerName
    ip_address = $IPAddress
    administrator = $administratorName
    password_protected = $protectedPassword
    answer_file = $answer
    bootstrap_file = $bootstrapPath
    answer_iso = $answerIso
    created_at = (Get-Date).ToString('o')
} | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $output 'state.json') -Encoding ASCII
Get-Item $answerIso | Select-Object FullName,Length,LastWriteTime
