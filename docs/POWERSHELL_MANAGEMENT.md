# PowerShell Management Addon

`powershell/WSUSResearch` is a versioned PowerShell 7.2+ module over the authenticated administrative API. Version 0.15.0 is the current production-test candidate. It never invokes the WSUS-facing protocol handlers directly.

## Security Model

- Non-loopback API connections require HTTPS.
- The bearer token is accepted as `SecureString`, retained only in module memory, converted only for the request header, and never returned.
- Connection validates `/auth/me`, binds the session to the named authenticated principal, and uses that subject for mutation payload compatibility; the server remains authoritative and ignores actor spoofing.
- Scoped automation token creation returns the one-time credential as `SecureString`; list and revoke commands never expose token hashes or plaintext.
- TLS verification is enabled by default. `-SkipCertificateCheck` is an explicit development-only switch.
- An explicitly supplied `-Proxy` URI is passed to the PowerShell HTTP client; no proxy credential is persisted by the module.
- Mutating commands implement `SupportsShouldProcess`; approval commits always perform the server dry-run first and refuse blocked plans.
- Group Policy commands first verify that the server advertises the addon capability. Group Policy writes are not exposed while the provider is read-only.

## Example

```powershell
Import-Module .\powershell\WSUSResearch\WSUSResearch.psd1
$token = Read-Host -AsSecureString 'Admin bearer token'
Connect-WSUSResearchServer -Uri http://127.0.0.1:8081 -Token $token
Get-WSUSResearchHost -All -PageSize 100
Stop-WSUSResearchSynchronization -JobId $syncJobId -Reason 'Maintenance window ended'
Test-WSUSResearchApproval -UpdateId $updateId -GroupId 1
New-WSUSResearchApprovalTemplate -Name 'Standard staged rollout' -DeadlineOffsetDays 7 -ExpiryOffsetDays 30 -RequiresSecondApproval
Set-WSUSResearchApproval -UpdateId $updateId -GroupId 1 -Justification 'CHG001234' -RequiresSecondApproval
Start-WSUSResearchApprovalPromotion -SourceGroupId 1 -TargetGroupId 2 -UpdateId $updateId -Justification 'CHG001235'
Undo-WSUSResearchApproval -Id $approvalId -Justification 'CHG001236'
Wait-WSUSResearchJob -Id $jobId -TimeoutSeconds 600
Get-WSUSResearchCompliance -Trend -ScopeType group -ScopeId 1
New-WSUSResearchReportSchedule -Name 'Daily evidence' -Format json,pdf -IntervalMinutes 1440
Start-WSUSResearchRemediationDiscovery -StaleAfterDays 30 -Confirm:$false
Disconnect-WSUSResearchServer
```

`Wait-WSUSResearchJob` polls the persisted job resource with bounded intervals and returns its terminal record for `completed`, `failed`, `cancelled`, or `blocked`. No cancellation command is exported because the current backend does not advertise a cancellable worker operation.

Version 0.15.0 also exposes named-principal inspection, scoped API-token lifecycle, manual synchronization and cancellation, content status/download jobs, advanced approval policy/templates, conflict-aware ring promotion, guarded undo, independent second approval, compliance trends, report exports/schedules, remediation discovery/transitions, and expiring compliance exceptions. Pester 6.0 passes 35 command/security contracts. The deterministic package is `dist/WSUSResearch-0.15.0.zip` with SHA-256 `cbc2b5313968e67a5ff99ce51a667991a0bb227ca9dea05df3f669c04b75eb87`.

Run `make test-powershell` for Pester contracts. Build the deterministic local package with `scripts/build-powershell-module.ps1`; publication requires explicit authorization.
