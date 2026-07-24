# Windows Update Group Policy Inventory

The addon inventories Windows Update registry policy evidence; it does not configure policy. The collector reads every value under these machine-policy keys, preserves unmapped values, and assigns friendly names to the values below:

- `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`

## Supported Inventory Map

| Area | Values inventoried | Applicability notes |
|---|---|---|
| Intranet WSUS | `WUServer`, `WUStatusServer`, `UpdateServiceUrlAlternate`, `UseWUServer` | Core WSUS policy; supported throughout the controlled Windows Server 2016-2025 and Windows 10/11 matrix. |
| Client targeting | `TargetGroup`, `TargetGroupEnabled` | Requires WSUS client-side targeting. Multiple group names can be semicolon separated on supported clients. |
| Automatic Updates | `NoAutoUpdate`, `AUOptions`, `ScheduledInstallDay`, `ScheduledInstallTime`, `DetectionFrequency`, `DetectionFrequencyEnabled` | `AUOptions=7` is documented for Windows Server 2016 and later. Policy registry values override local user preferences. |
| Restart and active hours | `NoAutoRebootWithLoggedOnUsers`, `SetActiveHours`, `ActiveHoursStart`, `ActiveHoursEnd` | Some older restart policies are superseded by compliance-deadline policies on current Windows releases. |
| Public update access | `DoNotConnectToWindowsUpdateInternetLocations`, `DisableDualScan`, `SetPolicyDrivenUpdateSourceForDriverUpdates`, `SetPolicyDrivenUpdateSourceForFeatureUpdates`, `SetPolicyDrivenUpdateSourceForQualityUpdates`, `SetPolicyDrivenUpdateSourceForOtherUpdates` | `DisableDualScan` is a Windows 10 legacy policy and has no effect on Windows 11. Scan-source values are supported by Windows 10 21H2 build 19044.1288, Windows 11, and Server 2022 build 20348.371 or later. |
| Deferral and release targeting | `DeferFeatureUpdatesPeriodInDays`, `DeferQualityUpdatesPeriodInDays`, `PauseFeatureUpdatesStartTime`, `PauseQualityUpdatesStartTime`, `TargetReleaseVersion`, `TargetReleaseVersionInfo`, `ProductVersion` | Windows 10/11 policy family; values remain evidence even when not applicable to a server release. |
| Deadlines | `ConfigureDeadlineForFeatureUpdates`, `ConfigureDeadlineForQualityUpdates`, `ConfigureDeadlineGracePeriod`, `ConfigureDeadlineGracePeriodForFeatureUpdates`, `ConfigureDeadlineNoAutoReboot`, `ConfigureDeadlineNoAutoRebootForFeatureUpdates`, `ConfigureDeadlineNoAutoRebootForQualityUpdates` | Deadline policies begin with Windows 10 1903; feature-update grace behavior has additional minimum build requirements. |
| Microsoft Update and trust | `AllowMUUpdateService`, `AcceptTrustedPublisherCert`, `ExcludeWUDriversInQualityUpdate` | `AllowMUUpdateService` controls other Microsoft product updates. Non-Microsoft signatures still require local Trusted Publishers trust. |
| User controls | `SetDisableUXWUAccess`, `SetDisablePauseUXAccess` | Removes user UI actions; background behavior remains policy controlled. |

## Precedence And Evidence

The directory collector records direct links, link order, enforcement, block inheritance, security permissions, and WMI-filter identity. For requested computers it calculates an intended value and source GPO from `Get-GPInheritance` order. When a client-local `gpresult /x` artifact is supplied, its applied-GPO IDs filter that calculation and its SHA-256 is retained as RSoP evidence. Without that artifact the calculation remains explicitly labeled as inheritance-only because security filtering, WMI evaluation, loopback, replication state, and local policy can alter the applied result.

An approved endpoint-management process reads the controlled client's effective registry values and submits the bounded observation through the authenticated administrative API. The server compares intended and client-observed values and reports `match`, `mismatch`, or missing-evidence drift. Client observation is the authority for whether a value actually reached that client; an empty observation remains a hashed ledger event instead of disappearing from the evidence model.

## Sources

- Microsoft, [Manage additional Windows Update settings](https://learn.microsoft.com/windows/deployment/update/waas-wu-settings)
- Microsoft, [Update Policy CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-update)
- Microsoft, [Avoid legacy policy configurations](https://learn.microsoft.com/windows/deployment/update/avoid-legacy-policy-configurations)
- Microsoft, [Configure Group Policy settings for Automatic Updates](https://learn.microsoft.com/windows-server/administration/windows-server-update-services/deploy/4-configure-group-policy-settings-for-automatic-updates)

The Microsoft pages are versioned references and must be rechecked before extending a policy to an untested Windows build.
