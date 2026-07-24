@{
    RootModule = 'WSUSResearch.psm1'
    ModuleVersion = '0.15.0'
    GUID = '14992ebd-2819-4f6e-97c8-e37f52bb33c2'
    Author = 'WSUS Research Project'
    CompanyName = 'Tekmyster'
    Copyright = '(c) 2026. All rights reserved.'
    Description = 'Secure PowerShell management client for the WSUS Research administrative API.'
    PowerShellVersion = '7.2'
    CompatiblePSEditions = @('Core')
    FunctionsToExport = @(
        'Connect-WSUSResearchServer',
        'Disconnect-WSUSResearchServer',
        'Get-WSUSResearchHealth',
        'Get-WSUSResearchCurrentUser',
        'Get-WSUSResearchApiToken',
        'New-WSUSResearchApiToken',
        'Revoke-WSUSResearchApiToken',
        'Get-WSUSResearchCapability',
        'Get-WSUSResearchProtocolStatus',
        'Get-WSUSResearchSynchronizationStatus',
        'Start-WSUSResearchSynchronization',
        'Stop-WSUSResearchSynchronization',
        'Get-WSUSResearchContentStatus',
        'Start-WSUSResearchContentDownload',
        'Get-WSUSResearchPlugin',
        'Get-WSUSResearchHost',
        'Get-WSUSResearchGroup',
        'Get-WSUSResearchUpdate',
        'Get-WSUSResearchApproval',
        'Get-WSUSResearchApprovalTemplate',
        'Get-WSUSResearchCompliance',
        'Get-WSUSResearchComplianceException',
        'New-WSUSResearchComplianceException',
        'Revoke-WSUSResearchComplianceException',
        'Get-WSUSResearchReportExport',
        'New-WSUSResearchReportExport',
        'Get-WSUSResearchReportSchedule',
        'New-WSUSResearchReportSchedule',
        'Set-WSUSResearchReportSchedule',
        'Start-WSUSResearchReportSchedule',
        'Remove-WSUSResearchReportSchedule',
        'Get-WSUSResearchRemediation',
        'Start-WSUSResearchRemediationDiscovery',
        'Set-WSUSResearchRemediation',
        'Get-WSUSResearchSavedView',
        'Get-WSUSResearchJob',
        'Wait-WSUSResearchJob',
        'Get-WSUSResearchCapture',
        'Get-WSUSResearchExperiment',
        'Get-WSUSResearchEvidence',
        'New-WSUSResearchGroup',
        'Add-WSUSResearchGroupMember',
        'Remove-WSUSResearchGroupMember',
        'Test-WSUSResearchApproval',
        'Set-WSUSResearchApproval',
        'Approve-WSUSResearchSecondApproval',
        'Test-WSUSResearchApprovalPromotion',
        'Start-WSUSResearchApprovalPromotion',
        'Test-WSUSResearchApprovalUndo',
        'Undo-WSUSResearchApproval',
        'New-WSUSResearchApprovalTemplate',
        'Set-WSUSResearchApprovalTemplate',
        'Remove-WSUSResearchApprovalTemplate',
        'New-WSUSResearchSavedView',
        'Set-WSUSResearchSavedView',
        'Remove-WSUSResearchSavedView',
        'Export-WSUSResearchCaptureBundle',
        'Compare-WSUSResearchCapture',
        'Invoke-WSUSResearchStrictReplay',
        'Get-WSUSResearchGroupPolicyStatus',
        'Get-WSUSResearchGroupPolicyObject',
        'Get-WSUSResearchDirectoryComputer',
        'Get-WSUSResearchGroupPolicyLink',
        'Get-WSUSResearchGroupPolicySetting',
        'Get-WSUSResearchEffectivePolicy',
        'Get-WSUSResearchGroupPolicyDrift',
        'Get-WSUSResearchClientPolicyObservationImport',
        'Import-WSUSResearchGroupPolicyInventory',
        'Import-WSUSResearchClientPolicyObservation',
        'Test-WSUSResearchGroupPolicyChange'
    )
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    PrivateData = @{
        PSData = @{
            Tags = @('WSUS', 'WindowsUpdate', 'Administration', 'Research')
            ProjectUri = 'https://localhost/wsus-research'
            Prerelease = 'production-test'
        }
    }
}
