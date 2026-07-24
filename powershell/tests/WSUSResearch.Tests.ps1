BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\WSUSResearch\WSUSResearch.psd1'
    Import-Module $modulePath -Force
    $secureToken = ConvertTo-SecureString 'test-token-value' -AsPlainText -Force
}

Describe 'WSUSResearch module contract' {
    It 'has a valid manifest and exports only approved verbs' {
        $manifest = Test-ModuleManifest $modulePath
        $manifest.Version.ToString() | Should -Be '0.15.0'
        $commands = Get-Command -Module WSUSResearch
        $commands.Count | Should -BeGreaterThan 20
        @($commands | Where-Object { $_.Verb -notin (Get-Verb).Verb }).Count | Should -Be 0
    }

    It 'requires HTTPS for non-loopback administration' {
        { Connect-WSUSResearchServer -Uri 'http://192.0.2.10:8081' -Token $secureToken } |
            Should -Throw '*require HTTPS*'
    }

    It 'does not persist a plaintext token in exported module variables' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/api/v1/auth/me') {
                return [pscustomobject]@{ subject = 'user:pester'; display_name = 'Pester'; roles = @('Read-only Viewer'); scopes = @(); auth_method = 'api-token' }
            }
            [pscustomobject]@{ ok = $true }
        }
        Connect-WSUSResearchServer -Uri 'http://127.0.0.1:8081' -Token $secureToken | Out-Null
        @(Get-Variable -Scope Global | Where-Object { "$($_.Value)" -match 'test-token-value' }).Count |
            Should -Be 0
        Disconnect-WSUSResearchServer
    }
}

Describe 'WSUSResearch API behavior' {
    BeforeEach {
        Disconnect-WSUSResearchServer
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/api/v1/health') { return [pscustomobject]@{ ok = $true } }
            if ($Uri -like '*/api/v1/auth/me') {
                return [pscustomobject]@{
                    subject = 'user:pester'
                    display_name = 'Pester Operator'
                    roles = @('Approval Manager')
                    scopes = @()
                    auth_method = 'api-token'
                }
            }
            return [pscustomobject]@{ items = @(); page = 1; page_count = 1; total = 0 }
        }
        Connect-WSUSResearchServer -Uri 'http://127.0.0.1:8081' -Token $secureToken | Out-Null
    }

    It 'sends bearer authentication without returning the token' {
        Get-WSUSResearchHealth | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -ParameterFilter {
            $Uri -like '*/api/v1/health' -and $Headers.Authorization -eq 'Bearer test-token-value'
        }
    }

    It 'binds the connection to the named authenticated principal' {
        $principal = Get-WSUSResearchCurrentUser
        $principal.subject | Should -Be 'user:pester'
        $principal.roles | Should -Contain 'Approval Manager'
    }

    It 'passes an explicitly configured proxy to the HTTP client' {
        Disconnect-WSUSResearchServer
        Connect-WSUSResearchServer -Uri 'http://127.0.0.1:8081' -Token $secureToken -Proxy 'http://127.0.0.1:8888' | Out-Null
        Get-WSUSResearchHealth | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -ParameterFilter {
            $Uri -like '*/api/v1/health' -and "$Proxy" -eq 'http://127.0.0.1:8888/'
        }
    }

    It 'uses server-side pagination, search, sort, order, and filters' {
        Get-WSUSResearchHost -Page 3 -PageSize 25 -Search 'nvr' -Sort display_name -Order asc -Filter @{ scan_status = 'completed' } | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            $Uri -like '*/api/v1/hosts?*page=3*' -and
            $Uri -like '*page_size=25*' -and
            $Uri -like '*search=nvr*' -and
            $Uri -like '*sort=display_name*' -and
            $Uri -like '*order=asc*' -and
            $Uri -like '*scan_status=completed*'
        }
    }

    It 'follows every server page when All is requested' {
        $script:pageCall = 0
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/api/v1/health') { return [pscustomobject]@{ ok = $true } }
            $script:pageCall++
            [pscustomobject]@{
                items = @([pscustomobject]@{ id = $script:pageCall })
                page = $script:pageCall
                page_count = 3
                total = 3
            }
        }
        $items = @(Get-WSUSResearchGroup -All -PageSize 1)
        $items.id | Should -Be @(1, 2, 3)
    }

    It 'enumerates legacy JSON array endpoints into pipeline records' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/api/v1/health') { return [pscustomobject]@{ ok = $true } }
            return ,([object[]]@(
                [pscustomobject]@{ id = 1 },
                [pscustomobject]@{ id = 2 }
            ))
        }
        $captures = @(Get-WSUSResearchCapture -Limit 10)
        $captures.Count | Should -Be 2
        $captures.id | Should -Be @(1, 2)
    }

    It 'honors WhatIf for group creation' {
        New-WSUSResearchGroup -Name 'Test Ring' -Type deployment_ring -Actor pester -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/api/v1/groups'
        }
    }

    It 'sends exact approval dry-run input' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/health') { return [pscustomobject]@{ ok = $true } }
            [pscustomobject]@{ affected_update_count = 1; affected_group_count = 1; affected_host_count = 2; blocked_reasons = @(); warnings = @() }
        }
        Test-WSUSResearchApproval -UpdateId '11111111-2222-3333-4444-555555555555' -GroupId 7 -State approved -Actor pester | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Uri -notlike '*/api/v1/approvals/dry-run') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.update_ids[0] -eq '11111111-2222-3333-4444-555555555555' -and
            $parsed.group_ids[0] -eq 7 -and $parsed.actor -eq 'pester'
        }
    }

    It 'uses the authenticated principal when an approval actor is omitted' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            [pscustomobject]@{ affected_update_count = 1; affected_group_count = 1; affected_host_count = 1; blocked_reasons = @(); warnings = @() }
        }
        Test-WSUSResearchApproval -UpdateId '11111111-2222-3333-4444-555555555555' -GroupId 7 | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Uri -notlike '*/api/v1/approvals/dry-run') { return $false }
            ($Body | ConvertFrom-Json).actor -eq 'user:pester'
        }
    }

    It 'returns newly created automation credentials only as a SecureString' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            [pscustomobject]@{
                token_id = 'token-1'
                token = 'wsusr_plaintext-test-value'
                subject = 'user:pester'
                roles = @('Compliance Viewer')
                scopes = @()
            }
        }
        $created = New-WSUSResearchApiToken -Name compliance -Role 'Compliance Viewer' -Justification test -Confirm:$false
        $created.PSObject.Properties.Name | Should -Not -Contain 'token'
        $created.SecureToken | Should -BeOfType ([Security.SecureString])
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Uri -notlike '*/api/v1/auth/tokens') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.subject -eq 'user:pester' -and $parsed.justification -eq 'test'
        }
    }

    It 'performs an approval dry-run but not a commit under WhatIf' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/health') { return [pscustomobject]@{ ok = $true } }
            [pscustomobject]@{ affected_update_count = 1; affected_group_count = 1; affected_host_count = 1; blocked_reasons = @(); warnings = @() }
        }
        Set-WSUSResearchApproval -UpdateId '11111111-2222-3333-4444-555555555555' -GroupId 1 -Actor pester -Justification test -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter { $Uri -like '*/approvals/dry-run' }
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter { $Uri -like '*/api/v1/approvals' }
    }

    It 'blocks approval commits when the API reports blocked reasons' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/health') { return [pscustomobject]@{ ok = $true } }
            [pscustomobject]@{ affected_update_count = 0; affected_group_count = 1; affected_host_count = 0; blocked_reasons = @('update-not-found'); warnings = @() }
        }
        { Set-WSUSResearchApproval -UpdateId '11111111-2222-3333-4444-555555555555' -GroupId 1 -Actor pester -Justification test -Confirm:$false } |
            Should -Throw '*update-not-found*'
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter { $Uri -like '*/api/v1/approvals' }
    }

    It 'commits advanced approval policy after an unblocked preview' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            [pscustomobject]@{ affected_update_count = 1; affected_group_count = 1; affected_host_count = 1; blocked_reasons = @(); warnings = @() }
        }
        Set-WSUSResearchApproval -UpdateId '11111111-2222-3333-4444-555555555555' -GroupId 1 -Justification 'change-1234' -RequiresSecondApproval -RebootPolicy suppress_restart -Confirm:$false | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Uri -notlike '*/api/v1/approvals' -or $Uri -like '*/dry-run') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.actor -eq 'user:pester' -and
            $parsed.justification -eq 'change-1234' -and
            $parsed.requires_second_approval -eq $true -and
            $parsed.reboot_policy -eq 'suppress_restart'
        }
    }

    It 'allows a server approval template to supply policy defaults' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            [pscustomobject]@{ affected_update_count = 1; affected_group_count = 1; affected_host_count = 1; blocked_reasons = @(); warnings = @() }
        }
        Test-WSUSResearchApproval -UpdateId '11111111-2222-3333-4444-555555555555' -GroupId 1 -TemplateName 'Standard staged rollout' | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Uri -notlike '*/api/v1/approvals/dry-run') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.template_name -eq 'Standard staged rollout' -and
            $parsed.PSObject.Properties.Name -notcontains 'reboot_policy' -and
            $parsed.PSObject.Properties.Name -notcontains 'emergency' -and
            $parsed.PSObject.Properties.Name -notcontains 'requires_second_approval'
        }
    }

    It 'creates and updates approval templates with exact policy fields' {
        New-WSUSResearchApprovalTemplate -Name 'Pilot' -DeadlineOffsetDays 3 -ExpiryOffsetDays 14 -RequiresSecondApproval -Confirm:$false | Out-Null
        Set-WSUSResearchApprovalTemplate -Id 7 -RebootPolicy suppress_restart -Emergency:$false -Confirm:$false | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Method -ne 'POST' -or $Uri -notlike '*/api/v1/approval-templates') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.name -eq 'Pilot' -and $parsed.deadline_offset_days -eq 3 -and
            $parsed.expiry_offset_days -eq 14 -and $parsed.requires_second_approval -eq $true
        }
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Method -ne 'PUT' -or $Uri -notlike '*/api/v1/approval-templates/7') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.reboot_policy -eq 'suppress_restart' -and $parsed.emergency -eq $false
        }
    }

    It 'honors WhatIf for approval template creation and removal' {
        New-WSUSResearchApprovalTemplate -Name 'No change' -WhatIf
        Remove-WSUSResearchApprovalTemplate -Id 7 -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Uri -like '*/api/v1/approval-templates*'
        }
    }

    It 'previews and commits an unblocked approval promotion' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            [pscustomobject]@{ affected_update_count = 1; affected_group_count = 1; affected_host_count = 10; blocked_reasons = @(); warnings = @() }
        }
        Start-WSUSResearchApprovalPromotion -SourceGroupId 1 -TargetGroupId 2 -UpdateId '11111111-2222-3333-4444-555555555555' -Justification 'CHG-4001' -Confirm:$false | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/api/v1/approvals/promotions/dry-run'
        }
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Method -ne 'POST' -or $Uri -notlike '*/api/v1/approvals/promotions') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.source_group_id -eq 1 -and $parsed.target_group_ids[0] -eq 2 -and
            $parsed.justification -eq 'CHG-4001'
        }
    }

    It 'refuses a blocked approval promotion before commit' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            [pscustomobject]@{ affected_update_count = 1; affected_group_count = 1; affected_host_count = 10; blocked_reasons = @('target-approval-conflict'); warnings = @() }
        }
        { Start-WSUSResearchApprovalPromotion -SourceGroupId 1 -TargetGroupId 2 -UpdateId '11111111-2222-3333-4444-555555555555' -Justification 'CHG-4002' -Confirm:$false } |
            Should -Throw '*target-approval-conflict*'
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Uri -like '*/api/v1/approvals/promotions' -and $Uri -notlike '*/dry-run'
        }
    }

    It 'previews approval undo and commits the exact history revision' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/undo/dry-run') {
                return [pscustomobject]@{ history_id = 42; blocked_reasons = @(); after = [pscustomobject]@{ state = 'approved' } }
            }
            [pscustomobject]@{ result = [pscustomobject]@{ state = 'approved' } }
        }
        Undo-WSUSResearchApproval -Id 7 -Justification 'CHG-5004' -Confirm:$false | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Method -ne 'POST' -or $Uri -notlike '*/api/v1/approvals/undo') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.approval_id -eq 7 -and $parsed.expected_history_id -eq 42 -and
            $parsed.justification -eq 'CHG-5004'
        }
    }

    It 'refuses blocked approval undo before commit' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            [pscustomobject]@{ history_id = 42; blocked_reasons = @('approval-changed-after-preview'); after = $null }
        }
        { Undo-WSUSResearchApproval -Id 7 -Justification 'CHG-5005' -Confirm:$false } |
            Should -Throw '*approval-changed-after-preview*'
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Uri -like '*/api/v1/approvals/undo' -and $Uri -notlike '*/dry-run'
        }
    }

    It 'honors WhatIf for synchronization, content, and second approval commands' {
        Start-WSUSResearchSynchronization -WhatIf
        Stop-WSUSResearchSynchronization -JobId 7 -Reason test -WhatIf
        Start-WSUSResearchContentDownload -UpdateId '11111111-2222-3333-4444-555555555555' -AllowNetworkFetch -WhatIf
        Approve-WSUSResearchSecondApproval -Id 7 -Justification test -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Method -eq 'POST' -and (
                $Uri -like '*/synchronization/run' -or
                $Uri -like '*/synchronization/jobs/*/cancel' -or
                $Uri -like '*/content/download-jobs' -or
                $Uri -like '*/second-approval'
            )
        }
    }

    It 'sends an exact synchronization cancellation reason' {
        Stop-WSUSResearchSynchronization -JobId 7 -Reason 'maintenance window ended' -Confirm:$false | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Method -ne 'POST' -or $Uri -notlike '*/api/v1/synchronization/jobs/7/cancel') { return $false }
            ($Body | ConvertFrom-Json).reason -eq 'maintenance window ended'
        }
    }

    It 'honors WhatIf for membership removal and saved-view deletion' {
        Remove-WSUSResearchGroupMember -GroupId 1 -HostId 2 -WhatIf
        Remove-WSUSResearchSavedView -Id 3 -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter { $Method -eq 'DELETE' }
    }

    It 'emits a stable terminating error when the API request fails' {
        Mock Invoke-RestMethod -ModuleName WSUSResearch { throw [Net.Http.HttpRequestException]::new('connection refused') }
        { Get-WSUSResearchCapability } | Should -Throw '*WSUS Research API request failed*'
    }

    It 'polls jobs until the server reports a terminal state' {
        $script:jobPoll = 0
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/api/v1/health') { return [pscustomobject]@{ ok = $true } }
            if ($Uri -like '*/api/v1/auth/me') {
                return [pscustomobject]@{ subject = 'user:pester'; display_name = 'Pester'; roles = @('Global Administrator'); scopes = @(); auth_method = 'api-token' }
            }
            $script:jobPoll++
            [pscustomobject]@{
                id = 7
                type = 'bulk-approval'
                state = if ($script:jobPoll -lt 2) { 'running' } else { 'completed' }
            }
        }
        $job = Wait-WSUSResearchJob -Id 7 -PollIntervalSeconds 1 -TimeoutSeconds 5 -NoProgress
        $job.state | Should -Be 'completed'
        $script:jobPoll | Should -Be 2
    }

    It 'queries immutable compliance trends with bounded scope parameters' {
        Get-WSUSResearchCompliance -Trend -ScopeType group -ScopeId 7 -Limit 25 | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            $Uri -like '*/api/v1/compliance/trends?*scope_type=group*' -and
            $Uri -like '*scope_id=7*' -and $Uri -like '*limit=25*'
        }
    }

    It 'creates a durable report schedule with exact policy fields' {
        New-WSUSResearchReportSchedule -Name 'Daily evidence' -Format json,pdf `
            -IntervalMinutes 720 -RetentionCount 45 -Confirm:$false | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Uri -notlike '*/api/v1/reports/schedules' -or $Method -ne 'POST') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.name -eq 'Daily evidence' -and $parsed.formats.Count -eq 2 -and
            $parsed.interval_minutes -eq 720 -and $parsed.retention_count -eq 45
        }
    }

    It 'honors WhatIf for report, remediation, and compliance-exception mutations' {
        Start-WSUSResearchReportSchedule -Id 4 -WhatIf
        Remove-WSUSResearchReportSchedule -Id 4 -WhatIf
        Start-WSUSResearchRemediationDiscovery -WhatIf
        Set-WSUSResearchRemediation -Id 3 -State resolved -Reason fixed -WhatIf
        New-WSUSResearchComplianceException -ScopeType host -HostId 2 -Reason test `
            -Justification test -ExpiresAt ([datetime]::UtcNow.AddDays(1)) -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Method -in @('POST', 'PUT', 'DELETE') -and (
                $Uri -like '*/reports/schedules*' -or $Uri -like '*/remediations*' -or
                $Uri -like '*/compliance/exceptions*'
            )
        }
    }

    It 'starts bounded remediation discovery through the operational API' {
        Start-WSUSResearchRemediationDiscovery -StaleAfterDays 45 -MaxItems 250 -Confirm:$false | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            if ($Uri -notlike '*/api/v1/remediations/discover') { return $false }
            $parsed = $Body | ConvertFrom-Json
            $parsed.stale_after_days -eq 45 -and $parsed.max_items -eq 250
        }
    }
}

Describe 'WSUSResearch Group Policy addon commands' {
    BeforeEach {
        Disconnect-WSUSResearchServer
        Mock Invoke-RestMethod -ModuleName WSUSResearch {
            if ($Uri -like '*/api/v1/health') { return [pscustomobject]@{ ok = $true } }
            if ($Uri -like '*/api/v1/auth/me') {
                return [pscustomobject]@{ subject = 'user:pester'; display_name = 'Pester'; roles = @('Global Administrator'); scopes = @(); auth_method = 'api-token' }
            }
            if ($Uri -like '*/api/v1/capabilities') {
                return [pscustomobject]@{ admin_api = [pscustomobject]@{ group_policy_inventory = $true } }
            }
            if ($Uri -like '*/group-policy/changes/dry-run') {
                return [pscustomobject]@{ dry_run = $true; blocked_reasons = @('group-policy-write-provider-disabled') }
            }
            return [pscustomobject]@{ items = @(); page = 1; page_count = 1; total = 0 }
        }
        Connect-WSUSResearchServer -Uri 'http://127.0.0.1:8081' -Token $secureToken | Out-Null
    }

    It 'queries Group Policy resources with server-side collection parameters' {
        Get-WSUSResearchDirectoryComputer -Search WSUSLAB-SRV01 -Filter @{ managed_host_id = 35 } | Out-Null
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            $Uri -like '*/api/v1/group-policy/computers?*search=WSUSLAB-SRV01*' -and
            $Uri -like '*managed_host_id=35*'
        }
    }

    It 'honors WhatIf for evidence imports' {
        $inventory = Join-Path $TestDrive 'inventory.json'
        '{"schema_version":"group-policy-inventory-v1"}' | Set-Content $inventory
        Import-WSUSResearchGroupPolicyInventory -Path $inventory -WhatIf
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/group-policy/imports'
        }
    }

    It 'returns the server change-plan safety gate without committing' {
        $plan = Test-WSUSResearchGroupPolicyChange -Action set_registry_value -Target test-gpo -Changes @{ WUServer = 'https://example.invalid' } -Actor pester -Reason test
        $plan.dry_run | Should -BeTrue
        $plan.blocked_reasons | Should -Contain 'group-policy-write-provider-disabled'
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 1 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/group-policy/changes/dry-run'
        }
        Should -Invoke Invoke-RestMethod -ModuleName WSUSResearch -Times 0 -ParameterFilter {
            $Method -eq 'POST' -and $Uri -like '*/group-policy/changes'
        }
    }
}
