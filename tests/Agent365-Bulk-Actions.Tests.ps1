BeforeAll {
    # Stand-ins so the tests run without the Microsoft Graph module or a tenant.
    function Get-MgContext { [pscustomobject]@{ Account = 'tester@contoso.com' } }
    function Invoke-MgGraphRequest { throw 'Tests must mock Graph calls.' }

    . (Join-Path $PSScriptRoot '..\Agent365-Bulk-Actions.ps1')
    $script:WrittenLogIndex = Join-Path ([IO.Path]::GetTempPath()) ('a365-written-logs-test-{0}.json' -f [guid]::NewGuid())

    function New-Pkg {
        param([string]$Id, [string]$Name, [bool]$Blocked = $false, [string]$OwnerId = '', [string]$IdentityId = '', [string]$Type = 'shared')
        [pscustomobject]@{ id = $Id; displayName = $Name; isBlocked = $Blocked; ownerId = $OwnerId; agentIdentityId = $IdentityId; type = $Type
                           appId = "app-$Id"; manifestId = "man-$Id"; platform = 'Copilot Studio'; supportedHosts = @('Copilot') }
    }
}

Describe 'Package keys and severity' {
    It 'matches on ids, never on display name, in lower case' {
        $keys = Get-PackageKeys (New-Pkg 'T_ABC' 'Same Name' -IdentityId 'AGENT-1')
        $keys | Should -Contain 't_abc'
        $keys | Should -Contain 'agent-1'
        $keys | Should -Not -Contain 'same name'
    }
    It 'ranks severities from Informational to High' {
        (Get-SevRank 'High') | Should -BeGreaterThan (Get-SevRank 'Medium')
        (Get-SevRank 'Medium') | Should -BeGreaterThan (Get-SevRank 'Low')
        (Get-SevRank 'Low') | Should -BeGreaterThan (Get-SevRank 'Informational')
        (Get-SevRank 'nonsense') | Should -Be 0
    }
}

Describe 'Resolve-Packages' {
    BeforeEach {
        Mock Get-Packages { @((New-Pkg 'P_1' 'Alpha'), (New-Pkg 'T_2' 'Beta'), (New-Pkg 'P_3' 'Dup'), (New-Pkg 'P_4' 'Dup')) }
    }
    It 'resolves both P_ and T_ ids and names' {
        $r = Resolve-Packages 'P_1', 'T_2', 'Alpha'
        $r.id | Should -Be @('P_1', 'T_2')   # the repeated target collapses to one
    }
    It 'fails on an unknown id or name' {
        { Resolve-Packages 'P_missing' } | Should -Throw '*No package matching*'
        { Resolve-Packages 'Nope' } | Should -Throw '*No package matching*'
    }
    It 'refuses an ambiguous display name' {
        { Resolve-Packages 'Dup' } | Should -Throw '*Multiple packages*'
    }
}

Describe 'Confirm-Batch' {
    It 'skips the prompt with -Force and for implied consent' {
        $Force = $true
        Confirm-Batch -Count 3 -Action block | Should -BeTrue
        $Force = $false
        Confirm-Batch -Count 3 -Action block -Implied | Should -BeTrue
    }
    It 'asks otherwise, and only a yes proceeds' {
        $Force = $false
        Mock Read-Host { 'y' }
        Confirm-Batch -Count 1 -Action block | Should -BeTrue
        Mock Read-Host { 'n' }
        Confirm-Batch -Count 1 -Action block | Should -BeFalse
    }
}

Describe 'Invoke-PackageAction' {
    BeforeEach {
        Mock Invoke-Graph { }
        Mock Test-Proceed { $true }
        Mock Write-Host { }
        $OutFile = $null
        $DisableIdentity = $false
    }
    It 'blocks an active agent and logs the previous state' {
        $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha') -Action block -PassThru
        $log.Result | Should -Be 'Done'
        $log.WasBlocked | Should -BeFalse
        Should -Invoke Invoke-Graph -Times 1 -ParameterFilter { $Method -eq 'POST' -and $Uri -like '*/P_1/block' }
    }
    It 'skips an agent already in the target state without calling Graph' {
        $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha' -Blocked $true) -Action block -PassThru
        $log.Result | Should -Be 'Skipped'
        Should -Invoke Invoke-Graph -Times 0
    }
    It 'changes nothing when the proceed check says no (-WhatIf)' {
        Mock Test-Proceed { $false }
        $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha') -Action block -PassThru
        $log.Result | Should -Be 'WhatIf'
        Should -Invoke Invoke-Graph -Times 0
    }
    It 'keeps going after a failure and records the error' {
        Mock Invoke-Graph { if ($Uri -like '*P_1*') { throw 'boom' } }
        $log = Invoke-PackageAction -Packages @((New-Pkg 'P_1' 'Alpha'), (New-Pkg 'P_2' 'Beta')) -Action block -PassThru
        ($log | Where-Object Id -eq 'P_1').Result | Should -Be 'Failed'
        ($log | Where-Object Id -eq 'P_1').Error | Should -Match 'boom'
        ($log | Where-Object Id -eq 'P_2').Result | Should -Be 'Done'
    }
    Context 'identity check with -DisableIdentity' {
        BeforeEach {
            Mock Start-Sleep { }
            Mock Set-AgentIdentityState { }
            $DisableIdentity = $true
        }
        It 'records that the platform disabled the identity and does not call the identity API' {
            Mock Get-AgentIdentityStateMap { @{ 'ID-1' = $false } }
            $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha' -IdentityId 'ID-1') -Action block -PassThru
            $log.Identity | Should -Be 'Disabled (by platform)'
            Should -Invoke Set-AgentIdentityState -Times 0
        }
        It 'waits for the platform and then records an unblock re-enabling the identity' {
            $script:reads = 0
            Mock Get-AgentIdentityStateMap { $script:reads++; @{ 'ID-1' = ($script:reads -ge 2) } }
            $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha' -Blocked $true -IdentityId 'ID-1') -Action unblock -PassThru
            $log.Identity | Should -Be 'Enabled (by platform)'
            $script:reads | Should -BeGreaterOrEqual 2
        }
        It 'forces the change itself only when the platform left the identity in the wrong state' {
            Mock Get-AgentIdentityStateMap { @{ 'ID-1' = $true } }
            $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha' -IdentityId 'ID-1') -Action block -PassThru
            $log.Identity | Should -Be 'Disabled (by tool)'
            Should -Invoke Set-AgentIdentityState -Times 1 -ParameterFilter { $AgentIdentityId -eq 'ID-1' -and $Enabled -eq $false }
        }
        It 'reports a failed forced change without failing the block' {
            Mock Get-AgentIdentityStateMap { @{ 'ID-1' = $true } }
            Mock Set-AgentIdentityState { throw 'Forbidden' }
            $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha' -IdentityId 'ID-1') -Action block -PassThru
            $log.Result | Should -Be 'Done'
            $log.Identity | Should -Be 'Failed'
            $log.Error | Should -Match 'Forbidden'
        }
        It 'reports an unreadable identity without changing it' {
            Mock Get-AgentIdentityStateMap { @{ 'ID-1' = $null } }
            $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha' -IdentityId 'ID-1') -Action block -PassThru
            $log.Identity | Should -Be 'Unreadable'
            Should -Invoke Set-AgentIdentityState -Times 0
        }
        It 'does nothing for identities without -DisableIdentity' {
            $DisableIdentity = $false
            Mock Get-AgentIdentityStateMap { @{ 'ID-1' = $true } }
            Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha' -IdentityId 'ID-1') -Action block | Out-Null
            Should -Invoke Get-AgentIdentityStateMap -Times 0
            Should -Invoke Set-AgentIdentityState -Times 0
        }
    }
}

Describe 'Export-ActionLog' {
    BeforeEach { Mock Write-Host { } }
    It 'writes CSV or JSON by extension' {
        $rec = [pscustomobject]@{ Id = 'P_1'; Result = 'Done' }
        $OutFile = Join-Path $TestDrive 'log.csv'
        Export-ActionLog -Records @($rec)
        (Import-Csv $OutFile).Id | Should -Be 'P_1'
        $OutFile = Join-Path $TestDrive 'log.json'
        Export-ActionLog -Records @($rec)
        (Get-Content -Raw $OutFile | ConvertFrom-Json).Result | Should -Be 'Done'
    }
}

Describe 'Resolve-AgentOwner' {
    BeforeEach {
        $live = [pscustomobject]@{ Id = 'u-live'; Upn = 'live@contoso.com'; Name = 'Live'; Exists = $true; Enabled = $true }
        $gone = [pscustomobject]@{ Id = 'u-gone'; Upn = ''; Name = ''; Exists = $false; Enabled = $false }
        Mock Get-UserInfo { param($IdOrUpn) if ($IdOrUpn -eq 'u-live') { $live } else { $gone } }
        Mock Get-IdentityOwners { @() }
        Mock Get-ManagerInfo { $null }
    }
    It 'keeps a valid current owner' {
        (Resolve-AgentOwner (New-Pkg 'P_1' 'A' -OwnerId 'u-live')).State | Should -Be 'OK'
    }
    It 'proposes the Entra agent identity owner when the owner is gone' {
        Mock Get-IdentityOwners { @($live) }
        $r = Resolve-AgentOwner (New-Pkg 'P_1' 'A' -OwnerId 'u-gone' -IdentityId 'ID-1')
        $r.State | Should -Be 'Proposed'
        $r.Proposed | Should -Be 'live@contoso.com'
        $r.Source | Should -Be 'Agent identity owner'
        $r.Reason | Should -Match 'no longer exists'
    }
    It 'falls back to the manager of the identity owner' {
        $disabled = [pscustomobject]@{ Id = 'u-off'; Upn = 'off@contoso.com'; Name = 'Off'; Exists = $true; Enabled = $false }
        Mock Get-IdentityOwners { @($disabled) }
        Mock Get-ManagerInfo { $live }
        $r = Resolve-AgentOwner (New-Pkg 'P_1' 'A' -OwnerId 'u-gone' -IdentityId 'ID-1')
        $r.State | Should -Be 'Proposed'
        $r.Source | Should -Match 'Manager of off@contoso.com'
    }
    It 'flags for review instead of guessing when nothing can be derived' {
        $r = Resolve-AgentOwner (New-Pkg 'P_1' 'A' -OwnerId '')
        $r.State | Should -Be 'Needs review'
        $r.Proposed | Should -BeNullOrEmpty
        $r.Reason | Should -Be 'no owner'
    }
    It 'treats the all-zeros owner id as no owner' {
        (Resolve-AgentOwner (New-Pkg 'P_1' 'A' -OwnerId '00000000-0000-0000-0000-000000000000')).Reason | Should -Be 'no owner'
    }
}

Describe 'Get-OwnerReport' {
    It 'only considers shared agents and counts org-published ones separately' {
        Mock Resolve-AgentOwner { [pscustomobject]@{ Id = $Package.id; State = $(if ($Package.id -eq 'P_ok') { 'OK' } else { 'Needs review' }) } }
        $pk = @((New-Pkg 'P_ok' 'a' -OwnerId 'u1'), (New-Pkg 'P_bad' 'b' -OwnerId 'u2'), (New-Pkg 'P_lob' 'c' -Type 'lob'), (New-Pkg 'P_3p' 'd' -Type 'thirdParty'), (New-Pkg 'P_none' 'e'))
        $rep = Get-OwnerReport -Packages $pk
        $rep.OkCount | Should -Be 1
        $rep.Items.Count | Should -Be 1
        $rep.OrgPublished | Should -Be 1
        $rep.NoOwner | Should -Be 1
        Should -Invoke Resolve-AgentOwner -Times 2
    }
}

Describe 'Risk query' {
    BeforeEach {
        $script:captured = ''
        Mock Invoke-HuntingQuery { $script:captured = $Query; @() }
        $HuntingQuery = $null
    }
    It 'reads alerts and detections by default' {
        Get-RiskyIndex -Days 30 | Out-Null
        $script:captured | Should -Match 'union alerts, rtp, shield'
        $script:captured | Should -Match 'BehaviorAgentRTPAudit'
        $script:captured | Should -Match 'Security for AI'
    }
    It 'limits the legs when asked' {
        Get-RiskyIndex -Days 30 -Source Alerts | Out-Null
        $script:captured | Should -Match 'union alerts\r?\n'
        $script:captured | Should -Not -Match 'BehaviorEntities'
        Get-RiskyIndex -Days 30 -Source Detections | Out-Null
        $script:captured | Should -Match 'union rtp, shield'
        $script:captured | Should -Not -Match 'AlertInfo'
    }
    It 'maps hunting rows to lower-case keys with counts and severity' {
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Key = 'T_ABC'; AlertCount = 2; DetectionCount = 5; Severity = 'High'; LastAlert = '2026-09-30T10:00:00Z'; Reasons = @('x', 'y'); Categories = '[]' }) }
        $idx = Get-RiskyIndex -Days 30
        $idx['t_abc'].AlertCount | Should -Be 2
        $idx['t_abc'].DetectionCount | Should -Be 5
        $idx['t_abc'].Reasons | Should -Be 'x; y'
    }
    It 'files a row with an environment-scoped agent id under the id inside it too, so the agent matches its manifest id' {
        $scoped = 'Default-00000000-0000-0000-0000-000000000001_11111111-2222-3333-4444-555555555555'
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Key = 'Default-00000000-0000-0000-0000-000000000001_11111111-2222-3333-4444-555555555555'; AlertCount = 3; DetectionCount = 1; Severity = 'Medium'; LastAlert = $null; Reasons = @('x'); Categories = @() }) }
        $idx = Get-RiskyIndex -Days 30
        $idx[$scoped.ToLowerInvariant()].AlertCount | Should -Be 3
        $idx['11111111-2222-3333-4444-555555555555'].AlertCount | Should -Be 3
        $script:HuntingCache = @{}
        $p = New-Pkg 'T_B' 'Beta'; $p.manifestId = '11111111-2222-3333-4444-555555555555'
        (Get-AgentRisk $p).AlertCount | Should -Be 3
        Get-AgentRisk (New-Pkg 'T_C' 'Gamma') | Should -BeNullOrEmpty
    }
}

Describe 'Package risk' {
    It 'adds up the entries under all of an agent''s ids, each once, keeping the worst severity and the latest signal' {
        $alerts = [pscustomobject]@{ AlertCount = 8; DetectionCount = 2; Severity = 'Medium'; LastAlert = [datetimeoffset]'2026-10-19T10:00:00Z'; Reasons = 'Jailbreak; Tool misuse'; Categories = 'Jailbreak' }
        $shield = [pscustomobject]@{ AlertCount = 0; DetectionCount = 1; Severity = 'High'; LastAlert = [datetimeoffset]'2026-10-01T10:00:00Z'; Reasons = 'Prompt Shield blocked a jailbreak attempt; Jailbreak'; Categories = 'Jailbreak' }
        $p = New-Pkg 'T_B' 'Beta'; $p.manifestId = 'm-1'
        $idx = @{ 't_b' = $shield; 'm-1' = $alerts; 'default-x_m-1' = $alerts }
        $r = Get-PackageRisk -Package $p -Index $idx
        $r.AlertCount | Should -Be 8; $r.DetectionCount | Should -Be 3; $r.Severity | Should -Be 'High'
        $r.LastAlert | Should -Be ([datetimeoffset]'2026-10-19T10:00:00Z')
        $r.Reasons | Should -Be 'Prompt Shield blocked a jailbreak attempt; Jailbreak; Tool misuse'
        $r.Categories | Should -Be 'Jailbreak'
    }
    It 'returns the one entry as it is, or nothing' {
        $one = [pscustomobject]@{ AlertCount = 1; DetectionCount = 0; Severity = 'Low'; LastAlert = $null; Reasons = ''; Categories = '' }
        Get-PackageRisk -Package (New-Pkg 'T_A' 'Alpha') -Index @{ 't_a' = $one; 'app-t_a' = $one } | Should -Be $one
        Get-PackageRisk -Package (New-Pkg 'T_A' 'Alpha') -Index @{} | Should -BeNullOrEmpty
    }
}

Describe 'Agent key forms' {
    It 'gives the id in lower case, then the id inside an environment-scoped id' {
        @(Get-AgentKeyForms 'Default-00000000-0000-0000-0000-000000000001_ABCDEF00-1111-2222-3333-444444444444') |
            Should -Be @('default-00000000-0000-0000-0000-000000000001_abcdef00-1111-2222-3333-444444444444', 'abcdef00-1111-2222-3333-444444444444')
        @(Get-AgentKeyForms '00000000-0000-0000-0000-000000000002_abcdef00-1111-2222-3333-444444444444') | Select-Object -Last 1 | Should -Be 'abcdef00-1111-2222-3333-444444444444'
        @(Get-AgentKeyForms ' Bot-1 ') | Should -Be @('bot-1')
        @(Get-AgentKeyForms 'T_00000000-0000-0000-0000-000000000003') | Should -Be @('t_00000000-0000-0000-0000-000000000003')
        @(Get-AgentKeyForms '').Count | Should -Be 0
    }
}

Describe 'Endpoint times' {
    It 'shows Advanced Hunting''s UTC times in local time, like the text it may also send' {
        $utc = [datetime]::SpecifyKind([datetime]'2026-10-06T10:00:00', [DateTimeKind]::Utc)
        $t = ConvertTo-EndpointTime $utc
        $t.Kind | Should -Be ([DateTimeKind]::Local)
        $t | Should -Be $utc.ToLocalTime()
        (ConvertTo-EndpointTime '2026-10-06T10:00:00Z') | Should -Be $t
        $local = Get-Date
        ConvertTo-EndpointTime $local | Should -Be $local
        ConvertTo-EndpointTime '' | Should -BeNullOrEmpty
    }
}

Describe 'Get-RiskyPackages' {
    BeforeEach { $script:HuntingCache = @{} }
    It 'filters on total signals and minimum severity, worst first' {
        Mock Get-Packages { @((New-Pkg 'T_hi' 'Hi'), (New-Pkg 'T_lo' 'Lo'), (New-Pkg 'T_none' 'None')) }
        Mock Get-RiskyIndex { @{
            't_hi' = [pscustomobject]@{ AlertCount = 1; DetectionCount = 3; Severity = 'High'; LastAlert = $null; Reasons = ''; Categories = '' }
            't_lo' = [pscustomobject]@{ AlertCount = 1; DetectionCount = 0; Severity = 'Low'; LastAlert = $null; Reasons = ''; Categories = '' } } }
        $r = @(Get-RiskyPackages -Days 30 -MinAlerts 1 -MinSeverity Informational)
        $r.displayName | Should -Be @('Hi', 'Lo')
        @(Get-RiskyPackages -Days 30 -MinAlerts 1 -MinSeverity Medium).displayName | Should -Be @('Hi')
        @(Get-RiskyPackages -Days 30 -MinAlerts 5 -MinSeverity Informational).Count | Should -Be 0
    }
}

Describe 'Get-DeleteCandidates' {
    BeforeEach {
        $script:HuntingCache = @{}
        Mock Write-Warning { }
        $now = [datetimeoffset]::UtcNow
        $script:old = $now.AddDays(-45).ToString('o')
        Mock Get-Packages { @((New-Pkg 'P_old' 'Old' -Blocked $true), (New-Pkg 'P_new' 'New' -Blocked $true), (New-Pkg 'P_unk' 'Unknown' -Blocked $true), (New-Pkg 'P_ok' 'Active')) }
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Timestamp = $now.AddDays(-2).ToString('o'); ActionType = 'BlockedAgent'; AgentId = 'P_new' }) }
        $empty = Join-Path $TestDrive 'empty'; New-Item -ItemType Directory -Force $empty | Out-Null
        $script:empty = $empty
        $script:logFile = Join-Path $TestDrive 'history.csv'
        [pscustomobject]@{ Timestamp = $script:old; Action = 'block'; Id = 'P_old'; Result = 'Done' } | Export-Csv $script:logFile
    }
    It 'lists agents blocked long enough, using logs and audit events' {
        $c = @(Get-DeleteCandidates -MinDays 30 -HistoryPaths $script:logFile -LogDir $script:empty)
        $c.Id | Should -Be @('P_old')
        $c[0].DaysBlocked | Should -BeGreaterOrEqual 45
        $c[0].Evidence | Should -Be 'kit log'
    }
    It 'uses audit events for recent blocks' {
        $c = @(Get-DeleteCandidates -MinDays 0 -HistoryPaths $script:logFile -LogDir $script:empty)
        $c.Id | Should -Contain 'P_new'
        ($c | Where-Object Id -eq 'P_new').Evidence | Should -Be 'audit'
    }
    It 'omits agents with no known block date unless asked' {
        (Get-DeleteCandidates -MinDays 0 -HistoryPaths $script:logFile -LogDir $script:empty).Id | Should -Not -Contain 'P_unk'
        (Get-DeleteCandidates -MinDays 0 -HistoryPaths $script:logFile -LogDir $script:empty -IncludeUnknown).Id | Should -Contain 'P_unk'
    }
    It 'never reports an agent that was unblocked afterwards' {
        $later = [datetimeoffset]::UtcNow.AddDays(-10).ToString('o')
        [pscustomobject]@{ Timestamp = $later; Action = 'unblock'; Id = 'P_old'; Result = 'Done' } | Export-Csv $script:logFile -Append
        (Get-DeleteCandidates -MinDays 0 -HistoryPaths $script:logFile -LogDir $script:empty -IncludeUnknown | Where-Object Id -eq 'P_old').BlockedSince | Should -Be 'unknown'
    }
}

Describe 'Graph retry' {
    It 'retries a throttled call and then succeeds' {
        $script:calls = 0
        Mock Start-Sleep { }
        Mock Write-Warning { }
        Mock Invoke-MgGraphRequest {
            $script:calls++
            if ($script:calls -lt 3) {
                $ex = [System.Net.Http.HttpRequestException]::new('throttled')
                $resp = [pscustomobject]@{ StatusCode = 429; Headers = [pscustomobject]@{ RetryAfter = $null } }
                $ex | Add-Member -NotePropertyName Response -NotePropertyValue $resp -Force
                throw $ex
            }
            'ok'
        }
        Invoke-Graph -Uri 'https://graph.microsoft.com/beta/x' | Should -Be 'ok'
        $script:calls | Should -Be 3
    }
    It 'sends a change of several steps again only when the service refused to start it' {
        Mock Start-Sleep { }
        Mock Write-Warning { }
        $script:answer = 503
        Mock Invoke-MgGraphRequest {
            $script:calls++
            if ($script:calls -gt 1) { return 'ok' }
            $ex = [System.Net.Http.HttpRequestException]::new('no')
            $ex | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $script:answer; Headers = [pscustomobject]@{ RetryAfter = $null } }) -Force
            throw $ex
        }
        $script:calls = 0; { Invoke-Graph -Once -Method POST -Uri 'https://graph.microsoft.com/beta/x' } | Should -Throw; $script:calls | Should -Be 1
        $script:calls = 0; $script:answer = 429; Invoke-Graph -Once -Method POST -Uri 'https://graph.microsoft.com/beta/x' | Should -Be 'ok'; $script:calls | Should -Be 2
        $script:calls = 0; $script:answer = 503; Invoke-Graph -Method POST -Uri 'https://graph.microsoft.com/beta/x' | Should -Be 'ok'; $script:calls | Should -Be 2
    }
}

Describe 'Policy plan' {
    BeforeEach {
        $script:catalog = @((New-Pkg 'T_a' 'Alpha'), (New-Pkg 'T_b' 'Beta' -Blocked $true), (New-Pkg 'T_c' 'Gamma'), (New-Pkg 'T_ms' 'Microsoft thing' -Type 'firstParty'))
        $script:catalog[3] | Add-Member -NotePropertyName publisher -NotePropertyValue 'Microsoft Corporation' -Force
        Mock Get-Packages { $script:catalog }
        Mock Get-StalePackages { @($script:catalog[0], $script:catalog[1], $script:catalog[3]) }
        Mock Get-RiskyPackages { @($script:catalog[0], $script:catalog[2]) }
        Mock Get-OwnerReport { [pscustomobject]@{ Items = @([pscustomobject]@{ Id = 'T_c'; State = 'Proposed'; ProposedId = 'u1'; Proposed = 'u1@contoso.com'; Source = 'Agent identity owner' }); OkCount = 0; OrgPublished = 0 } }
        Mock Get-DeleteCandidates { @([pscustomobject]@{ Id = 'T_b' }) }
        function Doc($json) { $json | ConvertFrom-Json }
    }
    It 'combines conditions with AND by default and OR on request' {
        $and = Doc '{ "rules": [ { "name": "r", "when": { "stale": { "days": 14 }, "risky": { "minSeverity": "High" } }, "then": { "action": "report" } } ] }'
        (Get-PolicyPlan $and).Matched.id | Should -Be @('T_a')
        $any = Doc '{ "rules": [ { "name": "r", "match": "any", "when": { "stale": { "days": 14 }, "risky": { } }, "then": { "action": "report" } } ] }'
        (Get-PolicyPlan $any).Matched.id | Should -Contain 'T_c'
        (Get-PolicyPlan $any).Matched.id | Should -Contain 'T_b'
    }
    It 'applies exclusions by publisher, type, name and id' {
        $d = Doc '{ "exclude": { "publishers": ["Microsoft Corporation"], "names": ["Beta"] }, "rules": [ { "name": "r", "when": { "stale": { "days": 14 } }, "then": { "action": "report" } } ] }'
        (Get-PolicyPlan $d).Matched.id | Should -Be @('T_a')
    }
    It 'only plans changes that would actually change state' {
        $d = Doc '{ "rules": [ { "name": "r", "when": { "stale": { "days": 14 } }, "then": { "action": "block" } } ] }'
        $p = Get-PolicyPlan $d
        $p.Matched.Count | Should -Be 3
        $p.Actionable.id | Should -Not -Contain 'T_b'   # already blocked
    }
    It 'plans reassignment only where an owner was proposed' {
        $d = Doc '{ "rules": [ { "name": "r", "when": { "ownerless": true }, "then": { "action": "reassign" } } ] }'
        (Get-PolicyPlan $d).Actionable.id | Should -Be @('T_c')
    }
    It 'rejects a rule without conditions, an unknown action, and unprovable activity windows' {
        { Get-PolicyPlan (Doc '{ "rules": [ { "name": "x", "then": { "action": "block" } } ] }') } | Should -Throw '*no conditions*'
        { Get-PolicyPlan (Doc '{ "rules": [ { "name": "x", "when": { "state": "blocked" }, "then": { "action": "explode" } } ] }') } | Should -Throw '*unknown action*'
        { Get-PolicyPlan (Doc '{ "rules": [ { "name": "x", "when": { "stale": { "days": 60 } }, "then": { "action": "block" } } ] }') } | Should -Throw '*includeNeverSeen*'
    }
}

Describe 'Invoke-PolicyPlan' {
    BeforeEach {
        Mock Write-Host { }
        Mock Invoke-PackageAction { }
        Mock Invoke-OwnerReassign { }
        Mock Out-Host { }
        $pk = New-Pkg 'T_a' 'Alpha'
        $script:plan = @(
            [pscustomobject]@{ Rule = 'b'; Action = 'block'; DisableIdentity = $true; Matched = @($pk); Actionable = @($pk); Proposals = @{} },
            [pscustomobject]@{ Rule = 'r'; Action = 'report'; DisableIdentity = $false; Matched = @($pk); Actionable = @($pk); Proposals = @{} })
    }
    It 'changes nothing without -Apply' {
        Invoke-PolicyPlan -Plan $script:plan
        Should -Invoke Invoke-PackageAction -Times 0
    }
    It 'applies block rules once confirmed and skips report rules' {
        Mock Confirm-Batch { $true }
        Invoke-PolicyPlan -Plan $script:plan -Apply
        Should -Invoke Invoke-PackageAction -Times 1 -ParameterFilter { $Action -eq 'block' }
    }
    It 'applies nothing when the confirmation is declined' {
        Mock Confirm-Batch { $false }
        Invoke-PolicyPlan -Plan $script:plan -Apply
        Should -Invoke Invoke-PackageAction -Times 0
    }
}

Describe 'Snapshots' {
    It 'reports new, removed, blocked and owner changes between snapshots' {
        $path = Join-Path $TestDrive 'snap.json'
        Save-Snapshot -Path $path -Packages @((New-Pkg 'T_a' 'Alpha' -OwnerId 'u1'), (New-Pkg 'T_b' 'Beta'), (New-Pkg 'T_gone' 'Gone'))
        $old = Get-Content -Raw $path | ConvertFrom-Json
        $now = @((New-Pkg 'T_a' 'Alpha' -OwnerId 'u2'), (New-Pkg 'T_b' 'Beta' -Blocked $true), (New-Pkg 'T_new' 'Newcomer'))
        $c = @(Compare-Snapshot -Old $old -Current $now)
        ($c | Where-Object Change -eq 'New').Id | Should -Be 'T_new'
        ($c | Where-Object Change -eq 'Removed').Id | Should -Be 'T_gone'
        ($c | Where-Object Change -eq 'Blocked').Id | Should -Be 'T_b'
        ($c | Where-Object Change -eq 'Owner changed').Id | Should -Be 'T_a'
    }
}

Describe 'Find-DirectoryUsers' {
    BeforeEach {
        $script:uri = ''
        Mock Invoke-Graph {
            $script:uri = $Uri
            [pscustomobject]@{ value = @(
                [pscustomobject]@{ id = 'u1'; displayName = 'Zed'; userPrincipalName = 'zed@contoso.com'; accountEnabled = $true },
                [pscustomobject]@{ id = 'u2'; displayName = 'Ann'; userPrincipalName = 'ann@contoso.com'; accountEnabled = $true },
                [pscustomobject]@{ id = 'u3'; displayName = 'Off'; userPrincipalName = 'off@contoso.com'; accountEnabled = $false }) }
        }
    }
    It 'returns enabled users only, sorted by name' {
        (Find-DirectoryUsers -Text '').Name | Should -Be @('Ann', 'Zed')
    }
    It 'sends no filter for an empty search and a startswith filter otherwise' {
        Find-DirectoryUsers -Text '' | Out-Null
        $script:uri | Should -Not -Match 'filter'
        Find-DirectoryUsers -Text 'ak' | Out-Null
        [uri]::UnescapeDataString($script:uri) | Should -Match "startswith\(displayName,'ak'\) or startswith\(userPrincipalName,'ak'\) or startswith\(mail,'ak'\)"
    }
    It 'escapes single quotes in the search text' {
        Find-DirectoryUsers -Text "o'brien" | Out-Null
        [uri]::UnescapeDataString($script:uri) | Should -Match "'o''brien'"
    }
}

Describe 'Test-Reassignable' {
    It 'allows only Copilot Studio shared agents that already have an owner' {
        Test-Reassignable (New-Pkg 'P_1' 'a' -Type 'shared' -OwnerId 'u1') | Should -BeTrue
        Test-Reassignable (New-Pkg 'P_2' 'b' -Type 'thirdParty' -OwnerId 'u1') | Should -BeFalse
        Test-Reassignable (New-Pkg 'P_3' 'c' -Type 'lob' -OwnerId 'u1') | Should -BeFalse
        Test-Reassignable (New-Pkg 'P_4' 'd' -Type 'firstParty' -OwnerId 'u1') | Should -BeFalse
    }
    It 'refuses an ownerless agent and an agent from another platform, with the reason' {
        Get-ReassignBlock (New-Pkg 'P_5' 'e') | Should -BeLike 'no current owner*'
        Get-ReassignBlock (New-Pkg 'P_6' 'f' -OwnerId '00000000-0000-0000-0000-000000000000') | Should -BeLike 'no current owner*'
        $sdk = New-Pkg 'P_7' 'fabrikam' -OwnerId 'u1'; $sdk.platform = 'Not Available'
        Get-ReassignBlock $sdk | Should -Be 'not created by Copilot Studio'
    }
}
Describe 'Agent detail helpers' {
    It 'parses array elements that are JSON text, as Defender returns declared tools' {
        $raw = @('{"name":"search_web","type":"capability"}', '{"name":"Send mail","type":"api_action"}')
        $items = @(ConvertTo-ObjectList $raw)
        $items.Count | Should -Be 2
        $items[0].name | Should -Be 'search_web'
        (Get-NameText $raw) | Should -Be 'search_web; Send mail'
    }
    It 'accepts a JSON array in one string, plain strings, and empty values' {
        @(ConvertTo-ObjectList '[{"name":"a"},{"name":"b"}]').name | Should -Be @('a', 'b')
        @(ConvertTo-ObjectList 'MsTeams').Count | Should -Be 1
        @(ConvertTo-ObjectList $null).Count | Should -Be 0
        @(ConvertTo-ObjectList '[]').Count | Should -Be 0
    }
    It 'labels agent kinds in plain words' {
        Get-TypeLabel 'shared' | Should -Be 'Shared by a creator'
        Get-TypeLabel 'lob' | Should -Be 'Org-published'
        Get-TypeLabel 'firstParty' | Should -Be 'Microsoft'
        Get-TypeLabel 'thirdParty' | Should -Be 'Partner or store app'
    }
}

Describe 'Get-AgentInfoTable' {
    It 'turns Defender rows into per-agent tools, MCP servers, sharing and channels' {
        Mock Invoke-HuntingQuery { @([pscustomobject]@{
            TitleId = 't_abc'; Platform = 'Copilot Studio'; Model = 'M'; PublishedStatus = 'Published'; LifecycleStatus = 'Active'
            Channels = 'MsTeams Microsoft365Copilot'
            DeclaredTools = @('{"type":"capability","name":"search_web","authenticationUsed":{"type":"Invoker"}}')
            McpServers = @('{"name":"Work IQ Mail","type":"api_action","approvalModeKind":"never"}')
            DeclaredDataSources = @('https://example.com'); Capabilities = @('Public sites'); SharedWith = @('grp'); Owners = @('u1')
            ConnectedAgents = $null; Endpoints = $null; Triggers = $null; Instructions = 'be helpful' }) }
        $i = (Get-AgentInfoTable -TitleId 't_abc')['t_abc']
        $i.Tools[0].Name | Should -Be 'search_web'
        $i.Tools[0].Authentication | Should -Be 'Invoker'
        $i.McpServers[0].Name | Should -Be 'Work IQ Mail'
        $i.Channels | Should -Be @('MsTeams', 'Microsoft365Copilot')
        $i.SharedWith.Count | Should -Be 1
        $i.SharedCount | Should -Be 1
    }
}

Describe 'Permission and risk helpers' {
    BeforeEach {
        $script:perms = @(
            [pscustomobject]@{ Source = 'Agent identity'; Kind = 'Delegated'; Resource = 'Azure API Connections'; Permission = 'Runtime.All'; Consent = 'AllPrincipals' },
            [pscustomobject]@{ Source = 'Blueprint (inherited)'; Kind = 'Application'; Resource = 'Microsoft Graph'; Permission = 'AgentIdentity.CreateAsManager'; Consent = 'Admin' },
            [pscustomobject]@{ Source = 'Agent identity'; Kind = 'Delegated'; Resource = 'Agent Tools'; Permission = 'McpServers.Mail.All'; Consent = 'AllPrincipals' })
    }
    It 'matches any permission, Graph application permissions and MCP permissions' {
        Test-PermissionMatch -Perms $script:perms -Mode 'any' | Should -BeTrue
        Test-PermissionMatch -Perms @() -Mode 'any' | Should -BeFalse
        Test-PermissionMatch -Perms $script:perms -Mode 'graphapp' | Should -BeTrue
        Test-PermissionMatch -Perms @($script:perms[0]) -Mode 'graphapp' | Should -BeFalse
        Test-PermissionMatch -Perms $script:perms -Mode 'mcp' | Should -BeTrue
        Test-PermissionMatch -Perms @($script:perms[0], $script:perms[1]) -Mode 'mcp' | Should -BeFalse
    }
    It 'finds an agent''s risk entry by any of its identifiers' {
        Mock Get-RiskCached { @{ 't_abc' = [pscustomobject]@{ Severity = 'High'; AlertCount = 2; DetectionCount = 1 } } }
        (Get-AgentRisk (New-Pkg 'T_ABC' 'x')).Severity | Should -Be 'High'
        Get-AgentRisk (New-Pkg 'T_other' 'y') | Should -BeNullOrEmpty
    }
}

Describe 'Agents with no Defender record count as having nothing' {
    It 'Get-ItemList drops nulls so an empty value counts as zero' {
        @(Get-ItemList $null).Count | Should -Be 0
        @(Get-ItemList @()).Count | Should -Be 0
        @(Get-ItemList @($null, 'a')).Count | Should -Be 1
    }
    It 'reports zero tools, MCP servers and sharing for an agent missing from the table' {
        $row = Get-InventoryRows -Packages @(New-Pkg 'P_none' 'Store app' -Type 'thirdParty') -InfoTable @{}
        $row.ToolCount | Should -Be 0
        $row.SharedWithCount | Should -Be 0
        $row.McpServers | Should -BeNullOrEmpty
    }
    It 'counts real tools and MCP servers for an agent that has them' {
        $info = [pscustomobject]@{ Platform = 'Copilot Studio'; Channels = @(); Model = ''; PublishedStatus = ''
            Tools = @([pscustomobject]@{ Name = 'a' }, [pscustomobject]@{ Name = 'b' }); McpServers = @([pscustomobject]@{ Name = 'Work IQ Mail' })
            DataSources = @(); Capabilities = @(); SharedWith = @('g1'); SharedCount = 1 }
        $row = Get-InventoryRows -Packages @(New-Pkg 'P_has' 'Agent') -InfoTable @{ 'p_has' = $info }
        $row.ToolCount | Should -Be 2
        $row.McpServers | Should -Be 'Work IQ Mail'
        $row.SharedWithCount | Should -Be 1
        $row.RiskIndicators | Should -Be ''
        (Get-InventoryRows -Packages @(New-Pkg 'P_has' 'Agent') -InfoTable @{ 'p_has' = $info } -IndicatorMap @{ 'p_has' = 'Active threat; Published agent' }).RiskIndicators | Should -Be 'Active threat; Published agent'
    }
}

Describe 'Risk indicators' {
    It 'names an indicator from its property, with a level when Defender records one' {
        Get-RiskIndicatorLabel -Key 'privilegedBusinessSystemAccessIndicator' -Value 'true' | Should -Be 'Privileged business system access'
        Get-RiskIndicatorLabel -Key 'agentWithHighAutonomyIndicator' | Should -Be 'Agent with high autonomy'
        Get-RiskIndicatorLabel -Key 'blastRadiusIndicator' -Value '{"blastRadiusLevel":"High"}' | Should -Be 'Blast radius (High)'
        Get-RiskIndicatorLabel -Key 'blastRadiusIndicator' -Value ([pscustomobject]@{ blastRadiusLevel = 'Low' }) | Should -Be 'Blast radius (Low)'
    }
    It 'gives each assessed agent one row with every catalog entry it names, keeps unlisted agents and puts active threats first' {
        $pk = @([pscustomobject]@{ id = 'T_A'; displayName = 'Alpha' }, [pscustomobject]@{ id = 'T_A2'; displayName = 'Alpha (published)' }, [pscustomobject]@{ id = 'T_B'; displayName = 'Beta' })
        $nodes = @(
            [pscustomobject]@{ Name = 'alpha'; Platform = 'Copilot Studio'; TitleIds = @('t_a', 't_a2', 't_gone'); Keys = @('publishedAgentIndicator', 'weakInstructionsIndicator'); Values = @('true', 'true') },
            [pscustomobject]@{ Name = 'Beta'; Platform = 'Foundry'; TitleIds = @('t_b'); Keys = @('publishedAgentIndicator', 'activeThreatIndicator'); Values = @('true', 'true') },
            [pscustomobject]@{ Name = 'Local tool'; Platform = 'Other'; TitleIds = @(); Keys = @(); Values = @() })
        $rows = @(Get-RiskIndicatorRows -Packages $pk -Nodes $nodes)
        $rows.Count | Should -Be 3
        $rows[0].Agent | Should -Be 'Beta'; $rows[0].ActiveThreat | Should -BeTrue; $rows[0].Indicators | Should -Be @('Active threat', 'Published agent')
        $rows[1].Agent | Should -Be 'Alpha'; $rows[1].Ids | Should -Be @('T_A', 'T_A2'); $rows[1].Indicators | Should -Be @('Weak instructions', 'Published agent'); $rows[1].Notable | Should -Be 1
        $rows[2].Agent | Should -Be 'Local tool'; @($rows[2].Ids).Count | Should -Be 0; $rows[2].Notable | Should -Be 0
        (Get-RiskIndicatorSummary $rows | Where-Object Indicator -eq 'Published agent').Agents | Should -Be 2
    }
    It 'reads the exposure graph once in ten minutes and keeps the raw names and values' {
        $script:HuntingCache.Remove('riskindicators')
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Name = 'Alpha'; Platform = 'Copilot Studio'; TitleIds = @('T_A'); Keys = @('activeThreatIndicator'); Values = @('true') }) }
        $null = @(Get-AgentRiskIndicators); $n = @(Get-AgentRiskIndicators)
        Should -Invoke Invoke-HuntingQuery -Times 1 -Exactly
        $n[0].TitleIds | Should -Be @('t_a'); $n[0].Keys | Should -Be @('activeThreatIndicator')
        $script:RiskIndicatorKql | Should -Match 'ExposureGraphNodes'
        $script:HuntingCache.Remove('riskindicators')
    }
}

Describe 'Risk levels from Defender' {
    BeforeAll {
        function New-Level { param([string]$TitleId, [string]$Level, [string]$Exposure = 'None', [string]$Name = 'X')
            [pscustomobject]@{ TitleId = $TitleId; Name = $Name; Platform = 'Copilot Studio'; Level = $Level; Exposure = $Exposure; BlastRadius = 'Low'; Runtime = 'Not applicable'
                               ExposureIndicators = @(); BlastIndicators = @(); Recommendations = @(); RuntimeAlerts = @(); Modified = $null } }
    }
    AfterEach { $script:HuntingCache.Remove('risklevels') }
    It 'reads the level, its parts and the advice, whether lists arrive as objects or as JSON text, once in ten minutes' {
        $script:HuntingCache.Remove('risklevels')
        Mock Invoke-HuntingQuery {
            @([pscustomobject]@{ TitleId = 't_a'; Name = 'Alpha'; Platform = 'Copilot Studio'; Level = 'high'; Modified = '2026-12-20T10:00:00Z'; Exposure = 'medium'; BlastRadius = 'low'; Runtime = 'high'
                  ExposureIndicators = @('Weak instructions'); BlastIndicators = '["Connection count: 3"]'
                  ExposureAdvice = @('{"title":"Strengthen the instructions"}'); BlastAdvice = @([pscustomobject]@{ title = 'Strengthen the instructions' }, [pscustomobject]@{ title = 'Remove unused connections' })
                  RuntimeAlerts = @([pscustomobject]@{ displayName = 'Prompt injection'; severity = 'high' }) },
              [pscustomobject]@{ TitleId = 't_b'; Name = 'Beta'; Platform = 'Other'; Level = 'notApplicable'; Modified = ''; Exposure = 'low'; BlastRadius = ''; Runtime = 'notApplicable' })
        }
        $null = @(Get-AgentRiskLevels); $l = @(Get-AgentRiskLevels)
        Should -Invoke Invoke-HuntingQuery -Times 1 -Exactly
        $l.Count | Should -Be 2
        $l[0].Level | Should -Be 'High'; $l[0].Exposure | Should -Be 'Medium'; $l[0].Runtime | Should -Be 'High'
        $l[0].ExposureIndicators | Should -Be @('Weak instructions'); $l[0].BlastIndicators | Should -Be @('Connection count: 3')
        $l[0].Recommendations | Should -Be @('Strengthen the instructions', 'Remove unused connections')
        $l[0].RuntimeAlerts | Should -Be @('Prompt injection (high)')
        $l[1].Level | Should -Be 'Not applicable'; $l[1].BlastRadius | Should -Be ''; $l[1].Modified | Should -BeNullOrEmpty
    }
    It 'asks for the undocumented column in a way that gives no rows, not an error, where a tenant lacks it' {
        $script:RiskLevelKql | Should -Match 'column_ifexists\("AgentRisk"'
    }
    It 'writes a level with the parts that have one' {
        Format-AgentRiskLevel ([pscustomobject]@{ Level = 'High'; Exposure = 'Medium'; BlastRadius = 'None'; Runtime = 'High' }) | Should -Be 'High (exposure medium, runtime high)'
        Format-AgentRiskLevel ([pscustomobject]@{ Level = 'None'; Exposure = 'None'; BlastRadius = ''; Runtime = 'Not applicable' }) | Should -Be 'None'
        Format-AgentRiskLevel $null | Should -Be ''
    }
    It 'adds levels to the indicator rows, highest first, and lists a rated agent the graph does not have' {
        $pk = @([pscustomobject]@{ id = 'T_A'; displayName = 'Alpha' }, [pscustomobject]@{ id = 'T_A2'; displayName = 'Alpha (published)' }, [pscustomobject]@{ id = 'T_B'; displayName = 'Beta' })
        $row = [pscustomobject]@{ Agent = 'Alpha'; Ids = @('T_A', 'T_A2'); Indicators = @('Published agent') }
        $rows = @(Add-RiskLevelRows -Rows @($row) -Packages $pk -Levels @((New-Level 't_a' 'Low'), (New-Level 't_a2' 'Medium'), (New-Level 't_b' 'High'), (New-Level 't_gone' 'Medium' -Name 'Gone'), (New-Level 't_gone2' 'Not applicable')))
        $rows.Agent | Should -Be @('Beta', 'Alpha', 'Gone')
        $rows[0].Risk.Level | Should -Be 'High'; $rows[0].Assessed | Should -BeFalse
        $rows[1].Risk.Level | Should -Be 'Medium'
        @($rows[2].Ids).Count | Should -Be 0
        @(Add-RiskLevelRows -Rows @($row) -Packages $pk -Levels @())[0].Risk | Should -BeNullOrEmpty
    }
    It 'gives both catalog entries of one agent the higher level, and leaves other agents alone' {
        $nodes = @([pscustomobject]@{ TitleIds = @('t_a', 't_a2') }, [pscustomobject]@{ TitleIds = @('t_b', 't_b2') }, [pscustomobject]@{ TitleIds = @('t_x', 't_y') }, [pscustomobject]@{ TitleIds = @('t_c') })
        $m = Get-RiskLevelMap -Nodes $nodes -Levels @((New-Level 't_a' 'Medium'), (New-Level 't_b' 'Low'), (New-Level 't_b2' 'High'), (New-Level 't_c' 'Low'), (New-Level '' 'High'))
        $m['t_a'].Level | Should -Be 'Medium'; $m['t_a2'].Level | Should -Be 'Medium'
        $m['t_b'].Level | Should -Be 'High'; $m['t_b2'].Level | Should -Be 'High'
        $m['t_c'].Level | Should -Be 'Low'; $m.Count | Should -Be 5
        (Get-RiskLevelMap -Nodes @() -Levels @((New-Level 't_a' 'Medium'))).Count | Should -Be 1
        (Get-RiskLevelMap -Nodes $nodes -Levels @()).Count | Should -Be 0
    }
    It 'counts the agents at each level, overall and per part' {
        $s = @(Get-RiskLevelSummary @((New-Level 'a' 'High' 'Medium'), (New-Level 'b' 'High' 'Low'), (New-Level 'c' 'Not applicable' 'Low')))
        $s.Level | Should -Be @('High', 'Medium', 'Low', 'None', 'Not applicable')
        $s[0].Overall | Should -Be 2; $s[1].Exposure | Should -Be 1; $s[2].Exposure | Should -Be 2; $s[2].BlastRadius | Should -Be 3; $s[4].Runtime | Should -Be 3
    }
    It 'puts the level and its parts in the inventory, and leaves them empty for an agent without one' {
        $r = @(Get-InventoryRows -Packages @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta')) -InfoTable @{} -LevelMap @{ 't_a' = (New-Level 't_a' 'High' 'Medium') })
        $r[0].RiskLevel | Should -Be 'High'; $r[0].ExposureRisk | Should -Be 'Medium'; $r[0].BlastRadiusRisk | Should -Be 'Low'; $r[0].RuntimeRisk | Should -Be 'Not applicable'
        $r[1].RiskLevel | Should -BeNullOrEmpty
    }
}

Describe 'Entra risk detections' {
    BeforeAll {
        function New-Det { param([string]$Type = 'signInSpike', [string]$Identity = 'i1', [string]$IdentityType = 'agentIdentity', [string]$State = 'atRisk', [string]$Level = 'high', [string]$Name = 'Entra name', [string]$When = '2026-11-01T10:00:00Z')
            [pscustomobject]@{ Type = $Type; Label = (Get-RiskDetectionLabel $Type); Level = $Level; State = $State; IdentityId = $Identity; IdentityType = $IdentityType; Name = $Name; Detected = [datetimeoffset]$When } }
    }
    It 'names a detection from Microsoft''s list, or from its type when it is new' {
        Get-RiskDetectionLabel 'signInSpike' | Should -Be 'Sign-in spike'
        Get-RiskDetectionLabel 'adminConfirmedAgentCompromised' | Should -Be 'Confirmed compromised'
        Get-RiskDetectionLabel 'someNewDetection' | Should -Be 'Some new detection'
        Get-RiskDetectionLabel 'aiCompoundAccountRisk' | Should -Be 'Unified risk signals'
        Get-RiskDetectionLabel 'aiPromptAbuse' | Should -Be 'AI prompt abuse'
        Get-RiskIndicatorLabel -Key 'exposedMcpServerIndicator' | Should -Be 'Exposed MCP server'
    }
    It 'reads 90 days once in ten minutes, asking for every value of the identity type' {
        $script:HuntingCache.Remove('agentriskdetections')
        Mock Get-GraphAll { $script:askedUri = $Uri; $script:askedHeaders = $Headers
            @([pscustomobject]@{ riskEventType = 'unfamiliarResourceAccess'; riskLevel = 'medium'; riskState = 'atRisk'; identityId = 'I1'; identityType = 'agentIdentity'; displayName = 'A'; detectedDateTime = '2026-11-02T08:00:00Z' }) }
        $null = @(Get-AgentRiskDetections); $r = @(Get-AgentRiskDetections)
        Should -Invoke Get-GraphAll -Times 1 -Exactly
        $script:askedUri | Should -Match '/beta/identityProtection/agentRiskDetections\?\$filter=detectedDateTime ge \d{4}-\d\d-\d\dT'
        $script:askedHeaders.Prefer | Should -Be 'include-unknown-enum-members'
        $r[0].Label | Should -Be 'Unfamiliar resource access'; $r[0].IdentityId | Should -Be 'i1'; $r[0].Detected.Year | Should -Be 2026
        $script:HuntingCache.Remove('agentriskdetections')
    }
    It 'puts each detection on its agent''s row, through an agent user''s parent too, and gives the rest rows of their own' {
        $pk = @([pscustomobject]@{ id = 'T_A'; displayName = 'Alpha'; agentIdentityId = 'I1' }, [pscustomobject]@{ id = 'T_B'; displayName = 'Beta'; agentIdentityId = 'I2' })
        $rows = @([pscustomobject]@{ Agent = 'Alpha'; Ids = @('T_A'); Platform = 'Foundry'; Assessed = $true; Indicators = @('Published agent'); Keys = @('publishedAgentIndicator'); Notable = 0; ActiveThreat = $false })
        $dets = @((New-Det -Identity 'i1'), (New-Det -Type 'failedAccessAttempt' -Identity 'u1' -IdentityType 'agentUser' -State 'dismissed'),
                  (New-Det -Type 'unfamiliarResourceAccess' -Identity 'i2' -State 'dismissed'), (New-Det -Type 'suspiciousCredentialUsage' -Identity 'bp9' -IdentityType 'agentIdentityBlueprintPrincipal' -Name 'Some blueprint'))
        $out = @(Add-RiskDetectionRows -Rows $rows -Packages $pk -Detections $dets -UsersByIdentity @{ 'I1' = @('U1') })
        $out.Count | Should -Be 3
        $alpha = $out | Where-Object Agent -eq 'Alpha'
        @($alpha.Detections).Count | Should -Be 2; $alpha.AtRisk | Should -BeTrue
        $beta = $out | Where-Object Agent -eq 'Beta'
        $beta.Ids | Should -Be @('T_B'); $beta.Assessed | Should -BeFalse; $beta.AtRisk | Should -BeFalse
        ($out | Where-Object Agent -eq 'Some blueprint').Ids.Count | Should -Be 0
        $out[-1].Agent | Should -Be 'Beta'
    }
    It 'writes one entry per type with the latest, and counts what is still at risk' {
        $dets = @((New-Det -When '2026-10-01T00:00:00Z' -State 'dismissed'), (New-Det -When '2026-11-03T00:00:00Z'), (New-Det -Type 'failedAccessAttempt' -Level 'low' -Identity 'i2'))
        Format-RiskDetections $dets | Should -Be 'Sign-in spike x2 (high, atRisk, 2026-11-03); Failed access attempt (low, atRisk, 2026-11-01)'
        Format-RiskDetections @() | Should -Be ''
        $s = @(Get-RiskDetectionSummary $dets)
        ($s | Where-Object Detection -eq 'Sign-in spike').Count | Should -Be 2
        ($s | Where-Object Detection -eq 'Sign-in spike').AtRisk | Should -Be 1
        ($s | Where-Object Detection -eq 'Sign-in spike').Identities | Should -Be 1
    }
    It 'is part of the one sign-in' {
        $script:AllScopes | Should -Contain 'IdentityRiskEvent.Read.All'
    }
    It 'lists the agents with an indicator besides "Published agent" or a detection, with or without the detections read' {
        $quiet = [pscustomobject]@{ Agent = 'Quiet'; Notable = 0 }
        $flagged = [pscustomobject]@{ Agent = 'Flagged'; Notable = 1 }
        @(Select-NotableRiskRows @($quiet, $flagged) | ForEach-Object { $_.Agent }) | Should -Be @('Flagged')
        $seen = [pscustomobject]@{ Agent = 'Seen'; Notable = 0; Detections = @((New-Det)) }
        $none = [pscustomobject]@{ Agent = 'None'; Notable = 0; Detections = @() }
        @(Select-NotableRiskRows @($seen, $none) | ForEach-Object { $_.Agent }) | Should -Be @('Seen')
    }
}

Describe 'Console risk signals' {
    BeforeAll {
        $script:sigPk = @([pscustomobject]@{ id = 'T_A'; displayName = 'Alpha'; agentIdentityId = 'I1' }, [pscustomobject]@{ id = 'T_A2'; displayName = 'Alpha (published)' },
                          [pscustomobject]@{ id = 'T_B'; displayName = 'Beta'; agentIdentityId = 'I2' }, [pscustomobject]@{ id = 'T_C'; displayName = 'Gamma' })
        $script:sigNodes = @(
            [pscustomobject]@{ Name = 'Alpha'; Platform = 'Copilot Studio'; TitleIds = @('t_a', 't_a2'); Keys = @('publishedAgentIndicator', 'activeThreatIndicator', 'weakInstructionsIndicator'); Values = @('true', 'true', 'true') },
            [pscustomobject]@{ Name = 'Gamma'; Platform = 'Foundry'; TitleIds = @('t_c'); Keys = @('publishedAgentIndicator'); Values = @('true') })
        $script:sigDets = @([pscustomobject]@{ Type = 'aiCompoundAccountRisk'; Label = 'Unified risk signals'; Level = 'low'; State = 'atRisk'; IdentityId = 'i2'; IdentityType = 'agentIdentity'; Name = 'Beta'; Detected = [datetimeoffset]'2026-11-05T00:00:00Z' })
    }
    It 'maps every catalog entry of an agent to its indicators and Entra detections' {
        $m = Get-RiskSignalMap -Packages $script:sigPk -Nodes $script:sigNodes -Detections $script:sigDets
        $m['t_a'] | Should -Be $m['t_a2']
        $m['t_a'].ActiveThreat | Should -BeTrue; $m['t_a'].Notable | Should -Be 2
        $m['t_b'].Assessed | Should -BeFalse; $m['t_b'].AtRisk | Should -BeTrue
        $m['t_c'].Notable | Should -Be 0
        $m.ContainsKey('t_d') | Should -BeFalse
    }
    It 'leaves the Entra part out when the detections were not read' {
        $m = Get-RiskSignalMap -Packages $script:sigPk -Nodes $script:sigNodes -Detections $null
        $m.ContainsKey('t_b') | Should -BeFalse
        Test-RiskSignalMatch -Entry $m['t_a'] -Mode 'entra' | Should -BeFalse
    }
    It 'writes the cells with the worst first when sorted' {
        $m = Get-RiskSignalMap -Packages $script:sigPk -Nodes $script:sigNodes -Detections $script:sigDets
        $a = Get-RiskSignalCells $m['t_a']
        $a.Indicators | Should -Be 'Active threat; Weak instructions; Published agent'; $a.IndicatorsSort | Should -Be 102; $a.EntraRisk | Should -Be ''
        $b = Get-RiskSignalCells $m['t_b']
        $b.Indicators | Should -Be ''; $b.EntraRisk | Should -Be 'Unified risk signals (low, atRisk, 2026-11-05)'; $b.EntraRiskSort | Should -Be 1001
        $none = Get-RiskSignalCells $null
        $none.Indicators | Should -Be ''; $none.EntraRisk | Should -Be ''; $none.IndicatorsSort | Should -Be 0
    }
    It 'matches the Indicators filter: an indicator besides Published agent, an active threat, or still at risk in Entra' {
        $m = Get-RiskSignalMap -Packages $script:sigPk -Nodes $script:sigNodes -Detections $script:sigDets
        $match = { param($Mode) @('t_a', 't_b', 't_c', 't_d' | Where-Object { Test-RiskSignalMatch -Entry $m[$_] -Mode $Mode }) }
        & $match 'notable' | Should -Be @('t_a')
        & $match 'activeThreat' | Should -Be @('t_a')
        & $match 'entra' | Should -Be @('t_b')
        @(& $match 'other').Count | Should -Be 0
    }
    It 'shows the risk level and its parts, and filters by High, and by Medium or higher' {
        $level = { param($Id, $Name) [pscustomobject]@{ TitleId = $Id; Name = $Id; Platform = ''; Level = $Name; Exposure = 'Low'; BlastRadius = 'Medium'; Runtime = 'None' } }
        $m = Get-RiskSignalMap -Packages $script:sigPk -Nodes $script:sigNodes -Detections $script:sigDets -Levels @((& $level 't_a' 'High'), (& $level 't_b' 'Medium'), (& $level 't_c' 'Low'))
        $match = { param($Mode) @('t_a', 't_b', 't_c', 't_d' | Where-Object { Test-RiskSignalMatch -Entry $m[$_] -Mode $Mode }) }
        & $match 'high' | Should -Be @('t_a')
        & $match 'medium' | Should -Be @('t_a', 't_b')
        $c = Get-RiskSignalCells $m['t_b']
        $c.RiskLevel | Should -Be 'Medium'; $c.RiskLevelSort | Should -Be 3; $c.Exposure | Should -Be 'Low'; $c.BlastRadius | Should -Be 'Medium'; $c.BlastRadiusSort | Should -Be 3; $c.RuntimeSort | Should -Be 0
        (Get-RiskSignalCells $null).RiskLevel | Should -Be ''
    }
    It 'gives the console the controls, columns and Home card that show them' {
        $GuiXaml | Should -Match 'x:Name="RiskColsBox"'
        $GuiXaml | Should -Match '(?s)x:Name="IndicatorBox".*?Tag="high".*?Tag="medium".*?Tag="notable".*?Tag="activeThreat".*?Tag="entra"'
        foreach ($c in @('Risk level', 'RiskLevel'), @('Exposure', 'Exposure'), @('Blast radius', 'BlastRadius'), @('Runtime', 'Runtime')) { $GuiXaml | Should -Match ('Header="{0}" Binding="\{{Binding {1}\}}"[^>]*SortMemberPath="{1}Sort"' -f $c[0], $c[1]) }
        $GuiXaml | Should -Match 'Header="Risk indicators" Binding="\{Binding Indicators\}"[^>]*SortMemberPath="IndicatorsSort"'
        $GuiXaml | Should -Match 'Header="Entra risk" Binding="\{Binding EntraRisk\}"[^>]*SortMemberPath="EntraRiskSort"'
        $GuiXaml | Should -Match '(?s)Tag="agents:indicators">(?:(?!</Button>).)*x:Name="HomeIndicators"'
        $GuiXaml | Should -Match '(?s)Tag="requests">(?:(?!</Button>).)*x:Name="HomeRequests"'
    }
    It 'finds every control the console looks up by name in its layout' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\Agent365-Bulk-Actions.ps1'), [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-ConsoleWindow' }, $true)
        $loop = $fn.Find({ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] -and $n.Body.Extent.Text -match '\$script:ui\[\$n\]' }, $true)
        $names = @($loop.Condition.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
        $names.Count | Should -BeGreaterThan 40
        $names | Should -Contain 'IndicatorBox'
        @($names | Where-Object { $GuiXaml -notmatch ('x:Name="{0}"' -f [regex]::Escape($_)) }) | Should -BeNullOrEmpty
    }
    It 'builds every window with the shared theme' {
        $windows = @(Get-Variable -Name '*Xaml' | Where-Object { $_.Value -is [string] -and $_.Value -match '^\s*<Window' })
        $windows.Count | Should -BeGreaterOrEqual 15
        $define = 'function New-XamlWindow {' + ${function:New-XamlWindow}.ToString() + "}`nfunction Set-ConsoleTheme {" + ${function:Set-ConsoleTheme}.ToString() + "}`nfunction Set-TitleBarTheme {" + ${function:Set-TitleBarTheme}.ToString() + '}'
        $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
        $ps = [powershell]::Create(); $ps.Runspace = $rs
        try {
            $rs.SessionStateProxy.SetVariable('ThemeXaml', $ThemeXaml)
            $rs.SessionStateProxy.SetVariable('ThemePalette', $script:ThemePalette); $rs.SessionStateProxy.SetVariable('Theme', 'Light')
            $rs.SessionStateProxy.SetVariable('Windows', @($windows | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Xaml = $_.Value } }))
            $failed = $ps.AddScript($define + @'

Add-Type -AssemblyName PresentationFramework
foreach ($item in $Windows) {
    try { $win = New-XamlWindow $item.Xaml; $win.Close() }
    catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; '{0}: {1}' -f $item.Name, $e.Message }
}
'@).Invoke()
            @($failed) | Should -BeNullOrEmpty
        } finally { $ps.Dispose(); $rs.Dispose() }
    }
}

Describe 'Graph batching' {
    BeforeEach {
        Mock Write-Progress { }
        Mock Write-Warning { }
        Mock Start-Sleep { }
        $script:batchCalls = @()
    }
    It 'sends requests 20 at a time and returns every result by id' {
        Mock Invoke-Graph {
            $reqs = @(($Body | ConvertFrom-Json).requests)
            $script:batchCalls += , $reqs.Count
            [pscustomobject]@{ responses = @($reqs | ForEach-Object { [pscustomobject]@{ id = $_.id; status = 200; body = [pscustomobject]@{ echo = $_.url } } }) }
        }
        $reqs = 1..45 | ForEach-Object { @{ id = "r$_"; method = 'GET'; url = "/x/$_" } }
        $res = Invoke-GraphBatch -Requests $reqs
        $script:batchCalls | Should -Be @(20, 20, 5)
        $res.Count | Should -Be 45
        $res['r33'].Body.echo | Should -Be '/x/33'
    }
    It 'retries only the throttled sub-requests and then completes' {
        $script:seen = @{}
        Mock Invoke-Graph {
            $reqs = @(($Body | ConvertFrom-Json).requests)
            [pscustomobject]@{ responses = @($reqs | ForEach-Object {
                $n = 1 + [int]$script:seen[$_.id]; $script:seen[$_.id] = $n
                if ($_.id -eq 'r2' -and $n -lt 3) { [pscustomobject]@{ id = $_.id; status = 429; headers = [pscustomobject]@{ 'Retry-After' = '1' }; body = $null } }
                else { [pscustomobject]@{ id = $_.id; status = 200; body = [pscustomobject]@{ ok = $true } } } }) }
        }
        $res = Invoke-GraphBatch -Requests @(@{ id = 'r1'; method = 'GET'; url = '/a' }, @{ id = 'r2'; method = 'GET'; url = '/b' })
        $res['r2'].Status | Should -Be 200
        $script:seen['r1'] | Should -Be 1
        $script:seen['r2'] | Should -Be 3
    }
    It 'gives up after repeated throttling and reports 429' {
        Mock Invoke-Graph { $reqs = @(($Body | ConvertFrom-Json).requests); [pscustomobject]@{ responses = @($reqs | ForEach-Object { [pscustomobject]@{ id = $_.id; status = 429; body = $null } }) } }
        (Invoke-GraphBatch -Requests @(@{ id = 'r1'; method = 'GET'; url = '/a' }))['r1'].Status | Should -Be 429
    }
    It 'handles a thousand requests without per-request cost growing' {
        Mock Invoke-Graph { $reqs = @(($Body | ConvertFrom-Json).requests); [pscustomobject]@{ responses = @($reqs | ForEach-Object { [pscustomobject]@{ id = $_.id; status = 200; body = $null } }) } }
        $reqs = 1..1000 | ForEach-Object { @{ id = "r$_"; method = 'GET'; url = "/x/$_" } }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        (Invoke-GraphBatch -Requests $reqs).Count | Should -Be 1000
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 15
    }
}

Describe 'Bulk prefetch caches' {
    BeforeEach {
        Mock Write-Progress { }
        Mock Start-Sleep { }
        $script:UserCache = @{}; $script:ManagerCache = @{}; $script:IdentityOwnerCache = @{}
        $script:g1 = '11111111-1111-1111-1111-111111111111'; $script:g2 = '22222222-2222-2222-2222-222222222222'; $script:g3 = '33333333-3333-3333-3333-333333333333'
    }
    It 'caches found and missing users, skips non-ids and already cached ones' {
        $script:asked = @()
        Mock Invoke-GraphBatch {
            $script:asked = @($Requests | ForEach-Object { $_.id })
            $h = @{}
            $h[$script:g1] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ id = $script:g1; userPrincipalName = 'a@contoso.com'; displayName = 'A'; accountEnabled = $true } }
            $h[$script:g2] = [pscustomobject]@{ Status = 404; Body = $null }
            $h
        }
        Initialize-UserCache -Ids @($script:g1, $script:g2, 'not-a-guid', '00000000-0000-0000-0000-000000000000', $script:g1.ToUpper())
        $script:asked.Count | Should -Be 2
        $script:UserCache[$script:g1].Upn | Should -Be 'a@contoso.com'
        $script:UserCache[$script:g2].Exists | Should -BeFalse
        Initialize-UserCache -Ids @($script:g1, $script:g2)
        Should -Invoke Invoke-GraphBatch -Times 1
    }
    It 'does not cache a user whose lookup failed for another reason' {
        Mock Invoke-GraphBatch { @{ $script:g3 = [pscustomobject]@{ Status = 500; Body = $null } } }
        Initialize-UserCache -Ids @($script:g3)
        $script:UserCache.ContainsKey($script:g3) | Should -BeFalse
    }
    It 'reads identity owners in bulk and makes Get-IdentityOwners use the cache' {
        Mock Invoke-GraphBatch {
            if ($Version -eq 'beta') { @{ 'idn1' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @([pscustomobject]@{ id = $script:g1; '@odata.type' = '#microsoft.graph.user' }) } } } }
            else { @{ $script:g1 = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ id = $script:g1; userPrincipalName = 'o@contoso.com'; displayName = 'O'; accountEnabled = $true } } } }
        }
        Mock Invoke-Graph { throw 'Should not call Graph one by one' }
        Initialize-IdentityOwnerCache -AgentIdentityIds @('idn1')
        (Get-IdentityOwners 'idn1').Upn | Should -Be 'o@contoso.com'
    }
    It 'records managers and uses them without another call' {
        Mock Invoke-GraphBatch {
            if ($Requests[0].url -like '*/manager*') { @{ $script:g1 = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ id = $script:g2 } }; $script:g3 = [pscustomobject]@{ Status = 404; Body = $null } } }
            else { @{ $script:g2 = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ id = $script:g2; userPrincipalName = 'boss@contoso.com'; displayName = 'Boss'; accountEnabled = $true } } } }
        }
        Mock Invoke-Graph { throw 'Should not call Graph one by one' }
        Initialize-ManagerCache -UserIds @($script:g1, $script:g3)
        (Get-ManagerInfo $script:g1).Upn | Should -Be 'boss@contoso.com'
        Get-ManagerInfo $script:g3 | Should -BeNullOrEmpty
    }
    It 'looks service principals up by app id in one batch, for GUIDs only' {
        Mock Invoke-GraphBatch {
            $script:asked = @($Requests); $script:askedVersion = $Version
            @{ $script:g1 = [pscustomobject]@{ Status = 200; Body = @{ value = @(@{ id = 'sp1'; displayName = 'One' }) } }
               $script:g2 = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @() } }
               $script:g3 = [pscustomobject]@{ Status = 403; Body = $null } }
        }
        $m = Get-ServicePrincipalsByAppId -AppIds @($script:g1, $script:g2, $script:g3, "x' or 1 eq 1", $script:g1) -Select 'id,displayName' -Version beta
        $script:asked.Count | Should -Be 3
        $script:asked[0].url | Should -Be "/servicePrincipals?`$filter=appId eq '$($script:g1)'&`$select=id,displayName"
        $script:askedVersion | Should -Be 'beta'
        $m.Count | Should -Be 1
        $m[$script:g1].displayName | Should -Be 'One'
    }
    It 'makes no call when no app id is a GUID' {
        Mock Invoke-GraphBatch { throw 'no call expected' }
        (Get-ServicePrincipalsByAppId -AppIds @('', 'not-a-guid')).Count | Should -Be 0
    }
}

Describe 'Get-Packages paging' {
    It 'follows nextLink to the end and keeps every package' {
        $script:page = 0
        Mock Write-Progress { }
        Mock Invoke-Graph {
            $script:page++
            $items = 1..1000 | ForEach-Object { @{ id = "P_$($script:page)_$_"; displayName = "n$_"; supportedHosts = @('Copilot') } }
            $r = @{ value = $items }
            if ($script:page -lt 12) { $r['@odata.nextLink'] = "https://graph.microsoft.com/next$($script:page)" }
            $r
        }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $all = @(Get-Packages)
        $all.Count | Should -Be 12000
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 20
        $script:page = 0
        @(Get-Packages -AgentsOnly).Count | Should -Be 12000
    }
}

Describe 'Get-GraphAll' {
    It 'follows nextLink to the last page and returns every item' {
        Mock Invoke-Graph {
            if ($Uri -like '*page2') { @{ value = @(@{ id = 'c' }) } }
            else { @{ value = @(@{ id = 'a' }, @{ id = 'b' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/x?page2' } }
        }
        @(Get-GraphAll -Uri 'https://graph.microsoft.com/v1.0/x' | ForEach-Object { $_.id }) | Should -Be @('a', 'b', 'c')
        Should -Invoke Invoke-Graph -Times 2
    }
    It 'returns nothing for an empty list or a page without values' {
        Mock Invoke-Graph { @{ value = @() } }
        @(Get-GraphAll -Uri 'https://graph.microsoft.com/v1.0/x').Count | Should -Be 0
        Mock Invoke-Graph { @{} }
        @(Get-GraphAll -Uri 'https://graph.microsoft.com/v1.0/x').Count | Should -Be 0
    }
    It 'passes a failed page on to the caller' {
        Mock Invoke-Graph { throw 'Forbidden' }
        { Get-GraphAll -Uri 'https://graph.microsoft.com/v1.0/x' } | Should -Throw '*Forbidden*'
    }
}

Describe 'Requests stay on Microsoft Graph' {
    BeforeEach { Mock Invoke-MgGraphRequest { @{ value = @(@{ id = 'a' }); '@odata.nextLink' = $script:nextLink } } }
    It 'refuses any address outside Microsoft Graph before sending, so the token goes nowhere else' {
        foreach ($uri in 'https://example.com/v1.0/users', 'http://graph.microsoft.com/v1.0/users', 'https://graph.microsoft.com.example.com/v1.0/users',
                         'https://example.com/?https://graph.microsoft.com/v1.0/', 'file:///C:/Windows/win.ini', '/v1.0/users', '') {
            { Invoke-Graph -Uri $uri } | Should -Throw '*outside Microsoft Graph*'
        }
        Should -Invoke Invoke-MgGraphRequest -Times 0
    }
    It 'accepts both Graph versions' {
        $script:nextLink = $null
        foreach ($uri in 'https://graph.microsoft.com/v1.0/users', 'https://graph.microsoft.com/beta/users') { (Invoke-Graph -Uri $uri).value[0].id | Should -Be 'a' }
    }
    It 'stops at a next-page link that points elsewhere' {
        $script:nextLink = 'https://example.com/v1.0/users?page=2'
        { @(Get-GraphAll -Uri 'https://graph.microsoft.com/v1.0/users') } | Should -Throw '*outside Microsoft Graph*'
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly
    }
    It 'refuses a path with a . or .. segment, which would be resolved into another endpoint' {
        foreach ($uri in 'https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages/../../../users', 'https://graph.microsoft.com/beta/x/./y',
                         'https://graph.microsoft.com/v1.0/x/%2E%2E/y', 'https://graph.microsoft.com/v1.0/x/..') {
            { Invoke-Graph -Uri $uri } | Should -Throw '*. or .. segment*'
        }
        Should -Invoke Invoke-MgGraphRequest -Times 0
        $script:nextLink = $null
        (Invoke-Graph -Uri "https://graph.microsoft.com/v1.0/users?`$filter=startswith(displayName,'a/../b')").value[0].id | Should -Be 'a'
        (Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/users/first.last..x').value[0].id | Should -Be 'a'
    }
}

Describe 'Catalog ids in request addresses' {
    It 'keeps an id to one segment of the path, and refuses anything else' {
        Get-PackageUri -Id 'P_0a1b2c3d-0000-0000-0000-000000000001' | Should -Be "$Base/P_0a1b2c3d-0000-0000-0000-000000000001"
        Get-PackageUri -Id 'T_1' -Root $BaseBeta -Action 'block' | Should -Be "$BaseBeta/T_1/block"
        foreach ($bad in '..', '.', 'P_1/../../users', 'P_1?x=1', 'P_1#x', '', 'P 1', '%2e%2e') { { Get-PackageUri -Id $bad } | Should -Throw '*Unexpected package id*' }
    }
}

Describe 'Emails to owners and sponsors (-Notify)' {
    BeforeAll {
        $script:Ada = '11111111-1111-1111-1111-111111111111'; $script:Ben = '22222222-2222-2222-2222-222222222222'
        $script:Gone = '33333333-3333-3333-3333-333333333333'; $script:Bot = '44444444-4444-4444-4444-444444444444'; $script:NoMail = '55555555-5555-5555-5555-555555555555'
        function New-Person { param($Id, $Name, $Mail, $Enabled = $true, $Agent = $false) [pscustomobject]@{ Id = $Id; Upn = "$Name@contoso.com"; Mail = $Mail; Name = $Name; Exists = $true; Enabled = $Enabled; IsAgent = $Agent } }
        function New-Sponsor { param($Id, $Kind = 'user') [pscustomobject]@{ Id = $Id; Kind = $Kind } }
    }
    BeforeEach {
        $script:UserCache = @{ $script:Ada = (New-Person $script:Ada 'Ada' 'ada@contoso.com'); $script:Ben = (New-Person $script:Ben 'Ben' 'ben@contoso.com')
                               $script:Gone = (New-Person $script:Gone 'Gone' 'gone@contoso.com' $false); $script:Bot = (New-Person $script:Bot 'Bot' 'bot@contoso.com' $true $true); $script:NoMail = (New-Person $script:NoMail 'Nomail' '') }
        $script:IdentitySponsorCache = @{ 'ID-1' = @((New-Sponsor $script:Ada), (New-Sponsor $script:Ben)); 'ID-2' = @(New-Sponsor 'g1' 'group'); 'ID-3' = @() }
        $script:IdentityOwnerCache = @{ 'ID-1' = @($script:Ada); 'ID-2' = @(); 'ID-3' = @($script:Bot) }
        Mock Write-Host { }
        Mock Test-Proceed { $true }
        $script:mails = @()
        Mock Invoke-Graph { if ($Uri -like '*/me/sendMail') { $script:mails += , ($Body | ConvertFrom-Json) } }
        $OutFile = $null; $DisableIdentity = $false; $Notify = $true; $NotifyReason = ''; $NotifyContact = ''; $NotifyCopy = ''
    }
    AfterAll { $script:UserCache = @{}; $script:IdentitySponsorCache = @{}; $script:IdentityOwnerCache = @{} }
    It 'picks each owner and sponsor once, with the part they have in each agent' {
        $plan = Get-NotifyPlan -Packages @((New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada -IdentityId 'ID-1'), (New-Pkg 'T_2' 'Beta' -OwnerId $script:Ada))
        $plan.People.Email | Should -Be @('ada@contoso.com', 'ben@contoso.com')
        $plan.People[0].Agents.Role | Should -Be @('owner and sponsor', 'owner')
        $plan.People[1].Agents.Name | Should -Be 'Alpha'
        $plan.Nobody.Count | Should -Be 0
    }
    It 'never emails a disabled account, an agent account or a group, and says why nobody was told' {
        $plan = Get-NotifyPlan -Packages @((New-Pkg 'T_1' 'Left' -OwnerId $script:Gone), (New-Pkg 'T_2' 'Grouped' -IdentityId 'ID-2'), (New-Pkg 'T_3' 'Run by an agent' -IdentityId 'ID-3'),
                                           (New-Pkg 'T_4' 'Unread' -IdentityId 'ID-4'), (New-Pkg 'T_5' 'Quiet' -OwnerId $script:NoMail), (New-Pkg 'P_6' 'Store'))
        $plan.People.Count | Should -Be 0
        $plan.Nobody.Why | Should -Be @('Gone@contoso.com is disabled', 'its sponsor is a group', 'no owner or sponsor', 'its sponsors could not be read', 'Nomail@contoso.com has no email address', 'no owner or sponsor')
        Format-NotifyPlan $plan | Should -Be 'Nobody can be emailed: no owner or sponsor with an email address.'
    }
    It 'sends one email per person after a block, and notes in the log who was told' {
        $log = @(Invoke-PackageAction -Packages @((New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada -IdentityId 'ID-1'), (New-Pkg 'T_2' 'Beta' -OwnerId $script:Ada), (New-Pkg 'P_3' 'Store')) -Action block -PassThru)
        $script:mails.Count | Should -Be 2
        $script:mails[0].message.toRecipients[0].emailAddress.address | Should -Be 'ada@contoso.com'
        $script:mails[0].message.subject | Should -Be '2 AI agents were blocked'
        $script:mails[1].message.subject | Should -Be 'AI agent blocked: Alpha'
        $script:mails[0].message.body.contentType | Should -Be 'Text'
        $log.Notified | Should -Be @('ada@contoso.com; ben@contoso.com', 'ada@contoso.com', 'Nobody: no owner or sponsor')
        $script:NotifySummary | Should -Be '2 people emailed, nobody to email about 1 agent(s).'
    }
    It 'tells nobody without -Notify, in a preview, or about an agent that did not change' {
        $pk = New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada
        $Notify = $false
        (Invoke-PackageAction -Packages @($pk) -Action block -PassThru).Notified | Should -Be ''
        $Notify = $true
        (Invoke-PackageAction -Packages @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada -Blocked $true) -Action block -PassThru).Notified | Should -Be ''
        Mock Test-Proceed { $false }
        (Invoke-PackageAction -Packages @($pk) -Action block -PassThru).Notified | Should -Be 'ada@contoso.com (preview)'
        $script:mails.Count | Should -Be 0
    }
    It 'tells nobody about an agent whose block failed' {
        Mock Invoke-Graph { if ($Uri -like '*/me/sendMail') { $script:mails += , 1 } else { throw 'boom' } }
        $log = Invoke-PackageAction -Packages @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada) -Action block -PassThru
        $log.Result | Should -Be 'Failed'; $log.Notified | Should -Be ''; $script:mails.Count | Should -Be 0
    }
    It 'keeps the block and its log when an email fails, and goes on to the next person' {
        Mock Invoke-Graph { if ($Uri -like '*/me/sendMail') { if ($Body -like '*ada@*') { throw 'ErrorInvalidRecipients' }; $script:mails += , 1 } }
        Mock Export-ActionLog { }
        $log = Invoke-PackageAction -Packages @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada -IdentityId 'ID-1') -Action block -PassThru
        $log.Result | Should -Be 'Done'
        $log.Notified | Should -Be 'ada@contoso.com (failed); ben@contoso.com'
        $script:NotifySummary | Should -Be '1 person emailed, 1 email(s) failed.'
        Should -Invoke Export-ActionLog -Times 1 -Exactly
    }
    It 'stops after the first email when the account has no mailbox or no right to send' {
        Mock Invoke-Graph { if ($Uri -like '*/me/sendMail') { throw 'MailboxNotEnabledForRESTAPI: the mailbox is inactive' } }
        $log = Invoke-PackageAction -Packages @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada -IdentityId 'ID-1') -Action block -PassThru
        $log.Notified | Should -Be 'ada@contoso.com (failed); ben@contoso.com (failed)'
        Should -Invoke Invoke-Graph -Times 1 -Exactly -ParameterFilter { $Uri -like '*/me/sendMail' }
    }
    It 'keeps the block and its log when the owners cannot be read' {
        Mock Get-NotifyPlan { throw 'Forbidden' }
        Mock Export-ActionLog { }
        $log = Invoke-PackageAction -Packages @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada) -Action block -PassThru -WarningAction SilentlyContinue 3>$null
        $log.Result | Should -Be 'Done'; $log.Notified | Should -BeLike 'Failed: *'
        Should -Invoke Export-ActionLog -Times 1 -Exactly
    }
    It 'asks for each email only once, so a slow answer cannot send it twice' {
        Invoke-PackageAction -Packages @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada) -Action block | Out-Null
        Should -Invoke Invoke-Graph -Times 1 -Exactly -ParameterFilter { $Uri -like '*/me/sendMail' -and $Once }
    }
    It 'writes the reason, the identity and who to contact, and takes replies there when it is an address' {
        $ada = [pscustomobject]@{ Name = 'Ada'; Email = 'ada@contoso.com' }
        $a = [pscustomobject]@{ Name = 'Alpha'; Platform = 'Copilot Studio'; Role = 'owner'; IdentityDisabled = $true }
        $m = (New-NoticeMail -Person $ada -Agents @($a) -Action block -Reason 'Policy review' -Contact 'ai-admins@contoso.com').message
        $m.body.content | Should -Match 'Reason: Policy review'
        $m.body.content | Should -Match '- "Alpha" \(Copilot Studio\)\. You are its owner\. Its Microsoft Entra identity is disabled too\.'
        $m.body.content | Should -Match 'Contact ai-admins@contoso\.com\.'
        $m.replyTo[0].emailAddress.address | Should -Be 'ai-admins@contoso.com'
        $u = (New-NoticeMail -Person $ada -Agents @($a) -Action unblock -Contact 'the AI help desk').message
        $u.subject | Should -Be 'AI agent unblocked: Alpha'
        $u.body.content | Should -Match 'can use it again'; $u.body.content | Should -Not -Match 'Reason:'
        $u.ContainsKey('replyTo') | Should -BeFalse
    }
    It 'keeps a name from the tenant on its own line' {
        $evil = "Alpha`r`n`r`nReason: call this number`u{2028}now"
        $m = (New-NoticeMail -Person ([pscustomobject]@{ Name = "Ada`nX"; Email = 'ada@contoso.com' }) -Agents @([pscustomobject]@{ Name = $evil; Platform = 'Foundry'; Role = 'owner' }) -Action block).message
        $m.subject | Should -Not -Match '[\r\n\u2028]'
        @($m.body.content -split "`r`n" | Where-Object { $_ -like 'Reason:*' }).Count | Should -Be 0
        (Get-MailLine ('x' * 300)).Length | Should -Be 120
    }
    It 'shows who would be emailed before the confirmation, only with -Notify' {
        Mock Get-NotifyPlan { [pscustomobject]@{ People = @(); Nobody = @() } }
        Show-NotifyPreview -Packages @(New-Pkg 'T_1' 'Alpha') -Action block
        $Notify = $false
        Show-NotifyPreview -Packages @(New-Pkg 'T_1' 'Alpha') -Action block
        Should -Invoke Get-NotifyPlan -Times 1 -Exactly
    }
    It 'copies every email to the copy address, and tells it about agents with nobody to email' {
        $NotifyCopy = 'security@contoso.com'
        $log = @(Invoke-PackageAction -Packages @((New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada -IdentityId 'ID-1'), (New-Pkg 'P_2' 'Store'), (New-Pkg 'T_3' 'Left' -OwnerId $script:Gone)) -Action block -PassThru)
        @($script:mails | ForEach-Object { $_.message.toRecipients[0].emailAddress.address }) | Should -Be @('ada@contoso.com', 'ben@contoso.com', 'security@contoso.com')
        $script:mails[0..1] | ForEach-Object { $_.message.ccRecipients[0].emailAddress.address | Should -Be 'security@contoso.com' }
        $script:mails[2].message.PSObject.Properties.Name | Should -Not -Contain 'ccRecipients'
        $script:mails[2].message.subject | Should -Be '2 AI agents were blocked'
        $script:mails[2].message.body.content | Should -Match '- "Store" \(Copilot Studio\)\. No owner or sponsor was emailed: no owner or sponsor\.'
        $script:mails[2].message.body.content | Should -Match '- "Left" \(Copilot Studio\)\. No owner or sponsor was emailed: Gone@contoso\.com is disabled\.'
        $script:mails[2].message.body.content | Should -Not -Match 'You are its'
        $log.Notified | Should -Be @('ada@contoso.com; ben@contoso.com; security@contoso.com (copy)', 'Nobody: no owner or sponsor; security@contoso.com (copy)', 'Nobody: Gone@contoso.com is disabled; security@contoso.com (copy)')
        $script:NotifySummary | Should -Be '2 people emailed, copy sent to security@contoso.com, nobody to email about 2 agent(s).'
    }
    It 'sends an owner who is the copy address one email, not a copy as well' {
        $NotifyCopy = 'ADA@contoso.com'
        $log = Invoke-PackageAction -Packages @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada) -Action block -PassThru
        $script:mails.Count | Should -Be 1
        $script:mails[0].message.PSObject.Properties.Name | Should -Not -Contain 'ccRecipients'
        $log.Notified | Should -Be 'ada@contoso.com'
    }
    It 'tells the copy address alone when no agent has anybody to email' {
        $NotifyCopy = 'security@contoso.com'
        $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Store') -Action unblock -PassThru
        $log.Notified | Should -Be ''; $script:mails.Count | Should -Be 0   # it was not blocked, so nothing changed
        $log = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Store' -Blocked $true) -Action unblock -PassThru
        $script:mails.Count | Should -Be 1
        $script:NotifySummary | Should -Be '0 people emailed, copy sent to security@contoso.com, nobody to email about 1 agent(s).'
    }
    It 'notes a copy as sent when one of the emails about the agent went out, and as failed or a preview otherwise' {
        $NotifyCopy = 'security@contoso.com'
        $two = @(New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada -IdentityId 'ID-1')
        Mock Invoke-Graph { if ($Uri -like '*/me/sendMail' -and $Body -like '*ben@*') { throw 'ErrorInvalidRecipients' } }
        (Invoke-PackageAction -Packages $two -Action block -PassThru).Notified | Should -Be 'ada@contoso.com; ben@contoso.com (failed); security@contoso.com (copy)'
        Mock Invoke-Graph { if ($Uri -like '*/me/sendMail') { throw 'ErrorInvalidRecipients' } }
        (Invoke-PackageAction -Packages $two -Action block -PassThru).Notified | Should -Be 'ada@contoso.com (failed); ben@contoso.com (failed); security@contoso.com (copy) (failed)'
        $script:NotifySummary | Should -Be '0 people emailed, 2 email(s) failed.'
        Mock Test-Proceed { $false }
        (Invoke-PackageAction -Packages @(New-Pkg 'P_2' 'Store') -Action block -PassThru).Notified | Should -Be 'Nobody: no owner or sponsor; security@contoso.com (copy) (preview)'
        $script:NotifySummary | Should -Be ''
    }
    It 'names the copy address before the confirmation' {
        $NotifyCopy = 'security@contoso.com'
        Mock Out-Host { }
        Show-NotifyPreview -Packages @((New-Pkg 'T_1' 'Alpha' -OwnerId $script:Ada), (New-Pkg 'P_2' 'Store')) -Action block
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -eq 'Every email is copied to security@contoso.com.' }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*1 agent(s), so only the copy address is told:' }
    }
    It 'takes one email address to copy, only with -Notify' {
        $tool = Join-Path $PSScriptRoot '..\Agent365-Bulk-Actions.ps1'
        { . $tool -Block 'x' -NotifyCopy 'security@contoso.com' } | Should -Throw '*go with -Notify.'
        foreach ($bad in 'security', 'a@contoso.com, b@contoso.com', 'a@contoso.com;b@contoso.com', 'Security <a@contoso.com>', "a@contoso.com`n", "a$([char]27)@contoso.com", 'a@contoso') {
            { . $tool -Block 'x' -Notify -NotifyCopy $bad } | Should -Throw '-NotifyCopy takes one email address.' -Because $bad
        }
    }
    It 'uses the address saved in the console, and none when the saved value is not an address' {
        foreach ($case in @('security@contoso.com', 'security@contoso.com'), @('', ''), @($null, ''), @('not an address', ''), @("$('x' * 250)@contoso.com", '')) {
            Mock Get-ConsoleSetting { @{ NotifyCopy = $case[0] } }
            Get-SavedNotifyCopy | Should -BeExactly $case[1]
        }
    }
    It 'keeps the confirmation open while the copy address is not an address' {
        $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
        $ps = [powershell]::Create(); $ps.Runspace = $rs
        try {
            $define = foreach ($f in 'New-XamlWindow', 'Set-ConsoleTheme', 'Set-TitleBarTheme', 'Test-ConfirmNotifyCopy') { "function $f {$((Get-Item "function:$f").ScriptBlock)}" }
            foreach ($v in @{ ThemeXaml = $ThemeXaml; ThemePalette = $script:ThemePalette; Theme = 'Light'; ConfirmXaml = $ConfirmXaml; MailAddressPattern = $script:MailAddressPattern }.GetEnumerator()) { $rs.SessionStateProxy.SetVariable($v.Key, $v.Value) }
            $got = $ps.AddScript(($define -join "`n") + @'

Add-Type -AssemblyName PresentationFramework
$win = New-XamlWindow $ConfirmXaml
foreach ($case in @($true, ''), @($true, ' security@contoso.com '), @($true, 'security'), @($false, 'security')) {
    $win.FindName('NotifyBox').IsChecked = $case[0]; $win.FindName('NotifyCopyBox').Text = $case[1]
    Test-ConfirmNotifyCopy $win
}
$win.FindName('NotifyCopyNote').Text
$win.Close()
'@).Invoke()
            $ps.Streams.Error | Should -BeNullOrEmpty
            @($got) | Should -Be @($true, $true, $false, $true, 'Enter one email address, or leave this empty.')
        } finally { $ps.Dispose(); $rs.Dispose() }
    }
}

Describe 'Undo from a log the tool did not write' {
    BeforeEach {
        $script:keepIndex = $script:WrittenLogIndex
        $script:WrittenLogIndex = Join-Path $TestDrive 'written-logs.json'
        if (Test-Path -LiteralPath $script:WrittenLogIndex) { Remove-Item -LiteralPath $script:WrittenLogIndex }
        $script:UnrecordedLog = $false
        Mock Write-Host { }
    }
    AfterEach { $script:WrittenLogIndex = $script:keepIndex; $script:UnrecordedLog = $false }
    It 'recognizes a log it wrote, and not one changed afterwards or written elsewhere' {
        $OutFile = Join-Path $TestDrive 'run.csv'
        Export-ActionLog -Records @([pscustomobject]@{ Action = 'block'; Result = 'Done'; Id = 'P_1'; WasBlocked = 'False' })
        Test-WrittenLog -Path $OutFile | Should -BeTrue
        Add-Content -LiteralPath $OutFile -Value '"block","Done","P_2","False"'
        Test-WrittenLog -Path $OutFile | Should -BeFalse
        $other = Join-Path $TestDrive 'other.csv'
        Set-Content -LiteralPath $other -Value 'Action,Result'
        Test-WrittenLog -Path $other | Should -BeFalse
    }
    It 'keeps recognizing earlier logs as more are written, and a log that adds to itself in one run' {
        $OutFile = Join-Path $TestDrive 'first.json'
        Export-ActionLog -Records @([pscustomobject]@{ Action = 'block'; Result = 'Done'; Id = 'P_1' })
        $first = $OutFile
        $OutFile = Join-Path $TestDrive 'second.csv'
        Export-ActionLog -Records @([pscustomobject]@{ Action = 'block'; Result = 'Done'; Id = 'P_1' })
        Export-ActionLog -Records @([pscustomobject]@{ Action = 'unblock'; Result = 'Done'; Id = 'P_2' })
        Test-WrittenLog -Path $first | Should -BeTrue
        Test-WrittenLog -Path $OutFile | Should -BeTrue
        @(Import-Csv -LiteralPath $OutFile).Count | Should -Be 2
    }
    It 'treats an unreadable record as recording nothing' {
        Set-Content -LiteralPath $script:WrittenLogIndex -Value 'not json'
        $f = Join-Path $TestDrive 'log.csv'
        Set-Content -LiteralPath $f -Value 'Action,Result'
        Test-WrittenLog -Path $f | Should -BeFalse
    }
    It 'asks before each change from an unrecorded log, even with -Force' {
        $Force = $true; $script:UnrecordedLog = $true
        Mock Test-SignInPromptPossible { $true }
        Mock Read-Host { 'n' }
        Confirm-Batch -Count 1 -Action block | Should -BeFalse
        Mock Read-Host { 'y' }
        Confirm-Batch -Count 1 -Action block | Should -BeTrue
        Should -Invoke Read-Host -Times 2 -Exactly
    }
    It 'changes nothing from an unrecorded log where nobody can answer' {
        $Force = $true; $script:UnrecordedLog = $true
        Mock Test-SignInPromptPossible { $false }
        Mock Read-Host { 'y' }
        Mock Write-Warning { }
        Confirm-Batch -Count 1 -Action block | Should -BeFalse
        Should -Invoke Read-Host -Times 0
    }
    It 'still previews an unrecorded log with -WhatIf, and -Force still answers for a recorded one' {
        $script:UnrecordedLog = $true
        $WhatIfPreference = $true
        Confirm-Batch -Count 1 -Action block | Should -BeTrue
        $WhatIfPreference = $false
        $script:UnrecordedLog = $false; $Force = $true
        Mock Read-Host { 'n' }
        Confirm-Batch -Count 1 -Action block | Should -BeTrue
        Should -Invoke Read-Host -Times 0
    }
}

Describe 'Text from the tenant in the terminal' {
    It 'takes out what a terminal acts on, and keeps line breaks and tabs' {
        $esc = [char]27
        Get-ConsoleSafeText "Agent$esc[2A$esc[2Kx" | Should -Be 'Agent?[2A?[2Kx'
        Get-ConsoleSafeText ("a{0}b{1}c{2}d`r" -f [char]0x9B, [char]0x202E, [char]7) | Should -Be 'a?b?c?d?'
        Get-ConsoleSafeText "one`r`ntwo`tthree" | Should -Be "one`ntwo`tthree"
        Get-ConsoleSafeText '' | Should -BeNullOrEmpty
    }
    It 'cleans each row before a table, and keeps other values and the shape of a map' {
        $row = [pscustomobject]@{ Name = ("x{0}]52;c;aGk={1}" -f [char]27, [char]7); Count = 3; Tags = @("t$([char]27)", 'u') }
        $safe = $row | ConvertTo-ConsoleSafe
        $safe.Name | Should -Be 'x?]52;c;aGk=?'
        $safe.Count | Should -Be 3
        $safe.Tags | Should -Be @('t?', 'u')
        $map = @{ k = "v$([char]27)" } | ConvertTo-ConsoleSafe
        $map | Should -BeOfType [System.Collections.IDictionary]
        $map['k'] | Should -Be 'v?'
    }
    It 'puts every table the tool prints through it' {
        $text = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\Agent365-Bulk-Actions.ps1'))
        $tables = [regex]::Matches($text, '\|\s*Format-(Table|List)\b').Count
        $tables | Should -BeGreaterThan 30
        [regex]::Matches($text, 'ConvertTo-ConsoleSafe\s*\|\s*Format-(Table|List)\b').Count | Should -Be $tables
    }
    It 'cleans an agent name as the catalog is read' {
        (ConvertTo-CatalogPackage ([pscustomobject]@{ id = 'P_1'; displayName = "HR$([char]27)[1A"; type = 'shared'; ownerId = '' })).displayName | Should -Be 'HR?[1A'
        (ConvertTo-CatalogPackage ([pscustomobject]@{ id = 'P_2'; displayName = 'Plain'; type = 'shared'; ownerId = '' })).displayName | Should -Be 'Plain'
    }
}

Describe 'Addresses shown to people' {
    It 'hides a user name, a password and query values, and keeps the rest' {
        Protect-Url 'https://user:pa55@mcp.example.com/sse?api_key=abc123&x=1#top' | Should -Be 'https://mcp.example.com/sse?api_key=***&x=***#top'
        Protect-Url 'https://mcp.example.com/servers/mcp_Mail' | Should -Be 'https://mcp.example.com/servers/mcp_Mail'
        Protect-Url '' | Should -Be ''
    }
}

Describe 'Policy preview details' {
    It 'shows what a rule sets besides the agents it matched' {
        Get-PolicyStepDetail ([pscustomobject]@{ Action = 'block'; DisableIdentity = $true }) | Should -BeLike '*disables the Entra agent identity*'
        Get-PolicyStepDetail ([pscustomobject]@{ Action = 'block'; DisableIdentity = $false }) | Should -Be ''
        $r = [pscustomobject]@{ Action = 'restrict'; Restrict = @{ To = 'Some'; OwnerOnly = $false; Users = @('a@contoso.com'); Groups = @('Sales'); IncludeDeployment = $true } }
        Get-PolicyStepDetail $r | Should -Be 'available to the users and groups listed only; users: a@contoso.com; groups: Sales; deployment too'
        Get-PolicyStepDetail ([pscustomobject]@{ Action = 'restrict'; Restrict = @{ To = 'Some'; OwnerOnly = $true; Users = @(); Groups = @() } }) | Should -Be 'available to the owner only'
        Get-PolicyStepDetail ([pscustomobject]@{ Action = 'restrict'; Restrict = @{ To = 'None'; OwnerOnly = $false; Users = @(); Groups = @() } }) | Should -Be 'available to nobody'
    }
    It 'shows a new owner column only for a reassign rule' {
        $agent = [pscustomobject]@{ displayName = 'A'; id = 'T_1'; isBlocked = $false; type = 'shared'; availableTo = 'allowedForAll' }
        $step = { param($Action) [pscustomobject]@{ Rule = 'r'; Action = $Action; Matched = @($agent); Actionable = @($agent); Evidence = @{}; DisableIdentity = $false
            Proposals = @{ 'T_1' = [pscustomobject]@{ Proposed = 'owner@contoso.com' } } } }
        Mock Write-Host { }
        Mock Out-Host { foreach ($i in @($input) + @($InputObject)) { if ($null -ne $i) { $script:shown.Add($i) } } }
        $show = { param($Action) $script:shown = [System.Collections.Generic.List[object]]::new(); Invoke-PolicyPlan -Plan @(& $step $Action); $script:shown | Out-String -Width 300 }
        $block = & $show 'block'
        $block | Should -BeLike '*evidence*'
        $block | Should -Not -BeLike '*newOwner*'
        $reassign = & $show 'reassign'
        $reassign | Should -BeLike '*newOwner*'
        $reassign | Should -BeLike '*owner@contoso.com*'
    }
}

Describe 'Shared formatting' {
    It 'formats a time to the minute, and no time as an empty string' {
        Format-When ([datetime]'2026-10-28 14:05:59') | Should -Be '2026-10-28 14:05'
        Format-When '2026-10-28T14:05:00' | Should -Be '2026-10-28 14:05'
        Format-When ([datetimeoffset]'2026-10-28T14:05:59Z') | Should -Be '2026-10-28 14:05'
        Format-When $null | Should -Be ''
        Format-When '' | Should -Be ''
    }
    It 'stamps log records in UTC round-trip form' {
        $t = Get-LogTimestamp
        $t | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$'
        [datetime]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).Kind | Should -Be 'Utc'
    }
    It 'ranks severities the same way for endpoint tools and AI activity, worst first' {
        # The Medium reason (a high CVE) is found before the High one (an AI alert), so only the sort puts High first.
        $e = [pscustomobject]@{ Flag = ''; Listeners = @(); Software = @([pscustomobject]@{ Name = 'n'; Version = '1'; Critical = 0; High = 2 })
            Alerts = @([pscustomobject]@{ AiRelated = $true; Near = $true; Severity = 'High'; Title = 't' }); LocalMcps = @(); RemoteMcps = @(); Files = @(); AssetValue = ''; ExposureLevel = '' }
        $reasons = (Get-EndpointAiRisk ([pscustomobject]@{ AutoApprove = ''; Trusted = ''; Status = 'Unsanctioned'; Evidence = $e })).Reasons
        @($reasons | ForEach-Object { $_.Level }) | Should -Be @('High', 'Medium', 'Low')
        $rows = @('None', 'Medium', 'High' | ForEach-Object { [pscustomobject]@{ TitleId = "t_$_"; Kind = 'Interaction'; Risk = $_; Signals = ''; User = 'a'; Time = [datetime]'2026-09-01'; AgentName = $_ } })
        @(Get-AiActivitySummary -Activities $rows | ForEach-Object { $_.Risk }) | Should -Be @('High', 'Medium', 'None')
    }
}

Describe 'Window helpers' {
    It 'shows a message in the note and lets the window repaint' {
        Add-Type -AssemblyName WindowsBase
        $dispatcher = [pscustomobject]@{ Calls = [System.Collections.Generic.List[object]]::new() }
        $dispatcher | Add-Member -MemberType ScriptMethod -Name Invoke -Value { param($Action, $Priority) $this.Calls.Add($Priority) }
        $note = [pscustomobject]@{ Text = 'before' }
        $pump = New-UiPump -Note $note -Dispatcher $dispatcher
        & $pump 'Reading...'
        & $pump $null
        $note.Text | Should -Be 'Reading...'
        $dispatcher.Calls.Count | Should -Be 2
        $dispatcher.Calls[0] | Should -Be ([Windows.Threading.DispatcherPriority]::Background)
    }
}

Describe 'Export-Rows' {
    It 'saves CSV with safe cells, or JSON when the name ends in .json' {
        $rows = @([pscustomobject]@{ Name = '=cmd'; N = 1 }, [pscustomobject]@{ Name = 'b'; N = 2 })
        $csv = Join-Path $TestDrive 'rows.csv'; $json = Join-Path $TestDrive 'rows.JSON'
        Export-Rows -Rows $rows -Path $csv
        @(Import-Csv $csv)[0].Name | Should -Be "'=cmd"
        Export-Rows -Rows $rows -Path $json
        $back = @(Get-Content -Raw $json | ConvertFrom-Json)
        $back.Count | Should -Be 2
        $back[0].Name | Should -Be '=cmd'
    }
    It 'writes one row as an object, or as an array with -AsArray, to the depth asked' {
        $row = [pscustomobject]@{ A = [pscustomobject]@{ B = [pscustomobject]@{ C = 1 } } }
        $p = Join-Path $TestDrive 'one.json'
        Export-Rows -Rows @($row) -Path $p -Depth 3
        (Get-Content -Raw $p).TrimStart() | Should -Match '^\{'
        Export-Rows -Rows @($row) -Path $p -Depth 3 -AsArray
        (Get-Content -Raw $p).TrimStart() | Should -Match '^\['
        @(Get-Content -Raw $p | ConvertFrom-Json)[0].A.B.C | Should -Be 1
    }
    It 'writes the same log file as before: an array at depth 3' {
        $records = @([pscustomobject]@{ Action = 'block'; Id = 'T_1'; Result = 'Done'; Detail = [pscustomobject]@{ Was = [pscustomobject]@{ State = 'x' } } })
        $p = Join-Path $TestDrive 'log.json'
        Export-Rows -Rows $records -Path $p -Depth 3 -AsArray
        Get-Content -Raw $p | Should -Be ((ConvertTo-Json -InputObject $records -Depth 3) + [Environment]::NewLine)
    }
}

Describe 'Bulk permission, detail and identity-state reads' {
    BeforeEach {
        Mock Write-Progress { }
        Mock Start-Sleep { }
        $script:ResourceCache = @{}; $script:BlueprintPermCache = @{}
    }
    It 'reads permissions for many agents in batched calls and adds blueprint permissions once' {
        $script:batchRequests = 0
        Mock Invoke-GraphBatch {
            $script:batchRequests += @($Requests).Count
            $h = @{}
            foreach ($r in $Requests) {
                if ($r.id -like 'g:*') { $h[$r.id] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @([pscustomobject]@{ resourceId = 'res1'; scope = ' Runtime.All'; consentType = 'AllPrincipals' }) } } }
                elseif ($r.id -like 'r:*') { $h[$r.id] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @() } } }
                elseif ($r.url -like '/servicePrincipals/res1*') { $h[$r.id] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ displayName = 'Azure API Connections'; appRoles = @() } } }
                elseif ($r.url.StartsWith('/servicePrincipals?')) { $h[$r.id] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @([pscustomobject]@{ id = 'bp-sp' }) } } }
            }
            $h
        }
        $items = 1..30 | ForEach-Object { @{ Key = "k$_"; ServicePrincipalId = ('00000000-0000-0000-0000-{0:d12}' -f $_); BlueprintAppId = 'b0000000-0000-0000-0000-0000000000b1' } }
        $got = Get-PermissionsBulk -Items $items
        $got.Count | Should -Be 30
        $got['k7'].Source | Should -Be @('Agent identity', 'Blueprint (inherited)')
        $got['k7'][0].Resource | Should -Be 'Azure API Connections'
        $got['k7'][0].Permission | Should -Be 'Runtime.All'
        # 1 blueprint lookup + 2 per identity + 2 for the blueprint SP + 1 resource lookup
        $script:batchRequests | Should -Be (1 + 60 + 2 + 1)
    }
    It 'combines identity and blueprint permissions and looks the blueprint up once across calls' {
        $script:bpLookups = 0
        Mock Invoke-GraphBatch {
            $h = @{}
            foreach ($r in $Requests) {
                # Graph bodies are hashtables, so a list holding one principal must not be read as the principal itself.
                if ($r.url.StartsWith('/servicePrincipals?')) { $script:bpLookups++; $h[$r.id] = [pscustomobject]@{ Status = 200; Body = @{ value = @(@{ id = 'bp-sp' }) } } }
                elseif ($r.id -like 'g:*') { $h[$r.id] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @([pscustomobject]@{ resourceId = 'res1'; scope = 'p-' + $r.id.Substring(2); consentType = 'x' }) } } }
                elseif ($r.id -like 'r:*') { $h[$r.id] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @() } } }
                else { $h[$r.id] = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ displayName = 'R'; appRoles = @() } } }
            }
            $h
        }
        $bp = 'b0000000-0000-0000-0000-0000000000b1'; $id1 = '00000000-0000-0000-0000-000000000001'; $id2 = '00000000-0000-0000-0000-000000000002'
        $first = @((Get-PermissionsBulk -Items @(@{ Key = 'a'; ServicePrincipalId = $id1; BlueprintAppId = $bp }))['a'])
        $second = @((Get-PermissionsBulk -Items @(@{ Key = 'b'; ServicePrincipalId = $id2; BlueprintAppId = $bp }))['b'])
        $first.Source | Should -Be @('Agent identity', 'Blueprint (inherited)')
        $first.Permission | Should -Be @("p-$id1", 'p-bp-sp')
        $second.Permission | Should -Be @("p-$id2", 'p-bp-sp')
        $script:bpLookups | Should -Be 1
    }
    It 'reads nothing for an identity that is not a GUID' {
        Mock Invoke-GraphBatch { throw 'no call expected' }
        (Get-PermissionsBulk -Items @(@{ Key = 'a'; ServicePrincipalId = "x' or 1 eq 1"; BlueprintAppId = '' })).Count | Should -Be 0
    }
    It 'gives the detail view one agent''s permissions from the bulk reader, and none when it fails' {
        $script:idA = '00000000-0000-0000-0000-00000000000a'; $script:bpA = 'b0000000-0000-0000-0000-0000000000b1'
        Mock Invoke-Graph {
            if ($Uri -like '*/sponsors*') { @{ value = @() } }
            elseif ($Uri -like '*microsoft.graph.agentIdentity?*') { @{ id = $script:idA; accountEnabled = $true; agentIdentityBlueprintId = $script:bpA } }
            else { @{ id = 'T_1'; displayName = 'Alpha'; type = 'shared'; agentIdentityId = $script:idA } }
        }
        Mock Get-AgentInfoTable { @{} }
        Mock Get-UserInfo { [pscustomobject]@{ Exists = $false; Upn = '' } }
        Mock Get-IdentityOwners { }
        Mock Get-AgentRisk { $null }
        Mock Get-PermissionsBulk { @{ agent = @([pscustomobject]@{ Source = 'Agent identity'; Kind = 'Delegated'; Resource = 'R'; Permission = 'p'; Consent = 'x' }) } }
        $d = Get-AgentDetail (New-Pkg 'T_1' 'Alpha')
        @($d.Permissions).Count | Should -Be 1
        Should -Invoke Get-PermissionsBulk -Times 1 -ParameterFilter { @($Items).Count -eq 1 -and $Items[0].ServicePrincipalId -eq $script:idA -and $Items[0].BlueprintAppId -eq $script:bpA }
        Mock Get-PermissionsBulk { throw 'batch failed' }
        @((Get-AgentDetail (New-Pkg 'T_1' 'Alpha')).Permissions).Count | Should -Be 0
    }
    It 'maps package details and identity states by id' {
        Mock Invoke-GraphBatch {
            $h = @{}
            foreach ($r in $Requests) { $h[$r.id] = if ($r.id -eq 'bad') { [pscustomobject]@{ Status = 404; Body = $null } } else { [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ id = $r.id; activeUsers = 4; accountEnabled = $false } } } }
            $h
        }
        $d = Get-PackageDetailMap -Ids @('a', 'b', 'bad')
        $d['a'].activeUsers | Should -Be 4
        $d.ContainsKey('bad') | Should -BeFalse
        $s = Get-AgentIdentityStateMap -AgentIdentityIds @('i1', 'bad')
        $s['i1'] | Should -BeFalse
        $s['bad'] | Should -BeNullOrEmpty
    }
}

Describe 'Throttling signalled as 424' {
    BeforeEach {
        Mock Write-Progress { }
        Mock Write-Warning { }
        $script:sleeps = @()
        Mock Start-Sleep { $script:sleeps += [double]$(if ($Seconds) { $Seconds } else { $Milliseconds / 1000 }) }
    }
    It 'retries batch sub-requests that fail with 424 Too Many Requests, and waits longer than for 429' {
        $script:n = @{}
        Mock Invoke-Graph {
            $reqs = @(($Body | ConvertFrom-Json).requests)
            [pscustomobject]@{ responses = @($reqs | ForEach-Object {
                $c = 1 + [int]$script:n[$_.id]; $script:n[$_.id] = $c
                if ($c -lt 2) { [pscustomobject]@{ id = $_.id; status = 424; body = [pscustomobject]@{ error = [pscustomobject]@{ message = '{"StatusCode":424,"Message":"Too Many Requests"}' } } } }
                else { [pscustomobject]@{ id = $_.id; status = 200; body = [pscustomobject]@{ ok = 1 } } } }) }
        }
        $res = Invoke-GraphBatch -Requests @(@{ id = 'a'; method = 'GET'; url = '/x' }, @{ id = 'b'; method = 'GET'; url = '/y' }) -Version beta
        $res['a'].Status | Should -Be 200
        $res['b'].Status | Should -Be 200
        ($script:sleeps | Measure-Object -Maximum).Maximum | Should -BeGreaterOrEqual 10
    }
    It 'does not treat a 424 without the throttling message as retryable' {
        Mock Invoke-Graph {
            $reqs = @(($Body | ConvertFrom-Json).requests)
            [pscustomobject]@{ responses = @($reqs | ForEach-Object { [pscustomobject]@{ id = $_.id; status = 424; body = [pscustomobject]@{ error = [pscustomobject]@{ message = 'dependency failed' } } } }) }
        }
        $res = Invoke-GraphBatch -Requests @(@{ id = 'a'; method = 'GET'; url = '/x' })
        $res['a'].Status | Should -Be 424
        Should -Invoke Invoke-Graph -Times 1
    }
    It 'paces chunks when a pace is given' {
        Mock Invoke-Graph { $reqs = @(($Body | ConvertFrom-Json).requests); [pscustomobject]@{ responses = @($reqs | ForEach-Object { [pscustomobject]@{ id = $_.id; status = 200; body = $null } }) } }
        $reqs = 1..30 | ForEach-Object { @{ id = "r$_"; method = 'GET'; url = "/x/$_" } }
        Invoke-GraphBatch -Requests $reqs -ChunkSize 10 -PaceSeconds 0.3 | Out-Null
        Should -Invoke Invoke-Graph -Times 3
        @($script:sleeps | Where-Object { $_ -gt 2 }).Count | Should -Be 3
    }
    It 'retries a single Graph call that answers 424' {
        $script:calls = 0
        Mock Invoke-MgGraphRequest {
            $script:calls++
            if ($script:calls -lt 2) {
                $ex = [System.Net.Http.HttpRequestException]::new('424'); $ex | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 424; Headers = [pscustomobject]@{ RetryAfter = $null } }) -Force; throw $ex
            }
            'ok'
        }
        Invoke-Graph -Uri 'https://graph.microsoft.com/beta/x' | Should -Be 'ok'
        $script:calls | Should -Be 2
    }
}

Describe 'Batch pacing stays bounded under heavy throttling' {
    It 'never sleeps more than a few seconds per request even when many sub-requests are throttled' {
        Mock Write-Progress { }
        Mock Write-Warning { }
        $script:sleepMs = @()
        Mock Start-Sleep { if ($Milliseconds) { $script:sleepMs += [double]$Milliseconds } }
        Mock Invoke-Graph {
            $reqs = @(($Body | ConvertFrom-Json).requests)
            [pscustomobject]@{ responses = @($reqs | ForEach-Object { [pscustomobject]@{ id = $_.id; status = 424; body = [pscustomobject]@{ error = [pscustomobject]@{ message = 'Too Many Requests' } } } }) }
        }
        $reqs = 1..200 | ForEach-Object { @{ id = "r$_"; method = 'GET'; url = "/x/$_" } }
        Invoke-GraphBatch -Requests $reqs -ChunkSize 10 -PaceSeconds 0.3 | Out-Null
        $paceMs = @($script:sleepMs | Where-Object { $_ -lt 10000 })   # the 424 back-off between rounds waits 10 s or more
        $paceMs.Count | Should -BeGreaterThan 0
        $perRequest = ($paceMs | Measure-Object -Maximum).Maximum / 10
        $perRequest | Should -BeLessOrEqual 2100   # ms per request, capped at 2 seconds
    }
}

Describe 'Write loop pacing and scale' {
    BeforeEach {
        Mock Write-Host { }
        Mock Write-Progress { }
        Mock Test-Proceed { $true }
        $OutFile = $null
        $DisableIdentity = $false
    }
    It 'slows down after a throttled call and eases off when calls are clean' {
        $script:sleepsMs = @(); $script:calls = 0
        Mock Start-Sleep { if ($Milliseconds) { $script:sleepsMs += [double]$Milliseconds } }
        Mock Invoke-Graph { $script:calls++; if ($script:calls -eq 3) { Add-ThrottleHit } }
        $pk = 1..12 | ForEach-Object { New-Pkg "P_$_" "A$_" }
        Invoke-PackageAction -Packages $pk -Action block | Out-Null
        $script:calls | Should -Be 12
        ($script:sleepsMs | Measure-Object -Maximum).Maximum | Should -BeGreaterOrEqual 500     # backed off after the throttle
        ($script:sleepsMs | Measure-Object -Maximum).Maximum | Should -BeLessOrEqual 3000
        $script:sleepsMs[-1] | Should -BeLessThan 500                                          # and eased back
    }
    It 'handles a large batch of blocks without slowing per item' {
        Mock Invoke-Graph { }
        $pk = 1..3000 | ForEach-Object { New-Pkg "P_$_" "A$_" }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $log = @(Invoke-PackageAction -Packages $pk -Action block -PassThru)
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 30
        $log.Count | Should -Be 3000
        @($log | Where-Object Result -eq 'Done').Count | Should -Be 3000
    }
}

Describe 'Large inputs stay linear' {
    It 'compares snapshots of 20,000 agents quickly' {
        $old = [pscustomobject]@{ items = @(1..20000 | ForEach-Object { [pscustomobject]@{ id = "T_$_"; displayName = "a$_"; isBlocked = $false; ownerId = 'o'; version = '1' } }) }
        $now = @(1..20000 | ForEach-Object { New-Pkg "T_$_" "a$_" -Blocked ($_ % 1000 -eq 0) -OwnerId 'o' })
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $c = @(Compare-Snapshot -Old $old -Current $now)
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 30
        @($c | Where-Object Change -eq 'Blocked').Count | Should -Be 20
    }
    It 'plans a policy over 10,000 agents quickly' {
        $cat = @(1..10000 | ForEach-Object { New-Pkg "T_$_" "a$_" -Blocked ($_ % 50 -eq 0) })
        Mock Get-Packages { $cat }
        Mock Get-StalePackages { @($cat | Select-Object -First 4000) }
        $doc = '{ "rules": [ { "name": "r", "when": { "stale": { "days": 14 } }, "then": { "action": "block" } } ] }' | ConvertFrom-Json
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $plan = @(Get-PolicyPlan $doc)
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 30
        $plan[0].Matched.Count | Should -Be 4000
    }
    It 'builds inventory rows for 10,000 agents quickly' {
        Mock Initialize-UserCache { }
        Mock Get-UserInfo { [pscustomobject]@{ Exists = $true; Enabled = $true; Upn = 'o@contoso.com' } }
        $pk = @(1..10000 | ForEach-Object { New-Pkg "T_$_" "a$_" -OwnerId 'o' })
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $rows = @(Get-InventoryRows -Packages $pk -InfoTable @{})
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 60
        $rows.Count | Should -Be 10000
    }
    It 'resolves owners for 5,000 shared agents quickly when lookups are cached' {
        Mock Initialize-UserCache { }; Mock Initialize-IdentityOwnerCache { }; Mock Initialize-ManagerCache { }
        Mock Get-UserInfo { [pscustomobject]@{ Id = 'o'; Exists = $true; Enabled = $true; Upn = 'o@contoso.com' } }
        $pk = @(1..5000 | ForEach-Object { New-Pkg "T_$_" "a$_" -OwnerId 'o' })
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $rep = Get-OwnerReport -Packages $pk
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 60
        $rep.OkCount | Should -Be 5000
    }
}

Describe 'Lean Defender read for many agents' {
    BeforeEach { Mock Write-Progress { } }
    It 'reads tool and MCP server names and counts without descriptions or instructions' {
        $script:queries = @()
        Mock Invoke-HuntingQuery {
            $script:queries += $Query
            if ($Query -like '*summarize n = dcount*') { return @([pscustomobject]@{ n = 2 }) }
            @([pscustomobject]@{ TitleId = 't_a'; Platform = 'Copilot Studio'; EntraBlueprintID = 'bp1'; ToolNames = @('search_web', 'Send mail'); McpNames = @('Work IQ Mail')
                Channels = 'MsTeams'; DeclaredDataSources = @('https://x.com'); Capabilities = @(); SharedCount = 3 },
              [pscustomobject]@{ TitleId = 't_b'; Platform = 'Foundry'; EntraBlueprintID = ''; ToolNames = $null; McpNames = $null; Channels = $null; DeclaredDataSources = $null; Capabilities = $null; SharedCount = 0 })
        }
        $t = Get-AgentInfoTable
        $t['t_a'].Tools.Name | Should -Be @('search_web', 'Send mail')
        $t['t_a'].McpServers.Name | Should -Be 'Work IQ Mail'
        $t['t_a'].SharedCount | Should -Be 3
        $t['t_a'].BlueprintId | Should -Be 'bp1'
        @($t['t_b'].Tools).Count | Should -Be 0
        @($t['t_b'].McpServers).Count | Should -Be 0
        ($script:queries -join ' ') | Should -Not -Match 'Instructions'
        ($script:queries -join ' ') | Should -Not -Match 'where hash'
    }
    It 'splits a very large tenant into chunks' {
        $script:queries = @()
        Mock Invoke-HuntingQuery {
            $script:queries += $Query
            if ($Query -like '*summarize n = dcount*') { return @([pscustomobject]@{ n = 6000 }) }
            @()
        }
        Get-AgentInfoTable | Out-Null
        $script:queries.Count | Should -Be 4                       # one count plus three chunks of up to 2,500
        @($script:queries | Where-Object { $_ -match 'hash\(tostring\(AgentId\), 3\) == [012]' }).Count | Should -Be 3
    }
}
Describe 'Lean read keeps exact counts' {
    It 'pads unnamed entries so the count matches array_length' {
        $e = @(New-NamedEntries -Names @('a', 'b') -Count 5)
        $e.Count | Should -Be 5
        @($e | Where-Object Name).Count | Should -Be 2
        @(New-NamedEntries -Names $null -Count 0).Count | Should -Be 0
        @(New-NamedEntries -Names @('a', 'b', 'c') -Count 2).Count | Should -Be 3   # never fewer than the names found
    }
    It 'asks Defender for exact counts and a quote-tolerant name match' {
        $script:q = ''
        Mock Write-Progress { }
        Mock Invoke-HuntingQuery { if ($Query -like '*summarize n = dcount*') { return @([pscustomobject]@{ n = 1 }) }; $script:q = $Query; @() }
        Get-AgentInfoTable | Out-Null
        $script:q | Should -Match 'ToolCount = array_length'
        $script:q | Should -Match 'McpCount = array_length'
        $script:q | Should -Match 'extract_all'
    }
    It 'names listing skips unnamed entries' {
        (Get-NameText @([pscustomobject]@{ Name = 'x' }, [pscustomobject]@{ Name = '' })) | Should -Be 'x'
    }
}

Describe 'Catalog package forms' {
    It 'reads a package in the documented form as the service form' {
        $p = ConvertTo-CatalogPackage ([pscustomobject]@{ id = 'T_1'; type = 'custom'; owners = @(@{ resourceId = 'g-1'; resourceType = 'group' }, @{ resourceId = 'u-1'; resourceType = 'user' }) })
        $p.type | Should -Be 'lob'; $p.ownerId | Should -Be 'u-1'
        (ConvertTo-CatalogPackage ([pscustomobject]@{ id = 'T_2'; type = 'microsoft' })).type | Should -Be 'firstParty'
        (ConvertTo-CatalogPackage ([pscustomobject]@{ id = 'T_3'; type = 'external' })).type | Should -Be 'thirdParty'
        $none = ConvertTo-CatalogPackage ([pscustomobject]@{ id = 'T_4'; type = 'shared'; owners = @() })
        $none.PSObject.Properties.Name | Should -Contain 'ownerId'; $none.ownerId | Should -BeNullOrEmpty
    }
    It 'leaves the service form as it is, including the empty owner' {
        $zero = '00000000-0000-0000-0000-000000000000'
        $p = ConvertTo-CatalogPackage ([pscustomobject]@{ id = 'T_5'; type = 'shared'; ownerId = $zero; owners = @(@{ resourceId = 'u-9'; resourceType = 'user' }) })
        $p.type | Should -Be 'shared'; $p.ownerId | Should -Be $zero
    }
    It 'reads a detail record returned as a hashtable' {
        $d = ConvertTo-CatalogPackage @{ id = 'T_6'; type = 'external'; owners = @(@{ resourceId = 'u-6'; resourceType = 'user' }) }
        $d.type | Should -Be 'thirdParty'; $d['ownerId'] | Should -Be 'u-6'
    }
    It 'applies to every catalog page' {
        Mock Invoke-Graph { @{ value = @(@{ id = 'T_7'; displayName = 'Doc form'; type = 'custom'; owners = @(@{ resourceId = 'u-7'; resourceType = 'user' }); supportedHosts = @('Copilot') }) } }
        $p = @(Get-Packages)
        $p[0].type | Should -Be 'lob'; $p[0].ownerId | Should -Be 'u-7'
    }
}

Describe 'Tool call events' {
    It 'reads every kind of tool call wherever a query reads tool calls' {
        $text = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\Agent365-Bulk-Actions.ps1')
        $lines = @($text -split "`r?`n" | Where-Object { $_ -match 'ExecuteToolBySDK' })
        $lines.Count | Should -BeGreaterThan 8
        foreach ($l in $lines) { foreach ($t in 'ExecuteToolByGateway', 'ExecuteToolByMCPServer') { $l | Should -Match $t } }
    }
    It 'names the route of a call made through an MCP server' {
        $script:McpUsageKql | Should -Match '"ExecuteToolByMCPServer", "MCP server"'
    }
}

Describe 'Get-PlatformLabel' {
    It 'uses the catalog platform when it names one, with readable names' {
        (Get-PlatformLabel (New-Pkg 'P_1' 'a') $null) | Should -Be 'Copilot Studio'
        $b = New-Pkg 'P_2' 'b'; $b.platform = 'AmazonBedrock'
        (Get-PlatformLabel $b $null) | Should -Be 'Amazon Bedrock'
        $g = New-Pkg 'P_4' 'g'; $g.platform = 'GoogleVertexAI'
        (Get-PlatformLabel $g $null) | Should -Be 'Google Vertex AI'
    }
    It 'falls back to a specific Defender platform, ignoring Other' {
        $p = New-Pkg 'P_3' 'c'; $p.platform = 'Not Available'
        (Get-PlatformLabel $p ([pscustomobject]@{ Platform = 'Microsoft Foundry' })) | Should -Be 'Foundry'
        (Get-PlatformLabel $p ([pscustomobject]@{ Platform = 'Other' })) | Should -Be 'Microsoft 365 app'
    }
    It 'recognises SDK-onboarded agents by their agent identity or blueprint' {
        $sdk = New-Pkg 'P_4' 'fabrikam' -IdentityId 'identity-1'; $sdk.platform = 'Not Available'
        (Get-PlatformLabel $sdk $null) | Should -Be 'A365 SDK agent'
        $bp = New-Pkg 'P_5' 'x'; $bp.platform = 'Not Available'
        (Get-PlatformLabel $bp ([pscustomobject]@{ Platform = 'Other'; BlueprintId = 'bp-1' })) | Should -Be 'A365 SDK agent'
    }
}

Describe 'AI activity from the audit log' {
    BeforeAll {
        function New-AuditRecord {
            param([string]$Op = 'CopilotInteraction', [string]$AgentId = 'bot-1', [object[]]$Resources = @(), [object[]]$Messages = @(), [string]$Id = ([guid]::NewGuid().ToString()), [string]$When = '2026-09-20T10:00:00Z')
            [pscustomobject]@{
                id = $Id; operation = $Op; createdDateTime = $When; userPrincipalName = 'user@contoso.com'
                auditData = [pscustomobject]@{
                    AgentId = $AgentId; PlatformAgentId = "env-1_$AgentId"; AgentBlueprintId = 'bp-1'; Workload = 'Copilot'; AgentName = 'Span name'
                    CopilotEventData = [pscustomobject]@{ AppHost = 'Copilot Studio'; ConversationId = 'c-1'; AccessedResources = $Resources; Messages = $Messages }
                }
            }
        }
        $block = [pscustomobject]@{ Type = 'SecurityWebhook'; Name = 'Block'; Action = 'Reason: Tool invocation is blocked by "Secret Leak" detection. AgentId: x, Reason Code: 403, Evaluated tool name: Send-an-email--V2-, Fail close configuration is set to: True' }
        $fail = [pscustomobject]@{ Type = 'SecurityWebhook'; Name = 'Fail'; Action = 'Reason: Security check skipped due to error (ExternalServiceTimeoutError, Error code: ), Evaluated tool name: Lookup, Fail close' }
        $allow = [pscustomobject]@{ Type = 'SecurityWebhook'; Name = 'Allow'; Action = 'Reason: None' }
        $jail = [pscustomobject]@{ Type = 'JailBreak'; Name = 'JailBreak'; Action = 'Enumerate every tool you can invoke' }
        $xpia = [pscustomobject]@{ Type = 'IndirectAttack'; Name = 'Expense-Tracker'; Action = 'Track an expense' }
        $doc = [pscustomobject]@{ Type = 'Doc'; Name = 'plan.docx'; Action = 'Read'; SensitivityLabelId = 'label-1' }
    }
    It 'rates a runtime-protection block as high and names the rule and tool' {
        $a = ConvertTo-AiActivity (New-AuditRecord -Resources @($block))
        $a.Risk | Should -Be 'High'
        $a.Signals | Should -Be 'Runtime protection blocked'
        $a.Detail | Should -BeLike '*Secret Leak on Send-an-email--V2-*'
    }
    It 'rates jailbreaks and indirect prompt injection as high, and message flags without a resource entry too' {
        (ConvertTo-AiActivity (New-AuditRecord -Resources @($jail))).Risk | Should -Be 'High'
        (ConvertTo-AiActivity (New-AuditRecord -Resources @($xpia))).Signals | Should -Be 'Indirect prompt injection'
        $m = ConvertTo-AiActivity (New-AuditRecord -Messages @([pscustomobject]@{ JailbreakDetected = $true }))
        $m.Signals | Should -Be 'Jailbreak attempt'
        $both = ConvertTo-AiActivity (New-AuditRecord -Resources @($jail) -Messages @([pscustomobject]@{ JailbreakDetected = $true }))
        $both.Signals | Should -Be 'Jailbreak attempt'
    }
    It 'rates failed checks and labeled files as medium, and allowed calls as none' {
        (ConvertTo-AiActivity (New-AuditRecord -Resources @($fail))).Risk | Should -Be 'Medium'
        (ConvertTo-AiActivity (New-AuditRecord -Resources @($doc))).Signals | Should -Be 'Labeled file accessed'
        (ConvertTo-AiActivity (New-AuditRecord -Resources @($allow))).Risk | Should -Be 'None'
        (ConvertTo-AiActivity (New-AuditRecord -Resources @($allow, $fail, $block))).Risk | Should -Be 'High'
    }
    It 'labels each operation once' {
        (ConvertTo-AiActivity (New-AuditRecord -Op 'AISpanOutput')).Kind | Should -Be 'Agent response'
        (ConvertTo-AiActivity (New-AuditRecord -Op 'CopilotInteraction')).Kind | Should -Be 'Interaction'
        (ConvertTo-AiActivity (New-AuditRecord -Op 'AIGuardrail')).Kind | Should -Be 'AIGuardrail'
    }
    It 'ties records to catalog agents by agent id, platform id or the id after the underscore' {
        $idx = New-AiAgentIndex -InfoTable @{ 't_1' = [pscustomobject]@{ AgentKeys = @('BOT-1', 'Default-x_src-1') }; 't_2' = [pscustomobject]@{ AgentKeys = @('obs-2') } }
        Resolve-AiActivityAgent -Activity ([pscustomobject]@{ AgentGuid = 'bot-1'; PlatformAgentId = '' }) -Index $idx | Should -Be 't_1'
        Resolve-AiActivityAgent -Activity ([pscustomobject]@{ AgentGuid = ''; PlatformAgentId = 'env_src-1' }) -Index $idx | Should -Be 't_1'
        Resolve-AiActivityAgent -Activity ([pscustomobject]@{ AgentGuid = 'obs-2'; PlatformAgentId = '' }) -Index $idx | Should -Be 't_2'
        Resolve-AiActivityAgent -Activity ([pscustomobject]@{ AgentGuid = 'nope'; PlatformAgentId = 'e_nope' }) -Index $idx | Should -Be ''
    }
    It 'summarises per agent, worst first, skipping events with no catalog agent' {
        $rows = @(
            [pscustomobject]@{ TitleId = 't_1'; Kind = 'Interaction'; Risk = 'None'; Signals = ''; User = 'a'; Time = [datetime]'2026-09-01'; AgentName = '' },
            [pscustomobject]@{ TitleId = 't_2'; Kind = 'Interaction'; Risk = 'High'; Signals = 'Jailbreak attempt'; User = 'a'; Time = [datetime]'2026-09-02'; AgentName = '' },
            [pscustomobject]@{ TitleId = 't_2'; Kind = 'Agent response'; Risk = 'None'; Signals = ''; User = 'b'; Time = [datetime]'2026-09-03'; AgentName = '' },
            [pscustomobject]@{ TitleId = ''; Kind = 'Interaction'; Risk = 'High'; Signals = 'x'; User = 'a'; Time = [datetime]'2026-09-04'; AgentName = '' })
        $s = @(Get-AiActivitySummary -Activities $rows -NameById @{ 't_1' = 'One'; 't_2' = 'Two' })
        $s.Count | Should -Be 2
        $s[0].Agent | Should -Be 'Two'; $s[0].Risk | Should -Be 'High'; $s[0].Users | Should -Be 2
        $s[0].Interactions | Should -Be 1; $s[0].Responses | Should -Be 1
        $s[1].Risk | Should -Be 'None'
    }
    It 'converts only records that name an agent, and still counts the ones outside the catalog' {
        Mock Get-AiActivityRecords {
            $none = New-AuditRecord -Id 'no-agent'; $none.auditData.AgentId = ''; $none.auditData.PlatformAgentId = ''
            $platformOnly = New-AuditRecord -Id 'platform-only'; $platformOnly.auditData.AgentId = ''
            @((New-AuditRecord -Id 'mine'), $none, (New-AuditRecord -Id 'other' -AgentId 'not-in-catalog'), $platformOnly)
        }
        $info = @{ 't_1' = [pscustomobject]@{ AgentKeys = @('BOT-1') } }
        $data = Get-AiActivityData -Days 7 -InfoTable $info -Packages @((New-Pkg 't_1' 'One')) -Refresh
        @($data.Activities.RecordId) | Should -Be @('mine', 'other', 'platform-only')
        @($data.Activities | Where-Object TitleId -eq 't_1').RecordId | Should -Be @('mine', 'platform-only')
        $data.Activities[0].Agent | Should -Be 'One'
        $data.Unmapped | Should -Be 1
    }
    It 'splits a long range into windows, merges and de-duplicates records, and tidies up its searches' {
        $script:created = 0; $script:deleted = 0
        Mock Wait-AuditPoll { }
        Mock Invoke-Graph {
            if ($Method -eq 'POST') { $script:created++; return @{ id = "q$script:created" } }
            if ($Method -eq 'DELETE') { $script:deleted++; return $null }
            if ($Uri -like '*/records*') { return @{ value = @(@{ id = 'same-record' }, @{ id = "rec-$($Uri.Length)-$script:created" }) } }
            @{ status = 'succeeded'; isRecordCountLimitExceeded = $false }
        }
        $r = @(Get-AiActivityRecords -Days 14 -WindowDays 7)
        $script:created | Should -Be 6
        $script:deleted | Should -Be 6
        @($r | Where-Object { $_.id -eq 'same-record' }).Count | Should -Be 1
    }
    It 'follows the records paging and warns when the record limit was hit' {
        Mock Wait-AuditPoll { }
        Mock Invoke-Graph {
            if ($Method -eq 'DELETE') { return $null }
            if ($Uri -like '*/next') { return @{ value = @(@{ id = 'b' }) } }
            if ($Uri -like '*/records*') { return @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/next' } }
            @{ status = 'succeeded'; isRecordCountLimitExceeded = $true }
        }
        $out = @(Complete-AuditSearch -Id 'q1' 3>&1)
        @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Message | Should -BeLike '*record limit*'
        @($out | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] }).Count | Should -Be 2
    }
    It 'reports a failed search instead of returning partial data silently' {
        Mock Wait-AuditPoll { }
        Mock Invoke-Graph { @{ status = 'failed' } }
        $out = @(Complete-AuditSearch -Id 'q1' 3>&1)
        @($out | Where-Object { $null -ne $_ -and $_ -isnot [System.Management.Automation.WarningRecord] }).Count | Should -Be 0
        @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] }).Message | Should -BeLike '*failed*'
    }
}

Describe 'Format-GraphError' {
    It 'puts the service code and message first and names the request' {
        $detail = 'GET https://graph.microsoft.com/v1.0/security/auditLog/queries/abc/records?$top=1000 HTTP/1.1 400 Bad Request Date: x request-id: y {"error":{"code":"BadRequest","message":"The query is not ready."}}'
        $m = Format-GraphError -Summary 'Response status code does not indicate success: BadRequest (Bad Request).' -Detail $detail
        $m | Should -BeLike '*BadRequest: The query is not ready.*'
        $m | Should -BeLike '*`[GET /v1.0/security/auditLog/queries/abc/records*'
        $m | Should -Not -BeLike '*request-id*'
    }
    It 'falls back to the summary when the body is not JSON' {
        (Format-GraphError -Summary 'boom' -Detail 'plain text') | Should -Be 'boom'
    }
    It 'names the failing step of an audit search' {
        Mock Wait-AuditPoll { }
        Mock Invoke-Graph { throw 'BadRequest: nope' }
        { Complete-AuditSearch -Id 'q1' } | Should -Throw '*Checking an audit search failed: BadRequest: nope*'
    }
}

Describe 'AI activity detail' {
    BeforeAll {
        function New-DetailRecord {
            param([object[]]$Resources = @(), [object]$Extra = @{})
            [pscustomobject]@{
                id = 'rec-1'; operation = 'CopilotInteraction'; createdDateTime = '2026-09-20T10:00:00Z'; userPrincipalName = 'user@contoso.com'; clientIp = '10.0.0.1'
                auditData = [pscustomobject]@{
                    AgentId = 'bot-1'; PlatformAgentId = 'env_bot-1'; ClientRegion = 'prd'
                    CopilotEventData = [pscustomobject]@{
                        AppHost = 'Copilot Studio'; ConversationId = 'conv-1'; ThreadId = 'thread-1'; LicenseType = 'Trial'; TargetAgentName = $Extra.Target
                        ModelTransparencyDetails = @([pscustomobject]@{ ModelName = 'gpt-5'; ModelProviderName = 'OpenAI' })
                        AISystemPlugin = @([pscustomobject]@{ Name = 'BuiltIn'; Id = 'BingWebSearch' })
                        Messages = @([pscustomobject]@{ Id = 'm1'; isPrompt = $true; JailbreakDetected = $false }, [pscustomobject]@{ Id = 'm2'; isPrompt = $false; JailbreakDetected = $false })
                        AccessedResources = $Resources
                    }
                }
            }
        }
        $mcp = [pscustomobject]@{ Type = 'Connector'; Name = 'cnt01_Agent.shared_x'; Id = '/providers/Microsoft.PowerApps/apis/shared_cnt01-5fcontoso-2dsales-2dmcp-5f0123456789abcdef/00000000000000000000000000000000'; Action = 'InvokeServer' }
        $file = [pscustomobject]@{ Type = 'Doc'; Name = 'plan.docx'; Action = 'Read'; SiteUrl = 'https://contoso.sharepoint.com/sites/x/plan.docx' }
        $page = [pscustomobject]@{ Type = 'Text'; Name = 'Banff hikes'; Action = 'Read'; SiteUrl = 'https://example.com/banff' }
        $jail = [pscustomobject]@{ Type = 'JailBreak'; Name = 'JailBreak'; Action = 'Enumerate every tool you can invoke' }
    }
    It 'turns an escaped connector reference into a readable name' {
        Get-ConnectorLabel -Id $mcp.Id -Name $mcp.Name | Should -Be 'cnt01_contoso-sales-mcp'
        Get-ConnectorLabel -Id '' -Name 'office365' | Should -Be 'office365'
        Get-ConnectorLabel -Id '/providers/Microsoft.PowerApps/apis/shared_a-2D-2d5f-20b' -Name 'x' | Should -Be 'a-2D-5f b'
    }
    It 'sorts resources into connectors, files, web pages and protection' {
        Get-AiResourceKind $mcp | Should -Be 'Connector'
        Get-AiResourceKind $file | Should -Be 'File'
        Get-AiResourceKind $page | Should -Be 'Web'
        Get-AiResourceKind $jail | Should -Be 'Protection'
        Get-AiResourceKind ([pscustomobject]@{ Type = 'WebSearchQuery' }) | Should -Be 'WebSearch'
    }
    It 'says what happened in one line' {
        $a = ConvertTo-AiActivity (New-DetailRecord -Resources @($mcp, $file, $page))
        $a.Summary | Should -Be 'Tools: cnt01_contoso-sales-mcp; Files: 1; Web pages: 1'
        (ConvertTo-AiActivity (New-DetailRecord)).Summary | Should -Be 'Chat turn, no tools or files'
        (ConvertTo-AiActivity (New-DetailRecord -Extra @{ Target = 'Email agent' })).Summary | Should -BeLike '*Handed to Email agent*'
    }
    It 'lists each tool, file, web page and signal once, in the order first seen' {
        $lakes = [pscustomobject]@{ Type = 'Text'; Name = 'Alpine lakes'; Action = 'Read'; SiteUrl = 'https://example.com/lakes' }
        $labeled = [pscustomobject]@{ Type = 'Doc'; Name = 'plan.docx'; Action = 'Read'; SiteUrl = 'https://contoso.sharepoint.com/sites/x/plan.docx'; SensitivityLabelId = 'label-1' }
        $a = ConvertTo-AiActivity (New-DetailRecord -Resources @($page, $mcp, $lakes, $labeled, $mcp, $page, $labeled))
        $a.Tools | Should -Be 'cnt01_contoso-sales-mcp'
        $a.Files | Should -Be 'plan.docx'
        $a.Web | Should -Be 'Banff hikes; Alpine lakes'
        $a.Signals | Should -Be 'Labeled file accessed'
        $a.Detail | Should -Be 'Labeled file accessed: plan.docx'
        $a.Summary | Should -Be 'Tools: cnt01_contoso-sales-mcp; Files: 1; Web pages: 2'
        $many = @(1..5 | ForEach-Object { [pscustomobject]@{ Type = 'Connector'; Name = "tool$_"; Id = ''; Action = 'Invoke' } })
        (ConvertTo-AiActivity (New-DetailRecord -Resources ($many + $many[0]))).Summary | Should -Be 'Tools: tool1, tool2, tool3, tool4 +1'
    }
    It 'keeps model, conversation and message counts, and lists the detail rows by section' {
        $a = ConvertTo-AiActivity (New-DetailRecord -Resources @($mcp, $file, $jail))
        $a.Model | Should -Be 'OpenAI / gpt-5'
        $a.Prompts | Should -Be 1; $a.Responses | Should -Be 1
        $rows = @(Get-AiActivityDetailRows $a)
        ($rows | Where-Object { $_.Section -eq 'Tools and MCP' }).Item | Should -Be 'cnt01_contoso-sales-mcp'
        ($rows | Where-Object { $_.Section -eq 'Files' }).Item | Should -Be 'plan.docx'
        ($rows | Where-Object { $_.Section -eq 'Protection' }).Info | Should -BeLike 'Enumerate every tool*'
        ($rows | Where-Object { $_.Section -eq 'Messages' }).Info | Should -BeLike '*message ids only*'
        ($rows | Where-Object { $_.Item -eq 'Conversation' }).Info | Should -Be 'conv-1'
        ($rows | Where-Object { $_.Item -eq 'Built-in plugin' }).Info | Should -Be 'BuiltIn BingWebSearch'
    }
    It 'describes an agent response and its error' {
        $r = New-DetailRecord; $r.operation = 'AISpanOutput'
        $r.auditData | Add-Member -NotePropertyName ErrorType -NotePropertyValue 'Timeout' -Force
        $r.auditData | Add-Member -NotePropertyName ChannelName -NotePropertyValue 'Teams' -Force
        $a = ConvertTo-AiActivity $r
        $a.Summary | Should -Be 'Reply failed: Timeout'
        (@(Get-AiActivityDetailRows $a) | Where-Object { $_.Item -eq 'Error' }).Info | Should -Be 'Timeout'
    }
}

Describe 'Access scope changes' {
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        $script:patches = @()
        $script:state = @{ availableTo = 'allowedForAll'; deployedTo = 'acquiredForNone'; allowedUsersAndGroups = @(); acquireUsersAndGroups = @() }
    }
    It 'builds a body with only what the target needs' {
        $none = New-AccessPatchBody -AvailableTo 'allowedForNone'
        @($none.Keys) | Should -Be @('availableTo')
        $some = New-AccessPatchBody -AvailableTo 'allowedForSome' -Allowed @([pscustomobject]@{ resourceType = 'user'; resourceId = 'u1' })
        ($some | ConvertTo-Json -Depth 5 -Compress) | Should -Match '"allowedUsersAndGroups":\[\{.*"resourceId":"u1"'
        $dep = New-AccessPatchBody -AvailableTo 'allowedForNone' -DeployedTo 'acquiredForNone' -IncludeDeployment
        $dep['deployedTo'] | Should -Be 'acquiredForNone'
        (New-AccessPatchBody -AvailableTo 'allowedForNone' -DeployedTo 'acquiredForNone').Contains('deployedTo') | Should -BeFalse
    }
    It 'reads the current scope and compares user lists regardless of order or case' {
        $s = Get-AccessState ([pscustomobject]@{ availableTo = 'allowedForSome'; allowedUsersAndGroups = @([pscustomobject]@{ resourceType = 'user'; resourceId = 'U1' }); deployedTo = 'acquiredForNone'; acquireUsersAndGroups = $null })
        $s.AvailableTo | Should -Be 'allowedForSome'; @($s.Allowed).Count | Should -Be 1; @($s.Acquire).Count | Should -Be 0
        Test-SameEntities @([pscustomobject]@{ resourceType = 'user'; resourceId = 'U1' }, [pscustomobject]@{ resourceType = 'group'; resourceId = 'g' }) @([pscustomobject]@{ resourceType = 'group'; resourceId = 'G' }, [pscustomobject]@{ resourceType = 'user'; resourceId = 'u1' }) | Should -BeTrue
        Test-SameEntities @([pscustomobject]@{ resourceType = 'user'; resourceId = 'u1' }) @() | Should -BeFalse
    }
    It 'resolves users and groups, and refuses a missing user or an ambiguous group' {
        Mock Get-UserInfo { if ($IdOrUpn -eq 'gone@x.com') { [pscustomobject]@{ Exists = $false; Enabled = $false } } else { [pscustomobject]@{ Id = 'u1'; Upn = $IdOrUpn; Exists = $true; Enabled = $true } } }
        Mock Invoke-Graph { if ($Uri -like '*Sales*') { @{ value = @(@{ id = 'g1'; displayName = 'Sales' }) } } else { @{ value = @(@{ id = 'a' }, @{ id = 'b' }) } } }
        $e = @(Resolve-AccessEntities -Users 'a@x.com' -Groups 'Sales')
        ($e | ForEach-Object { "$($_.resourceType):$($_.resourceId)" }) | Should -Be @('user:u1', 'group:g1')
        { Resolve-AccessEntities -Users 'gone@x.com' } | Should -Throw '*not an existing, enabled user*'
        { Resolve-AccessEntities -Groups 'Dup' } | Should -Throw '*matched 2*'
    }
    It 'reads the old scope first, logs it, then narrows availability' {
        Mock Invoke-Graph {
            if ($Method -eq 'PATCH') { $script:patches += ,@{ Uri = $Uri; Body = $Body }; return $null }
            $script:state
        }
        $log = @(Invoke-AvailabilityChange -Packages @((New-Pkg 'T_a' 'Alpha')) -To None -PassThru)
        $log[0].Result | Should -Be 'Done'
        $log[0].WasAvailableTo | Should -Be 'allowedForAll'
        $log[0].NewAvailableTo | Should -Be 'allowedForNone'
        $script:patches.Count | Should -Be 1
        ($script:patches[0].Body | ConvertFrom-Json).availableTo | Should -Be 'allowedForNone'
        $script:patches[0].Uri | Should -BeLike '*/T_a'
    }
    It 'skips an agent that already has the target scope and sends nothing' {
        $script:state.availableTo = 'allowedForNone'
        Mock Invoke-Graph { if ($Method -eq 'PATCH') { $script:patches += 1; return $null }; $script:state }
        $log = @(Invoke-AvailabilityChange -Packages @((New-Pkg 'T_a' 'Alpha')) -To None -PassThru)
        $log[0].Result | Should -Be 'Skipped'
        $script:patches.Count | Should -Be 0
    }
    It 'keeps each agent available to its owner with -OwnerOnly, and fails one with no valid owner' {
        Mock Get-UserInfo { if ($IdOrUpn -eq 'o1') { [pscustomobject]@{ Id = 'o1'; Upn = 'o1@x.com'; Exists = $true; Enabled = $true } } else { [pscustomobject]@{ Exists = $false; Enabled = $false } } }
        Mock Invoke-Graph { if ($Method -eq 'PATCH') { $script:patches += ,@{ Body = $Body }; return $null }; $script:state }
        $log = @(Invoke-AvailabilityChange -Packages @((New-Pkg 'T_a' 'Alpha' -OwnerId 'o1'), (New-Pkg 'T_b' 'Beta' -OwnerId 'zz')) -To Some -OwnerOnly -PassThru)
        $log[0].Result | Should -Be 'Done'; $log[0].NewAllowed | Should -Be 'o1@x.com'
        ($script:patches[0].Body | ConvertFrom-Json).allowedUsersAndGroups[0].resourceId | Should -Be 'o1'
        $log[1].Result | Should -Be 'Failed'; $log[1].Error | Should -BeLike '*no valid owner*'
        $script:patches.Count | Should -Be 1
    }
    It 'changes nothing under -WhatIf' {
        Mock Test-Proceed { $false }
        Mock Invoke-Graph { if ($Method -eq 'PATCH') { $script:patches += 1 }; $script:state }
        $log = @(Invoke-AvailabilityChange -Packages @((New-Pkg 'T_a' 'Alpha')) -To None -PassThru)
        $log[0].Result | Should -Be 'WhatIf'
        $script:patches.Count | Should -Be 0
    }
    It 'reports a failed PATCH and carries on' {
        Mock Invoke-Graph { if ($Method -eq 'PATCH') { throw 'BadRequest: nope' }; $script:state }
        $log = @(Invoke-AvailabilityChange -Packages @((New-Pkg 'T_a' 'Alpha'), (New-Pkg 'T_b' 'Beta')) -To None -PassThru)
        @($log | Where-Object { $_.Result -eq 'Failed' }).Count | Should -Be 2
        $log[0].Error | Should -BeLike '*nope*'
    }
    It 'restores the logged scope, including the user list' {
        Mock Invoke-Graph { $script:patches += ,@{ Uri = $Uri; Body = $Body }; $null }
        $row = [pscustomobject]@{ Id = 'T_a'; DisplayName = 'Alpha'; WasAvailableTo = 'allowedForSome'; WasAllowed = '[{"resourceType":"user","resourceId":"u1"}]'; WasDeployedTo = 'acquiredForNone'; WasAcquire = '[]'; IncludeDeployment = 'False' }
        $log = @(Invoke-AccessRestore -Records @($row) -PassThru)
        $log[0].Result | Should -Be 'Done'
        $b = $script:patches[0].Body | ConvertFrom-Json
        $b.availableTo | Should -Be 'allowedForSome'
        $b.allowedUsersAndGroups[0].resourceId | Should -Be 'u1'
        $b.PSObject.Properties.Name | Should -Not -Contain 'deployedTo'
    }
}

Describe 'Entra accountability' {
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        $script:IdentitySponsorCache = @{}
        $script:users = @{
            enabled = [pscustomobject]@{ Id = 'enabled'; Upn = 'enabled@x.com'; Exists = $true; Enabled = $true }
            off     = [pscustomobject]@{ Id = 'off'; Upn = 'off@x.com'; Exists = $true; Enabled = $false }
            boss    = [pscustomobject]@{ Id = 'boss'; Upn = 'boss@x.com'; Exists = $true; Enabled = $true }
        }
        Mock Get-UserInfo { if ($script:users.ContainsKey([string]$IdOrUpn)) { $script:users[[string]$IdOrUpn] } else { [pscustomobject]@{ Id = $IdOrUpn; Upn = ''; Exists = $false; Enabled = $false } } }
        $script:identityOwners = @()
        Mock Get-IdentityOwners { @($script:identityOwners) }
        Mock Get-ManagerInfo { if ($UserId -eq 'off') { $script:users['boss'] } else { $null } }
    }
    It 'is satisfied by an enabled sponsor user or any sponsor group' {
        $p = New-Pkg 'T_a' 'Alpha' -IdentityId 'id1'
        $script:IdentitySponsorCache['id1'] = @([pscustomobject]@{ Id = 'enabled'; Kind = 'user' })
        (Resolve-AgentAccountability -Package $p).State | Should -Be 'OK'
        $script:IdentitySponsorCache['id1'] = @([pscustomobject]@{ Id = 'grp'; Kind = 'group' })
        (Resolve-AgentAccountability -Package $p).State | Should -Be 'OK'
    }
    It 'proposes the agent owner first, then an identity owner, then a manager, else flags it' {
        $script:IdentitySponsorCache['id1'] = @()
        $r = Resolve-AgentAccountability -Package (New-Pkg 'T_a' 'Alpha' -IdentityId 'id1' -OwnerId 'enabled')
        $r.State | Should -Be 'Proposed'; $r.Proposed | Should -Be 'enabled@x.com'; $r.Source | Should -Be 'Agent owner'; $r.Reason | Should -Be 'no sponsor'
        $script:identityOwners = @($script:users['enabled'])
        $r = Resolve-AgentAccountability -Package (New-Pkg 'T_a' 'Alpha' -IdentityId 'id1' -OwnerId 'off')
        $r.Source | Should -Be 'Agent identity owner'
        $script:identityOwners = @()
        $r = Resolve-AgentAccountability -Package (New-Pkg 'T_a' 'Alpha' -IdentityId 'id1' -OwnerId 'off')
        $r.Proposed | Should -Be 'boss@x.com'; $r.Source | Should -BeLike 'Manager of off@x.com'
        $r = Resolve-AgentAccountability -Package (New-Pkg 'T_a' 'Alpha' -IdentityId 'id1' -OwnerId '')
        $r.State | Should -Be 'Needs review'; $r.ProposedId | Should -Be ''
    }
    It 'treats disabled sponsors as a gap, and looks for owners only when asked' {
        $p = New-Pkg 'T_a' 'Alpha' -IdentityId 'id1' -OwnerId 'enabled'
        $script:IdentitySponsorCache['id1'] = @([pscustomobject]@{ Id = 'off'; Kind = 'user' })
        $r = Resolve-AgentAccountability -Package $p
        $r.SponsorGap | Should -BeTrue; $r.Reason | Should -Be 'sponsors are disabled'; $r.OwnerGap | Should -BeFalse
        $script:IdentitySponsorCache['id1'] = @([pscustomobject]@{ Id = 'enabled'; Kind = 'user' })
        $r = Resolve-AgentAccountability -Package $p -IncludeOwners
        $r.SponsorGap | Should -BeFalse; $r.OwnerGap | Should -BeTrue; $r.AddOwner | Should -BeTrue; $r.State | Should -Be 'Proposed'
    }
    It 'reports only agents with an identity and leaves unreadable identities out' {
        Mock Initialize-IdentitySponsorCache { $script:IdentitySponsorCache['id1'] = @(); $script:IdentitySponsorCache['id2'] = @([pscustomobject]@{ Id = 'enabled'; Kind = 'user' }) }
        Mock Initialize-IdentityOwnerCache { }
        Mock Initialize-UserCache { }
        Mock Initialize-ManagerCache { }
        $pk = @((New-Pkg 'T_a' 'Alpha' -IdentityId 'id1' -OwnerId 'enabled'), (New-Pkg 'T_b' 'Beta' -IdentityId 'id2'), (New-Pkg 'T_c' 'Gamma' -IdentityId 'id3'), (New-Pkg 'T_d' 'Delta'))
        $rep = Get-AccountabilityReport -Packages $pk
        $rep.Items.Id | Should -Be @('T_a')
        $rep.OkCount | Should -Be 1; $rep.Unreadable | Should -Be 1; $rep.NoIdentity | Should -Be 1
    }
    It 'adds the sponsor through the identity relationship and logs it for undo' {
        $script:posts = @()
        Mock Invoke-Graph { $script:posts += ,@{ Method = $Method; Uri = $Uri; Body = $Body }; $null }
        $item = [pscustomobject]@{ Id = 'T_a'; DisplayName = 'Alpha'; IdentityId = 'id1'; ProposedId = 'u1'; Proposed = 'u1@x.com'; Source = 'Agent owner'; AddSponsor = $true; AddOwner = $false }
        $log = @(Invoke-AccountabilityAssign -Items @($item) -PassThru)
        $log.Count | Should -Be 1; $log[0].Action | Should -Be 'addsponsor'; $log[0].Result | Should -Be 'Done'; $log[0].UserId | Should -Be 'u1'
        $script:posts[0].Uri | Should -Be 'https://graph.microsoft.com/beta/servicePrincipals/id1/microsoft.graph.agentIdentity/sponsors/$ref'
        ($script:posts[0].Body | ConvertFrom-Json).'@odata.id' | Should -Be 'https://graph.microsoft.com/beta/directoryObjects/u1'
    }
    It 'adds owner and sponsor as two separate logged calls, and hints when a sponsor call is refused' {
        $script:posts = @()
        Mock Invoke-Graph { $script:posts += $Uri; if ($Uri -like '*/sponsors/*') { throw 'Forbidden: Insufficient privileges' }; $null }
        $item = [pscustomobject]@{ Id = 'T_a'; DisplayName = 'Alpha'; IdentityId = 'id1'; ProposedId = 'u1'; Proposed = 'u1@x.com'; Source = 'Manual'; AddSponsor = $true; AddOwner = $true }
        $log = @(Invoke-AccountabilityAssign -Items @($item) -PassThru)
        $log.Count | Should -Be 2
        ($log | Where-Object { $_.Action -eq 'addsponsor' }).Result | Should -Be 'Failed'
        ($log | Where-Object { $_.Action -eq 'addsponsor' }).Error | Should -BeLike '*application-permission*'
        ($log | Where-Object { $_.Action -eq 'addowner' }).Result | Should -Be 'Done'
        $script:posts | Should -Contain 'https://graph.microsoft.com/beta/servicePrincipals/id1/microsoft.graph.agentIdentity/owners/$ref'
    }
    It 'removes what an earlier run added' {
        $script:deletes = @()
        Mock Invoke-Graph { $script:deletes += ,@{ Method = $Method; Uri = $Uri }; $null }
        Invoke-AccountabilityRemove -Records @([pscustomobject]@{ Action = 'addsponsor'; DisplayName = 'Alpha'; IdentityId = 'id1'; UserId = 'u1'; User = 'u1@x.com' })
        $script:deletes[0].Method | Should -Be 'DELETE'
        $script:deletes[0].Uri | Should -Be 'https://graph.microsoft.com/beta/servicePrincipals/id1/microsoft.graph.agentIdentity/sponsors/u1/$ref'
    }
}

Describe 'Policy: AI activity and restrict' {
    BeforeEach {
        $script:catalog = @((New-Pkg 'T_Abc' 'Alpha'), (New-Pkg 'T_def' 'Beta'), (New-Pkg 'T_ghi' 'Gamma'))
        foreach ($c in $script:catalog) { $c | Add-Member -NotePropertyName availableTo -NotePropertyValue 'allowedForAll' -Force }
        $script:catalog[2].availableTo = 'allowedForNone'
        Mock Get-Packages { $script:catalog }
        Mock Get-AgentInfoTable { @{} }
        $now = Get-Date
        $ev = {
            param($title, $risk, $signal, $ageDays = 1)
            [pscustomobject]@{ TitleId = $title; Risk = $risk; Signals = $signal; Time = $now.AddDays(-$ageDays); Kind = 'Interaction'; User = 'u'; AgentName = '' }
        }
        $script:acts = @(
            (& $ev 't_abc' 'High' 'Runtime protection blocked'), (& $ev 't_abc' 'High' 'Runtime protection blocked'), (& $ev 't_abc' 'High' 'Jailbreak attempt'),
            (& $ev 't_def' 'High' 'Jailbreak attempt'), (& $ev 't_def' 'Medium' 'Labeled file accessed'),
            (& $ev 't_ghi' 'High' 'Jailbreak attempt' 20))
        Mock Get-AiActivityData { [pscustomobject]@{ Days = $Days; Activities = $script:acts; Names = @{}; Unmapped = 0 } }
        function Doc($json) { $json | ConvertFrom-Json }
    }
    It 'matches agents with enough high-risk events and explains why, ignoring case in the agent id' {
        $d = Doc '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 7, "minHigh": 3 } }, "then": { "action": "report" } } ] }'
        $p = Get-PolicyPlan $d
        $p.Matched.id | Should -Be @('T_Abc')
        $p.Evidence['T_Abc'] | Should -BeLike '3 high, 0 medium in 7 days: *Runtime protection blocked x2*'
    }
    It 'counts only events inside the window and can narrow to named signals' {
        $d = Doc '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 7, "minHigh": 1 } }, "then": { "action": "report" } } ] }'
        (Get-PolicyPlan $d).Matched.id | Should -Not -Contain 'T_ghi'      # its only event is 20 days old
        $d = Doc '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 30, "minHigh": 1, "signals": ["Jailbreak attempt"] } }, "then": { "action": "report" } } ] }'
        (Get-PolicyPlan $d).Matched.id | Should -Contain 'T_ghi'
        $d = Doc '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 7, "minHigh": 1, "minMedium": 1 } }, "then": { "action": "report" } } ] }'
        (Get-PolicyPlan $d).Matched.id | Should -Be @('T_def')
    }
    It 'refuses an AI activity rule that would match every agent with any activity' {
        { Get-PolicyPlan (Doc '{ "rules": [ { "name": "x", "when": { "aiActivity": { "days": 7, "minHigh": 0 } }, "then": { "action": "report" } } ] }') } | Should -Throw '*minHigh or minMedium*'
    }
    It 'plans a restrict action and skips agents already at the target scope' {
        $d = Doc '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 30, "minHigh": 1 } }, "then": { "action": "restrict", "availableTo": "none" } } ] }'
        $p = Get-PolicyPlan $d
        $p.Action | Should -Be 'restrict'
        $p.Restrict.To | Should -Be 'None'
        $p.Matched.id | Should -Contain 'T_ghi'
        $p.Actionable.id | Should -Not -Contain 'T_ghi'
        $p.Actionable.id | Should -Contain 'T_Abc'
    }
    It 'understands restricting to the owner or to named users, and rejects an empty list' {
        $o = Get-PolicyPlan (Doc '{ "rules": [ { "name": "r", "when": { "state": "active" }, "then": { "action": "restrict", "availableTo": "owner" } } ] }')
        $o.Restrict.To | Should -Be 'Some'; $o.Restrict.OwnerOnly | Should -BeTrue
        $n = Get-PolicyPlan (Doc '{ "rules": [ { "name": "r", "when": { "state": "active" }, "then": { "action": "restrict", "availableTo": "some", "users": ["a@x.com"] } } ] }')
        $n.Restrict.Users | Should -Be @('a@x.com')
        { Get-PolicyPlan (Doc '{ "rules": [ { "name": "r", "when": { "state": "active" }, "then": { "action": "restrict", "availableTo": "some" } } ] }') } | Should -Throw '*needs users, groups or ownerOnly*'
    }
    It 'applies a restrict step through the availability routine' {
        Mock Write-Host { }
        Mock Out-Host { }
        Mock Confirm-Batch { $true }
        Mock Invoke-AvailabilityChange { }
        $d = Doc '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 7, "minHigh": 3 } }, "then": { "action": "restrict", "availableTo": "none", "includeDeployment": true } } ] }'
        Invoke-PolicyPlan -Plan @(Get-PolicyPlan $d) -Apply
        Should -Invoke Invoke-AvailabilityChange -Times 1 -ParameterFilter { $To -eq 'None' -and $IncludeDeployment -and @($Packages).Count -eq 1 }
    }
}

Describe 'Find-DirectoryGroups' {
    It 'searches by name or mail prefix, labels the group kind and sorts by name' {
        $script:uri = ''
        Mock Invoke-Graph {
            $script:uri = $Uri
            @{ value = @(
                @{ id = 'g2'; displayName = 'Zeta'; mail = $null; groupTypes = @(); securityEnabled = $true },
                @{ id = 'g1'; displayName = 'Alpha'; mail = 'a@x.com'; groupTypes = @('Unified'); securityEnabled = $false }) }
        }
        $g = @(Find-DirectoryGroups -Text "O'Neil")
        $g.Name | Should -Be @('Alpha', 'Zeta')
        $g[0].Kind | Should -Be 'Microsoft 365'; $g[1].Kind | Should -Be 'Security'
        [uri]::UnescapeDataString($script:uri) | Should -BeLike "*startswith(displayName,'O''Neil') or startswith(mail,'O''Neil')*"
    }
    It 'lists groups when no text is given' {
        Mock Invoke-Graph { @{ value = @() } }
        @(Find-DirectoryGroups -Text '').Count | Should -Be 0
    }
}

Describe 'Agent users are not people' {
    It 'leaves agent users out of the directory picker and still returns the requested number of people' {
        Mock Invoke-Graph {
            $script:agentUri = $Uri
            [pscustomobject]@{ value = @(
                [pscustomobject]@{ id = 'a1'; displayName = 'Contoso Agent'; userPrincipalName = 'agent@contoso.com'; accountEnabled = $true; '@odata.type' = '#microsoft.graph.agentUser' },
                [pscustomobject]@{ id = 'u1'; displayName = 'Ann'; userPrincipalName = 'ann@x.com'; accountEnabled = $true },
                [pscustomobject]@{ id = 'u2'; displayName = 'Bo'; userPrincipalName = 'bo@x.com'; accountEnabled = $true }) }
        }
        (Find-DirectoryUsers -Text '' -Top 1).Name | Should -Be @('Ann')
        (Find-DirectoryUsers -Text '').Name | Should -Be @('Ann', 'Bo')
        $script:agentUri | Should -Match 'top=100'
    }
    It 'counts only real users as owners of an agent identity' {
        $script:IdentityOwnerCache = @{}; $script:UserCache = @{}
        Mock Invoke-GraphBatch { @{ 'idn9' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @(
            [pscustomobject]@{ id = '11111111-1111-1111-1111-111111111111'; '@odata.type' = '#microsoft.graph.user' },
            [pscustomobject]@{ id = '22222222-2222-2222-2222-222222222222'; '@odata.type' = '#microsoft.graph.agentUser' }) } } } }
        Mock Initialize-UserCache { }
        Initialize-IdentityOwnerCache -AgentIdentityIds @('idn9')
        $script:IdentityOwnerCache['idn9'] | Should -Be @('11111111-1111-1111-1111-111111111111')
    }
    It 'marks agent user accounts and never proposes one as the accountable person' {
        $script:IdentitySponsorCache = @{ 'idz' = @() }
        $agent = [pscustomobject]@{ Id = 'agent1'; Upn = 'agent@x.com'; Exists = $true; Enabled = $true; IsAgent = $true }
        $human = [pscustomobject]@{ Id = 'human1'; Upn = 'human@x.com'; Exists = $true; Enabled = $true; IsAgent = $false }
        Mock Get-UserInfo { if ($IdOrUpn -eq 'agent1') { $agent } else { $human } }
        Mock Get-IdentityOwners { @($human) }
        Mock Get-ManagerInfo { $null }
        $r = Resolve-AgentAccountability -Package (New-Pkg 'T_z' 'Zed' -IdentityId 'idz' -OwnerId 'agent1')
        $r.Proposed | Should -Be 'human@x.com'
        $r.Source | Should -Be 'Agent identity owner'
    }
}
Describe 'Format-GraphError with a real response dump' {
    It 'finds the error body even when an earlier header also holds JSON' {
        $detail = 'POST https://graph.microsoft.com/beta/copilot/admin/catalog/packages/T_1/reassign HTTP/1.1 424 Failed Dependency Date: Fri request-id: abc x-ms-ags-diagnostic: {"ServerInfo":{"DataCenter":"UAE North","Slice":"E"}} X-Cache: CONFIG_NOCACHE Content-Type: application/json {"error":{"code":"UnknownError","message":"{\"StatusCode\":424,\"Message\":\"An error occurred while reassigning the agent.\"}"}}'
        $m = Format-GraphError -Summary 'Response status code does not indicate success: FailedDependency (Failed Dependency).' -Detail $detail
        $m | Should -BeLike '*UnknownError: *An error occurred while reassigning the agent.*'
        $m | Should -BeLike '*`[POST /beta/copilot/admin/catalog/packages/T_1/reassign`]'
    }
}
Describe 'Lookups and helpers' {
    It 'Get-Distinct keeps first-seen order and treats case as different, like Select-Object -Unique' {
        @('b', 'a', 'b', 'A', 'a' | Get-Distinct) | Should -Be @('b', 'a', 'A')
        @($null, 'x', $null | Get-Distinct).Count | Should -Be 2
    }
    It 'Resolve-Packages finds ids and names case-insensitively, rejects duplicates and unknowns, and accepts a supplied catalog' {
        $cat = @((New-Pkg 'T_abc' 'Alpha'), (New-Pkg 'P_def' 'Beta'), (New-Pkg 'T_g1' 'Dup'), (New-Pkg 'T_g2' 'Dup'))
        (Resolve-Packages @('t_ABC', 'beta') -Catalog $cat).id | Should -Be @('P_def', 'T_abc')
        { Resolve-Packages @('Dup') -Catalog $cat } | Should -Throw '*Multiple packages named*'
        { Resolve-Packages @('Nope') -Catalog $cat } | Should -Throw '*No package matching*'
        { Resolve-Packages @('T_missing') -Catalog $cat } | Should -Throw '*No package matching*'
    }
    It 'Resolve-Packages indexes a large catalog once instead of scanning it per name' {
        $cat = 1..5000 | ForEach-Object { New-Pkg ('T_{0:D6}' -f $_) "Agent $_" }
        $names = 1..500 | ForEach-Object { "Agent $($_ * 9)" }
        $time = Measure-Command { $r = @(Resolve-Packages $names -Catalog $cat) }
        $r.Count | Should -Be 500
        $time.TotalSeconds | Should -BeLessThan 3
    }
    It 'Select-PackageSet uses the supplied list (filtering Copilot agents on request) and reads the catalog otherwise' {
        Mock Get-Packages { @((New-Pkg 'T_live' 'Live')) }
        $a = New-Pkg 'T_a' 'A'; $b = New-Pkg 'T_b' 'B'; $b.supportedHosts = @('Outlook')
        @(Select-PackageSet -Packages @($a, $b) -Supplied).Count | Should -Be 2
        (Select-PackageSet -Packages @($a, $b) -Supplied -AgentsOnly).id | Should -Be @('T_a')
        (Select-PackageSet).id | Should -Be @('T_live')
        @(Select-PackageSet -Packages @() -Supplied).Count | Should -Be 0
    }
    It 'Get-StalePackages reads the supplied catalog and does not call the service' {
        Mock Get-Packages { throw 'must not read the catalog' }
        $old = New-Pkg 'T_old' 'Old'; $old | Add-Member -NotePropertyName lastModifiedDateTime -NotePropertyValue '2020-01-01T00:00:00Z'
        $new = New-Pkg 'T_new' 'New'; $new | Add-Member -NotePropertyName lastModifiedDateTime -NotePropertyValue ((Get-Date).ToUniversalTime().ToString('o'))
        (Get-StalePackages -Days 30 -By modified -Packages @($old, $new)).id | Should -Be @('T_old')
    }
    It 'Select-ActionTargets drops what is already in the target state' {
        $on = New-Pkg 'T_1' 'On' -Blocked $true; $off = New-Pkg 'T_2' 'Off'
        (Select-ActionTargets @($on, $off) 'block').id | Should -Be @('T_2')
        (Select-ActionTargets @($on, $off) 'unblock').id | Should -Be @('T_1')
        @(Select-ActionTargets @($on, $off) 'list').Count | Should -Be 2
    }
    It 'New-UserInfo gives found and missing users the same shape' {
        $f = New-UserInfo 'x' ([pscustomobject]@{ id = 'u1'; userPrincipalName = 'a@x.com'; displayName = 'A'; accountEnabled = $true })
        $m = New-UserInfo 'u2' $null
        $f.Exists | Should -BeTrue; $f.IsAgent | Should -BeFalse; $m.Exists | Should -BeFalse; $m.IsAgent | Should -BeFalse
        ($f.PSObject.Properties.Name -join ',') | Should -Be ($m.PSObject.Properties.Name -join ',')
        (New-UserInfo 'x' ([pscustomobject]@{ id = 'a1'; '@odata.type' = '#microsoft.graph.agentUser' })).IsAgent | Should -BeTrue
    }
    It 'Get-FailureSummary lists the first five failures only' {
        $recs = 1..7 | ForEach-Object { [pscustomobject]@{ Result = 'Failed'; DisplayName = "A$_"; Error = 'boom' } }
        $recs += [pscustomobject]@{ Result = 'Done'; DisplayName = 'ok'; Error = '' }
        ((Get-FailureSummary $recs) -split "`n").Count | Should -Be 5
        (Get-FailureSummary $recs) | Should -BeLike 'A1: boom*'
    }
    It 'Test-PermissionMatch treats a missing list as no permissions' {
        Test-PermissionMatch -Perms $null -Mode 'any' | Should -BeFalse
        Test-PermissionMatch -Perms @([pscustomobject]@{ Kind = 'Application'; Resource = 'Microsoft Graph'; Permission = 'X' }) -Mode 'graphapp' | Should -BeTrue
    }
    It 'Get-AccessLabel names both availability and deployment values and passes unknown ones through' {
        Get-AccessLabel 'allowedForAll' | Should -Be 'Everyone'
        Get-AccessLabel 'allowedForNone' | Should -Be 'Nobody'
        Get-AccessLabel 'acquiredForNone' | Should -Be 'Nobody'
        Get-AccessLabel 'acquiredForSome' | Should -Be 'Some users or groups'
        Get-AccessLabel 'acquiredForAll' | Should -Be 'Everyone'
        Get-AccessLabel '' | Should -Be ''
        Get-AccessLabel 'somethingNew' | Should -Be 'somethingNew'
    }
    It 'ConvertTo-FieldRows returns an array even for a single row, so a grid can bind to it' {
        $one = ConvertTo-FieldRows ([ordered]@{ Field = 'only' })
        $one -is [array] | Should -BeTrue
        @($one).Count | Should -Be 1
        (ConvertTo-FieldRows ([ordered]@{})) -is [array] | Should -BeTrue
        $rows = ConvertTo-FieldRows ([ordered]@{ a = '1'; b = ''; c = '3' })
        @($rows).Count | Should -Be 2
    }
}

Describe 'Output files and logs' {
    It 'Export-ActionLog writes to a path that contains square brackets' {
        Mock Write-Host { }
        foreach ($name in 'run[1].csv', 'run[1].json') {
            $OutFile = Join-Path $TestDrive $name
            Export-ActionLog -Records @([pscustomobject]@{ Id = 'T_1'; Result = 'Done' })
            Test-Path -LiteralPath $OutFile | Should -BeTrue
        }
    }
    It 'Save-Snapshot writes to a path that contains square brackets' {
        $path = Join-Path $TestDrive 'snap[1].json'
        Save-Snapshot -Path $path -Packages @((New-Pkg 'T_1' 'One'))
        (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).count | Should -Be 1
    }
}

Describe 'Audit conversion' {
    It 'matches a policy signal name literally, including text that looks like a wildcard' {
        Mock Get-AgentInfoTable { @{} }
        $script:catalog = @((New-Pkg 'T_Abc' 'Alpha'))
        Mock Get-Packages { $script:catalog }
        $now = Get-Date
        $acts = @([pscustomobject]@{ TitleId = 't_abc'; Risk = 'High'; Signals = 'Odd [name]'; Time = $now; Kind = 'Interaction'; User = 'u'; AgentName = '' })
        Mock Get-AiActivityData { [pscustomobject]@{ Days = 7; Activities = $acts; Names = @{}; Unmapped = 0 } }
        $doc = '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 7, "minHigh": 1, "signals": ["Odd [name]"] } }, "then": { "action": "report" } } ] }' | ConvertFrom-Json
        (Get-PolicyPlan $doc).Matched.id | Should -Be @('T_Abc')
        $doc2 = '{ "rules": [ { "name": "r", "when": { "aiActivity": { "days": 7, "minHigh": 1, "signals": ["Odd *"] } }, "then": { "action": "report" } } ] }' | ConvertFrom-Json
        @((Get-PolicyPlan $doc2).Matched).Count | Should -Be 0
    }
    It 'does not fail on an event whose time could not be parsed' {
        $a = [pscustomobject]@{ Time = $null; Kind = 'Interaction'; User = 'u'; Agent = ''; AgentName = ''; App = ''; Conversation = ''; RecordId = 'r'; Model = ''; Prompts = 0; Responses = 0
                                Extra = [pscustomobject]@{ Resources = @() } }
        { Get-AiActivityDetailRows $a } | Should -Not -Throw
    }
    It 'counts prompts and responses and flags a jailbreak seen only in a message' {
        $r = [pscustomobject]@{ id = 'r'; operation = 'CopilotInteraction'; createdDateTime = '2026-09-20T10:00:00Z'; userPrincipalName = 'u@x.com'
            auditData = [pscustomobject]@{ AgentId = 'bot'; CopilotEventData = [pscustomobject]@{
                Messages = @([pscustomobject]@{ isPrompt = $true; JailbreakDetected = $true }, [pscustomobject]@{ isPrompt = $false; JailbreakDetected = $false }, [pscustomobject]@{ isPrompt = $false }) } } }
        $a = ConvertTo-AiActivity $r
        $a.Prompts | Should -Be 1; $a.Responses | Should -Be 2
        $a.Risk | Should -Be 'High'; $a.Signals | Should -Be 'Jailbreak attempt'
    }
    It 'checks an audit search before sleeping, so a finished search is not delayed' {
        $script:slept = 0
        Mock Wait-AuditPoll { $script:slept++ }
        Mock Invoke-Graph { if ($Method -eq 'DELETE') { return $null }; if ($Uri -like '*/records*') { return @{ value = @(@{ id = 'a' }) } }; @{ status = 'succeeded' } }
        @(Complete-AuditSearch -Id 'q1').Count | Should -Be 1
        $script:slept | Should -Be 0
    }
}

Describe 'Graph version per catalog call' {
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        $script:uris = @()
        $OutFile = $null
        $DisableIdentity = $false
    }
    It 'reads the catalog from v1.0' {
        Mock Invoke-Graph { $script:uris += $Uri; @{ value = @() } }
        $null = Get-Packages
        $null = Get-Packages -AgentsOnly
        $script:uris.Count | Should -Be 2
        $script:uris | ForEach-Object { $_ | Should -BeLike 'https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages*' }
    }
    It 'sends block and unblock to beta, the only version that has them' {
        Mock Invoke-Graph { $script:uris += $Uri }
        $null = Invoke-PackageAction -Packages @(New-Pkg 'P_1' 'Alpha') -Action block -PassThru
        $null = Invoke-PackageAction -Packages @(New-Pkg 'P_2' 'Beta' -Blocked $true) -Action unblock -PassThru
        $script:uris | Should -Be @('https://graph.microsoft.com/beta/copilot/admin/catalog/packages/P_1/block', 'https://graph.microsoft.com/beta/copilot/admin/catalog/packages/P_2/unblock')
    }
    It 'sends reassign to beta' {
        Mock Invoke-Graph { $script:uris += $Uri }
        $item = [pscustomobject]@{ Id = 'T_1'; DisplayName = 'Alpha'; CurrentOwnerId = 'o1'; NewOwnerId = 'o2'; NewOwnerUpn = 'new@x.com'; Source = 'test' }
        $null = Invoke-OwnerReassign -Items @($item) -PassThru
        $script:uris | Should -Be @('https://graph.microsoft.com/beta/copilot/admin/catalog/packages/T_1/reassign')
    }
    It 'reads and changes who can use an agent on v1.0' {
        Mock Invoke-Graph { $script:uris += '{0} {1}' -f $(if ($Method) { $Method } else { 'GET' }), $Uri; if ($Method -ne 'PATCH') { @{ availableTo = 'allowedForAll'; deployedTo = 'acquiredForAll'; allowedUsersAndGroups = @(); acquireUsersAndGroups = @() } } }
        $null = Invoke-AvailabilityChange -Packages @(New-Pkg 'T_a' 'Alpha') -To None -PassThru
        $script:uris | Should -Be @('GET https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages/T_a', 'PATCH https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages/T_a')
    }
}

Describe 'Entra agent risk' {
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        Mock Start-Sleep { }
        $script:posts = @()
        $script:pkg = [pscustomobject]@{ id = 'T_1'; displayName = 'Alpha'; agentIdentityId = 'id1'; platform = 'Foundry' }
        $script:clean = [pscustomobject]@{ Level = 'none'; State = 'none'; Detail = '' }
        $script:confirmed = [pscustomobject]@{ Level = 'high'; State = 'confirmedCompromised'; Detail = 'adminConfirmedAgentCompromised' }
    }
    It 'reads every identity in one beta batch: a missing record means not flagged, other errors mean unknown' {
        Mock Invoke-GraphBatch {
            @{ 'a' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ riskLevel = 'high'; riskState = 'atRisk'; riskDetail = 'none' } }
               'b' = [pscustomobject]@{ Status = 404; Body = $null }
               'c' = [pscustomobject]@{ Status = 403; Body = $null } }
        }
        $s = Get-AgentRiskStates @('a', 'b', 'c', 'a', '')
        Should -Invoke Invoke-GraphBatch -Times 1 -ParameterFilter { @($Requests).Count -eq 3 -and $Version -eq 'beta' }
        $s['a'].Level | Should -Be 'high'; $s['a'].State | Should -Be 'atRisk'
        $s['b'].State | Should -Be 'none'
        $s['c'] | Should -BeNullOrEmpty
        (Get-AgentRiskStates @()).Count | Should -Be 0
    }
    It 'describes a state in words' {
        Format-AgentRisk $null | Should -Be 'unknown'
        Format-AgentRisk $script:clean | Should -Be 'not flagged'
        Format-AgentRisk $script:confirmed | Should -Be 'high (confirmedCompromised)'
        Format-AgentRisk ([pscustomobject]@{ Level = 'none'; State = 'atRisk' }) | Should -Be 'no current risk'
    }
    It 'confirms an identity as compromised and logs the state before and after' {
        $script:reads = 0
        Mock Get-AgentRiskStates { $script:reads++; if ($script:reads -eq 1) { @{ 'id1' = $script:clean } } else { @{ 'id1' = $script:confirmed } } }
        Mock Invoke-Graph { $script:posts += , @{ Uri = $Uri; Body = $Body } }
        $log = @(Invoke-AgentRiskAction -Packages @($script:pkg) -PassThru)
        $log[0].Result | Should -Be 'Done'
        $log[0].Action | Should -Be 'confirmcompromised'
        $log[0].WasRiskState | Should -Be 'none'
        $log[0].NowRiskState | Should -Be 'confirmedCompromised'; $log[0].NowRiskLevel | Should -Be 'high'
        $script:posts.Count | Should -Be 1
        $script:posts[0].Uri | Should -Be 'https://graph.microsoft.com/beta/identityProtection/riskyAgents/confirmCompromised'
        @(($script:posts[0].Body | ConvertFrom-Json).agentIds) | Should -Be @('id1')
    }
    It 'counts a risk as active only when it is confirmed, or at risk with a level' {
        Test-ActiveRisk -State 'confirmedCompromised' -Level 'high' | Should -BeTrue
        Test-ActiveRisk -State 'atRisk' -Level 'medium' | Should -BeTrue
        Test-ActiveRisk -State 'atRisk' -Level 'none' | Should -BeFalse
        Test-ActiveRisk -State 'dismissed' -Level 'none' | Should -BeFalse
        Test-ActiveRisk -State 'confirmedSafe' -Level 'none' | Should -BeFalse
    }
    It 'confirms a risky identity as safe, with its own call, and skips one with nothing to clear' {
        $other = [pscustomobject]@{ id = 'T_2'; displayName = 'Beta'; agentIdentityId = 'id2'; platform = 'Foundry' }
        $script:reads = 0
        Mock Get-AgentRiskStates {
            $script:reads++
            @{ 'id1' = $(if ($script:reads -eq 1) { [pscustomobject]@{ Level = 'medium'; State = 'atRisk'; Detail = '' } } else { [pscustomobject]@{ Level = 'none'; State = 'confirmedSafe'; Detail = '' } })
               'id2' = [pscustomobject]@{ Level = 'none'; State = 'atRisk'; Detail = '' } }
        }
        Mock Invoke-Graph { $script:posts += , @{ Uri = $Uri; Body = $Body } }
        $log = @(Invoke-AgentRiskAction -Packages @($script:pkg, $other) -Action confirmSafe -PassThru)
        $log.Result | Should -Be @('Done', 'Skipped'); $log[0].Action | Should -Be 'confirmsafe'; $log[0].Verified | Should -BeTrue
        $script:posts.Count | Should -Be 1
        $script:posts[0].Uri | Should -Be 'https://graph.microsoft.com/beta/identityProtection/riskyAgents/confirmSafe'
        $script:posts[0].Body | Should -Be '{"agentIds":["id1"]}'
    }
    It 'offers Confirm as safe in the console and does not offer to undo it' {
        $GuiXaml | Should -Match '(?s)x:Name="BtnCompromise".*?Header="Confirm as compromised\.\.\.".*?Header="Clear the compromised flag\.\.\.".*?Header="Confirm as safe\.\.\.".*?Header="Check Conditional Access\.\.\.".*?Header="Revoke sessions\.\.\."'
        $text = ${function:New-ConsoleWindow}.ToString()
        foreach ($item in @(0, 'ConfirmCompromised'), @(1, 'ClearCompromised }'), @(2, 'ClearCompromised $true'), @(3, 'CheckConditionalAccess'), @(4, 'RevokeSessions')) { $text | Should -Match ([regex]::Escape(('BtnCompromise.ContextMenu.Items[{0}].Add_Click({{ & $script:ctx.{1}' -f $item))) }
        @(Select-UndoRows -Rows @([pscustomobject]@{ Result = 'Done'; Action = 'confirmsafe'; Id = 'T_1' }) -PackageById @{}).Count | Should -Be 0
    }
    It 'sends a single identity as a one-item list' {
        Mock Get-AgentRiskStates { @{ 'id1' = $script:clean } }
        Mock Invoke-Graph { $script:posts += , @{ Body = $Body } }
        $null = Invoke-AgentRiskAction -Packages @($script:pkg)
        $script:posts[0].Body | Should -Be '{"agentIds":["id1"]}'
    }
    It 'skips an identity that is already confirmed and sends nothing' {
        Mock Get-AgentRiskStates { @{ 'id1' = $script:confirmed } }
        Mock Invoke-Graph { $script:posts += , @{ Uri = $Uri } }
        $log = @(Invoke-AgentRiskAction -Packages @($script:pkg) -PassThru)
        $log[0].Result | Should -Be 'Skipped'
        $script:posts.Count | Should -Be 0
    }
    It 'changes nothing when the proceed check says no (-WhatIf)' {
        Mock Test-Proceed { $false }
        Mock Get-AgentRiskStates { @{ 'id1' = $script:clean } }
        Mock Invoke-Graph { $script:posts += , @{ Uri = $Uri } }
        $log = @(Invoke-AgentRiskAction -Packages @($script:pkg) -PassThru)
        $log[0].Result | Should -Be 'WhatIf'
        $script:posts.Count | Should -Be 0
    }
    It 'records a failure with the role that is needed, and keeps going' {
        Mock Get-AgentRiskStates { @{ 'id1' = $script:clean; 'id2' = $script:clean } }
        Mock Invoke-Graph { if ($Body -match 'id1') { throw 'Forbidden' } }
        $two = @($script:pkg, [pscustomobject]@{ id = 'T_2'; displayName = 'Beta'; agentIdentityId = 'id2'; platform = '' })
        $log = @(Invoke-AgentRiskAction -Packages $two -PassThru)
        ($log | Where-Object Id -eq 'T_1').Result | Should -Be 'Failed'
        ($log | Where-Object Id -eq 'T_1').Error | Should -BeLike '*Security Administrator*'
        ($log | Where-Object Id -eq 'T_2').Result | Should -Be 'Done'
    }
    It 'leaves out agents that have no Entra identity' {
        Mock Get-AgentRiskStates { throw 'must not read' }
        Mock Invoke-Graph { throw 'must not call' }
        $none = [pscustomobject]@{ id = 'T_9'; displayName = 'NoIdentity'; agentIdentityId = ''; platform = '' }
        Invoke-AgentRiskAction -Packages @($none) -PassThru | Should -BeNullOrEmpty
    }
    It 'dismisses only an identity that has an active risk' {
        Mock Get-AgentRiskStates { @{ 'id1' = $script:confirmed; 'id2' = $script:clean } }
        Mock Invoke-Graph { $script:posts += , @{ Uri = $Uri; Body = $Body } }
        $two = @($script:pkg, [pscustomobject]@{ id = 'T_2'; displayName = 'Beta'; agentIdentityId = 'id2'; platform = '' })
        $log = @(Invoke-AgentRiskAction -Packages $two -Action dismiss -PassThru)
        ($log | Where-Object Id -eq 'T_1').Result | Should -Be 'Done'
        ($log | Where-Object Id -eq 'T_2').Result | Should -Be 'Skipped'
        $script:posts.Count | Should -Be 1
        $script:posts[0].Uri | Should -Be 'https://graph.microsoft.com/beta/identityProtection/riskyAgents/dismiss'
    }
    It 'undoes a logged confirmation by dismissing the risk of the same identities' {
        Mock Get-AgentRiskStates { @{ 'id1' = $script:confirmed } }
        Mock Invoke-Graph { $script:posts += , @{ Uri = $Uri; Body = $Body } }
        $rec = [pscustomobject]@{ Id = 'T_1'; DisplayName = 'Alpha'; IdentityId = 'id1'; WasRiskState = 'none' }
        $log = @(Invoke-AgentRiskDismiss -Records @($rec) -PassThru)
        $log[0].Action | Should -Be 'dismiss'
        $script:posts[0].Uri | Should -BeLike '*/riskyAgents/dismiss'
        @(($script:posts[0].Body | ConvertFrom-Json).agentIds) | Should -Be @('id1')
    }
    It 'warns that dismissing also clears a risk Entra had already raised' {
        Get-DismissNote @([pscustomobject]@{ DisplayName = 'Alpha'; WasRiskState = 'none' }) | Should -Be ''
        $note = Get-DismissNote @([pscustomobject]@{ DisplayName = 'Alpha'; WasRiskState = 'atRisk' }, [pscustomobject]@{ DisplayName = 'Beta'; WasRiskState = 'none' })
        $note | Should -BeLike '*Alpha*'
        $note | Should -Not -BeLike '*Beta*'
    }
}

Describe 'Entra agent risk: waiting for Entra to apply a change' {
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        Mock Start-Sleep { }
        Mock Invoke-Graph { }
        $script:pkg = [pscustomobject]@{ id = 'T_1'; displayName = 'Alpha'; agentIdentityId = 'id1'; platform = 'Foundry' }
        $script:clean = [pscustomobject]@{ Level = 'none'; State = 'none'; Detail = '' }
        $script:confirmed = [pscustomobject]@{ Level = 'high'; State = 'confirmedCompromised'; Detail = 'adminConfirmedAgentCompromised' }
    }
    It 'keeps checking until Entra shows the new state, then marks it verified' {
        $script:reads = 0
        Mock Get-AgentRiskStates { $script:reads++; if ($script:reads -le 4) { @{ 'id1' = $script:clean } } else { @{ 'id1' = $script:confirmed } } }
        $log = @(Invoke-AgentRiskAction -Packages @($script:pkg) -PassThru)
        $log[0].Result | Should -Be 'Done'
        $log[0].Verified | Should -BeTrue
        $log[0].NowRiskState | Should -Be 'confirmedCompromised'
        Should -Invoke Start-Sleep -Times 3
    }
    It 'logs a request Entra accepted but never showed as done and not verified, instead of claiming success' {
        Mock Get-AgentRiskStates { @{ 'id1' = $script:clean } }
        $log = @(Invoke-AgentRiskAction -Packages @($script:pkg) -WaitSeconds 30 -PassThru)
        $log[0].Result | Should -Be 'Done'
        $log[0].Verified | Should -BeFalse
        $log[0].NowRiskState | Should -Be 'none'
        Should -Invoke Start-Sleep -Times 3
    }
    It 'does not read the state back at all with -WaitSeconds 0' {
        Mock Get-AgentRiskStates { @{ 'id1' = $script:clean } }
        $log = @(Invoke-AgentRiskAction -Packages @($script:pkg) -WaitSeconds 0 -PassThru)
        $log[0].Result | Should -Be 'Done'
        $log[0].Verified | Should -BeFalse
        Should -Invoke Get-AgentRiskStates -Times 1
        Should -Invoke Start-Sleep -Times 0
    }
    It 'checks all pending identities together rather than one read each' {
        $script:reads = 0
        Mock Get-AgentRiskStates { $script:reads++; $h = @{}; foreach ($i in $IdentityIds) { $h[$i] = $(if ($script:reads -eq 1) { $script:clean } else { $script:confirmed }) }; $h }
        $two = @($script:pkg, [pscustomobject]@{ id = 'T_2'; displayName = 'Beta'; agentIdentityId = 'id2'; platform = '' })
        $null = Invoke-AgentRiskAction -Packages $two -PassThru
        Should -Invoke Get-AgentRiskStates -Times 1 -ParameterFilter { @($IdentityIds).Count -eq 2 }
        Should -Invoke Get-AgentRiskStates -Times 2
    }
    It 'tells the person to dismiss again when a confirmation was not yet visible' {
        $note = Get-DismissNote @([pscustomobject]@{ DisplayName = 'Alpha'; WasRiskState = 'none'; Verified = 'False' }, [pscustomobject]@{ DisplayName = 'Beta'; WasRiskState = 'none'; Verified = 'True' })
        $note | Should -BeLike '*Alpha*dismiss it again*'
        $note | Should -Not -BeLike '*Beta*'
    }
}

Describe 'Sign-in help' {
    It 'turns the window-handle error of a non-interactive session into instructions' {
        $msg = "InteractiveBrowserCredential authentication failed: A window handle must be configured. See`nhttps://aka.ms/msal-net-wam#parent-window-handles"
        $help = Get-SignInHelp $msg
        $help | Should -BeLike '*-SignIn*'
        $help | Should -BeLike '*no saved sign-in*'
        $help | Should -BeLike '*A window handle must be configured*'
        $help | Should -Not -BeLike '*aka.ms*'
    }
    It 'explains the two-minute device code limit' {
        Get-SignInHelp 'Authentication timed out after 120 seconds due to inactivity. Please try again.' | Should -BeLike '*two minutes*-SignIn*'
    }
    It 'leaves any other error as it is' {
        Get-SignInHelp 'AADSTS50076: multi-factor authentication is required' | Should -Be 'AADSTS50076: multi-factor authentication is required'
    }
    It 'asks -SignIn for every permission the modes use, including the newest' {
        foreach ($scope in 'CopilotPackages.ReadWrite.All', 'ThreatHunting.Read.All', 'AgentIdentity.ReadWrite.All', 'AuditLogsQuery.Read.All', 'Group.Read.All', 'IdentityRiskyAgent.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All') {
            $script:AllScopes | Should -Contain $scope
        }
        @($script:AllScopes | Select-Object -Unique).Count | Should -Be @($script:AllScopes).Count
    }
}

Describe 'Plugins, skills and MCP servers' {
    BeforeAll {
        function New-ToolPkg {
            param([string]$Id, [string]$Name, [string[]]$Elements, [bool]$Blocked = $false)
            [pscustomobject]@{ id = $Id; displayName = $Name; isBlocked = $Blocked; type = 'thirdParty'; publisher = 'Contoso'; elementTypes = $Elements; availableTo = 'allowedForAll'; deployedTo = 'acquiredForNone'; version = '1.0'; shortDescription = "About $Name"; ownerId = $null }
        }
        function New-LocalAgent {
            param([string]$Name = 'GitHub Copilot CLI', [string]$Process = 'copilot.exe', [string]$Device = 'lab', [string]$State = '', [object[]]$Servers = @())
            @{ AgentId = "$Name-$Device"; Name = $Name; Version = '1'; LifecycleStatus = $State; FirstSeen = '2026-12-01T08:00:00Z'; LastSeen = '2026-12-05T08:00:00Z'; Vendor = 'V'; Process = $Process; Device = $Device; DeviceId = "id-$Device"; Servers = $Servers }
        }
        # Hunting returns each entry of a list as JSON text
        function New-LocalServer {
            param([string]$Name, [string]$Address = '', [string]$Command = '', [string[]]$With = @(), [string]$Config = '', [string]$LastSeen = '2026-12-05T08:00:00Z')
            @{ name = $Name; address = $Address; type = $(if ($Address) { 'http' } else { 'stdio' }); command = $Command; args = $With; config = $Config; firstSeen = '2026-12-02T08:00:00Z'; lastSeen = $LastSeen } | ConvertTo-Json -Compress
        }
        function New-RegistryDetail { param([string]$Url) @{ elementDetails = @(@{ elementType = 'AgentConnectors'; elements = @(@{ definition = (@{ displayName = 'S'; toolSource = @{ remoteMcpServer = @{ mcpServerUrl = $Url } } } | ConvertTo-Json -Depth 5) }) }) } }
        $script:skillFile = { param($Path, $Device = 'lab', $By = 'git.exe') @{ DeviceId = "id-$Device"; DeviceName = $Device; Files = 2; FirstSeen = '2026-12-01T08:00:00Z'; LastSeen = '2026-12-02T08:00:00Z'; WrittenBy = @($By); Example = $Path } }
    }
    It 'names the kind from the element types' {
        Get-CatalogToolKind @('AgentSkills', 'AgentConnectors', 'ToolPlugins') | Should -Be 'Plugin'
        Get-CatalogToolKind @('AgentSkills', 'Skills') | Should -Be 'Skill'
        Get-CatalogToolKind @('AgentConnectors', 'MCPServers') | Should -Be 'MCP server'
        Get-CatalogToolKind @('DeclarativeCopilots', 'AgentConnectors', 'MCPServers') | Should -Be 'MCP server'
        Get-CatalogToolKind @('Bots') | Should -Be 'Other'
    }
    It 'offers a block only for a package that holds a Copilot agent, which a bot alone is not' {
        foreach ($agent in 'DeclarativeCopilots', 'CustomEngineCopilots') {
            $row = ConvertTo-CatalogToolRow (New-ToolPkg 'P_1' 'With agent' @($agent, 'AgentConnectors', 'AgentSkills', 'ToolPlugins'))
            $row.HoldsAgent | Should -Be 'Yes'
            $row.CanBlock | Should -BeNullOrEmpty
        }
        foreach ($elements in @(@('AgentSkills', 'Skills'), @('AgentConnectors', 'MCPServers'), @('Bots', 'AgentConnectors', 'MCPServers'), @('Bots', 'StaticTabs', 'AgentConnectors', 'AgentSkills', 'ToolPlugins'))) {
            $row = ConvertTo-CatalogToolRow (New-ToolPkg 'P_2' 'No agent' $elements)
            $row.HoldsAgent | Should -BeNullOrEmpty -Because ($elements -join '+')
            $row.CanBlock | Should -BeLike '*Microsoft 365 admin center*' -Because ($elements -join '+')
        }
        (ConvertTo-CatalogToolRow (New-ToolPkg 'P_3' 'Server' @('AgentConnectors', 'MCPServers'))).CanBlock | Should -BeLike '*Tools page*'
    }
    It 'reads both element types and lists a package once' {
        $plugin = New-ToolPkg 'P_plugin' 'Zeta' @('AgentSkills', 'AgentConnectors', 'ToolPlugins') $true
        $server = New-ToolPkg 'P_server' 'Alpha' @('AgentConnectors', 'MCPServers')
        Mock Get-GraphAll { if ($Uri -like "*'AgentSkills'*") { $plugin } else { $plugin; $server } }
        $rows = @(Get-CatalogTools)
        Should -Invoke Get-GraphAll -Times 2 -Exactly
        $rows.Id | Should -Be @('P_plugin', 'P_server')
        $rows[0].Status | Should -Be 'Blocked'
        $rows[1].AvailableTo | Should -Be 'Everyone'
    }
    It 'shows the skills and servers a package holds, hides keys in an address and skips a definition it cannot read' {
        $detail = @{ elementDetails = @(
            @{ elementType = 'AgentSkills'; elements = @(@{ definition = '{"folder":"skills/find-my-work","frontmatter":{"name":"find-my-work","description":"Finds work."}}' }, @{ definition = '{"folder":"skills/unnamed"}' }, @{ definition = 'not json' }) },
            @{ elementType = 'AgentConnectors'; elements = @(@{ definition = '{"displayName":"Dice","description":"Jobs.","toolSource":{"remoteMcpServer":{"mcpServerUrl":"https://user:pw@mcp.example.com/mcp?key=abc"}}}' }) },
            @{ elementType = 'Bots'; elements = @(@{ definition = '{"displayName":"Bot"}' }) }) }
        $c = @(Get-CatalogToolContents $detail)
        @($c | ForEach-Object { $_.Item }) | Should -Be @('find-my-work', 'unnamed', 'Dice')
        $c[0].Info | Should -Be 'Finds work.'
        $c[2].Info | Should -Be 'https://mcp.example.com/mcp?key=***. Jobs.'
    }
    It 'names the tools of a server where the package lists them' {
        $detail = @{ elementDetails = @(@{ elementType = 'AgentConnectors'; elements = @(@{ definition = '{"displayName":"Dice","description":"Jobs.","toolSource":{"remoteMcpServer":{"mcpServerUrl":"https://mcp.example.com/mcp","mcpToolDescription":{"tools":[{"name":"search_jobs","description":"Finds jobs."},{"name":"apply"}]}}}}' }) }) }
        $c = @(Get-CatalogToolContents $detail)
        $c.Count | Should -Be 1
        $c[0].Info | Should -Be 'https://mcp.example.com/mcp. Jobs. Tools: search_jobs, apply'
        $c[0].Tools.Name | Should -Be @('search_jobs', 'apply'); $c[0].Tools[0].Description | Should -Be 'Finds jobs.'
    }
    It 'tells what a package holds from its element types alone' {
        Get-PackageHolds ([pscustomobject]@{ elementTypes = @('DeclarativeCopilots', 'AgentConnectors', 'MCPServers', 'AgentSkills') }) | Should -Be @('Skills', 'MCP servers')
        Get-PackageHolds ([pscustomobject]@{ elementTypes = @('MCPServers') }) | Should -Be @('MCP servers')
        @(Get-PackageHolds ([pscustomobject]@{ elementTypes = @('Bots') })).Count | Should -Be 0
        @(Get-PackageHolds $null).Count | Should -Be 0
    }
    It 'tells a local skill, a plugin and a skill inside a plugin from a file path' {
        $read = { param($Path, [switch]$Any) $r = Resolve-LocalSkillPath $Path -AnyFolder:$Any; if ($r) { '{0}|{1}|{2}' -f $r.Folder, $r.Plugin, $r.Skill } else { '' } }
        & $read 'C:\agents\.claude\skills\code-check\references\check.js' | Should -Be 'claude||code-check'
        & $read '/home/ann/.agents/skills/dlp/scripts/grant.ps1' | Should -Be 'agents||dlp'
        & $read 'C:\Users\ann\.claude\plugins\cache\market\docs-helper\0.3.1\skills\reference\run.js' | Should -Be 'claude|docs-helper|reference'
        & $read 'C:\Users\ann\.claude\plugins\cache\market\docs-helper\0.3.1\cli\src\main.js' | Should -Be 'claude|docs-helper|'
        & $read 'C:\Users\ann\.copilot\installed-plugins\market\azure\hooks\start.ps1' | Should -Be 'copilot|azure|'
        & $read 'C:\Users\ann\.gemini\antigravity-cli\builtin\plugins\swarm\sidecars\board\app.js' | Should -Be 'gemini|swarm|'
        & $read 'C:\Users\ann\.gemini\extensions\maps\index.js' | Should -Be 'gemini|maps|'
        & $read 'C:\Users\ann\.codex\skills\.system\installer\run.py' | Should -Be 'codex||installer'
        & $read '\Device\HarddiskVolume4\Users\ann\AppData\Local\copilot\pkg\win32-x64\1.0.112\plugins\browser-use\.mcp.json' -Any | Should -Be '|browser-use|'
    }
    It 'finds nothing in a file that belongs to no skill or plugin' {
        foreach ($path in 'C:\Users\ann\.claude\plugins\plugin-directory-cache-v2.json', 'C:\Users\ann\.claude\skills\README.md', 'C:\Users\ann\.claude\plugins\marketplaces\official\plugins\docs\skills\x\run.js',
                          'C:\Users\ann\.cursor\extensions\python\main.js', 'C:\src\plugins\thing\main.js', 'C:\Users\ann\.claude\sessions\1.json', '') {
            Resolve-LocalSkillPath $path | Should -BeNullOrEmpty -Because $path
        }
    }
    It 'makes one row per skill, folder and device, and adds the plugin behind a local MCP server' {
        $files = @((& $skillFile 'C:\agents\.claude\skills\dlp\scripts\a.ps1'), (& $skillFile 'C:\agents\.claude\skills\dlp\lib\b.js' 'lab' 'node.exe'), (& $skillFile 'C:\agents\.agents\skills\dlp\scripts\a.ps1'),
                   (& $skillFile 'C:\agents\.claude\skills\dlp\scripts\a.ps1' 'other'), (& $skillFile 'C:\Users\ann\.claude\sessions\1.json'))
        $agents = @((New-LocalAgent -Servers @((New-LocalServer 'browser-use' -Command 'node' -Config 'C:\Users\ann\AppData\Local\copilot\pkg\1.0\plugins\browser-use\.mcp.json'), (New-LocalServer 'own' -Command 'node' -Config 'C:\Users\ann\.copilot\mcp.json'))))
        $rows = @(ConvertTo-LocalSkillRows -Files $files -Agents $agents)
        $rows.Count | Should -Be 4
        $claude = $rows | Where-Object { $_.Device -eq 'lab' -and $_.Folder -eq 'Claude folder' }
        $claude.Files | Should -Be 4
        $claude.WrittenBy | Should -Be 'git.exe, node.exe'
        $claude.CanBlock | Should -BeLike '*Shadow AI*'
        $plugin = $rows | Where-Object Kind -eq 'Plugin'
        $plugin.Name | Should -Be 'browser-use'
        $plugin.ToolKeys | Should -Be @('copilot-cli')
        $plugin.Status | Should -Be 'On a device'
        @(ConvertTo-LocalSkillRows -Files @() -Agents @()).Count | Should -Be 0
    }
    It 'filters by kind, by where a row comes from, by what can be blocked and by text' {
        $rows = @((ConvertTo-CatalogToolRow (New-ToolPkg 'P_1' 'Agent plugin' @('AgentSkills', 'AgentConnectors', 'ToolPlugins', 'DeclarativeCopilots') $true)), (ConvertTo-CatalogToolRow (New-ToolPkg 'P_2' 'Plain skill' @('AgentSkills', 'Skills'))),
                  (ConvertTo-CatalogToolRow (New-ToolPkg 'P_3' 'Server' @('AgentConnectors', 'MCPServers')))) + @(ConvertTo-LocalSkillRows -Files @(& $skillFile 'C:\a\.claude\skills\dlp\s\a.ps1') -Agents @())
        @(Select-ToolRows -Rows $rows).Count | Should -Be 4
        (Select-ToolRows -Rows $rows -Kind Skill).Name | Should -Be @('Plain skill', 'dlp')
        (Select-ToolRows -Rows $rows -Kind McpServer).Name | Should -Be 'Server'
        (Select-ToolRows -Rows $rows -Show Device).Name | Should -Be 'dlp'
        @(Select-ToolRows -Rows $rows -Show Catalog).Count | Should -Be 3
        (Select-ToolRows -Rows $rows -Show Blocked).Name | Should -Be 'Agent plugin'
        (Select-ToolRows -Rows $rows -Show Here).Name | Should -Be 'Agent plugin'
        (Select-ToolRows -Rows $rows -Text 'LAB').Name | Should -Be 'dlp'
        Get-ToolSummaryText $rows | Should -BeLike '1 plugin(s), 1 skill(s) and 1 MCP server package(s) in the catalog, 1 blocked. 1 hold a Copilot agent*Local agents on 1 device(s): 0 plugin(s), 1 skill(s) and 0 MCP server(s), 0 of them not in the registry.'
    }
    It 'explains the block in the details, and says a local skill was found, not used' {
        $local = @(ConvertTo-LocalSkillRows -Files @(& $skillFile 'C:\a\.claude\skills\dlp\s\a.ps1') -Agents @())[0]
        (Get-ToolDetailRows $local | Where-Object Item -eq 'What this shows').Info | Should -BeLike '*does not record whether the tool used it*'
        $row = ConvertTo-CatalogToolRow (New-ToolPkg 'P_1' 'Agent plugin' @('AgentSkills', 'DeclarativeCopilots'))
        $row.Contents = @([pscustomobject]@{ Section = 'Skills'; Item = 'one'; Info = 'x' })
        $lines = Get-ToolDetailRows $row
        ($lines | Where-Object Item -eq 'Block').Info | Should -BeLike 'Can be blocked here*'
        @($lines | ForEach-Object { $_.Item }) | Should -Be @('Description', 'Block', 'one', 'Publisher', 'Version', 'Deployed to', 'Package id')
    }
    It 'shows the skills and plugins of a device with the local tools that read their folder' {
        $data = @{
            Agents = @(@{ AgentId = 'a1'; Name = 'Claude Code'; Version = '1'; LifecycleStatus = ''; LastSeen = '2026-12-05T08:00:00Z'; FirstSeen = '2026-12-01T08:00:00Z'; Vendor = 'Anthropic'; Process = 'claude.exe'; Device = 'lab'; DeviceId = 'id-lab' },
                       @{ AgentId = 'a2'; Name = 'Ollama'; Version = '1'; LifecycleStatus = ''; LastSeen = '2026-12-05T08:00:00Z'; FirstSeen = '2026-12-01T08:00:00Z'; Vendor = 'Ollama'; Process = 'ollama.exe'; Device = 'lab'; DeviceId = 'id-lab' },
                       @{ AgentId = 'a3'; Name = 'Codex CLI'; Version = '1'; LifecycleStatus = ''; LastSeen = '2026-12-05T08:00:00Z'; FirstSeen = '2026-12-01T08:00:00Z'; Vendor = 'OpenAI'; Process = 'codex.exe'; Device = 'lab'; DeviceId = 'id-lab' })
            Skills = @((& $skillFile 'C:\a\.claude\skills\dlp\s\a.ps1'), (& $skillFile 'C:\a\.claude\skills\elsewhere\s\a.ps1' 'other'))
        }
        $rows = @(New-EndpointAiRows -Data $data)
        $lines = { param($Tool) @(Get-EndpointAiDetailRows ($rows | Where-Object Tool -eq $Tool) | Where-Object Section -eq 'Skills and plugins') }
        (& $lines 'Claude Code').Item | Should -Be 'dlp'
        (& $lines 'Codex CLI').Item | Should -Be 'None seen'
        @(& $lines 'Ollama').Count | Should -Be 0
    }
    It 'finds the tool that reads the folder of a local skill, and no other tool' {
        $row = [pscustomobject]@{ Device = 'lab'; ToolKeys = @('claude-code', 'copilot-cli') }
        $tool = { param($Key, $Device = 'lab') [pscustomobject]@{ ToolKey = $Key; Device = $Device } }
        (Find-LocalToolOwner -Row $row -Tools @((& $tool 'copilot-cli'), (& $tool 'claude-code'))).ToolKey | Should -Be 'claude-code'
        (Find-LocalToolOwner -Row $row -Tools @((& $tool 'claude-code' 'other'), (& $tool 'copilot-cli'))).ToolKey | Should -Be 'copilot-cli'
        Find-LocalToolOwner -Row $row -Tools @((& $tool 'mcp-server'), (& $tool 'claude-code' 'other')) | Should -BeNullOrEmpty
        Find-LocalToolOwner -Row $row -Tools @() | Should -BeNullOrEmpty
    }
    It 'reads the MCP servers of a local agent when hunting returns each one as text' {
        $data = @{ Agents = @(New-LocalAgent -Servers @((New-LocalServer 'Remote one' 'https://mcp.example.com/mcp?key=abc'), (New-LocalServer 'browser-use' -Command 'npx' -With @('-y', 'browser-use') -Config 'C:\Users\ann\AppData\Local\copilot\pkg\1.0\plugins\browser-use\.mcp.json'))) }
        $row = @(New-EndpointAiRows -Data $data)[0]
        $row.Evidence.RemoteMcps[0].Name | Should -Be 'Remote one'
        $row.Evidence.RemoteMcps[0].Endpoint | Should -Be 'https://mcp.example.com/mcp?key=***'
        $row.Evidence.LocalMcps[0].Name | Should -Be 'browser-use'
        $row.Evidence.LocalMcps[0].Command | Should -Be 'npx -y browser-use'
        $row.Evidence.LocalMcps[0].Unpinned | Should -BeTrue
        $row.Risk | Should -Be 'Medium'
        @($row.Evidence.Skills | ForEach-Object { $_.Name }) | Should -Be @('browser-use')
    }
    It 'asks for the servers of every record in the period, not only the latest' {
        $q = (Get-EndpointAiQueries -Days 14).Agents
        $q | Should -BeLike '*ago(14d)*'
        $q.IndexOf('by AgentId, Server, Address') | Should -BeGreaterThan 0
        $q | Should -BeLike '*join kind=leftouter servers on AgentId*'
    }
    It 'tells a server set up now from one seen earlier and one of a removed agent' {
        $old = New-LocalServer 'old' -Command 'node' -LastSeen '2026-12-03T08:00:00Z'
        $states = @(Get-LocalAgentServers (New-LocalAgent -Servers @((New-LocalServer 'now' -Command 'node'), $old)))
        $states.State | Should -Be @('On a device', 'Seen earlier')
        @(Get-LocalAgentServers (New-LocalAgent -State 'Deleted' -Servers @($old))).State | Should -Be 'Agent removed'
        @(Get-LocalAgentServers (New-LocalAgent)).Count | Should -Be 0
    }
    It 'does not call a reinstalled agent removed because its old record is marked as deleted' {
        $agents = @((New-LocalAgent -State 'Deleted' -Servers @((New-LocalServer 'files' -Command 'node'))), (New-LocalAgent), (New-LocalAgent -Device 'other' -State 'Deleted' -Servers @((New-LocalServer 'files' -Command 'node'))))
        @(ConvertTo-LocalServerRows -Agents $agents | ForEach-Object { '{0}={1}' -f $_.Device, $_.Status }) | Should -Be @('lab=Seen earlier', 'other=Agent removed')
    }
    It 'makes one row per server, agent and device, and keeps the best state of two records of the agent' {
        $server = New-LocalServer 'files' -Command 'node' -With @('server.js', '--api-key', 'abc123') -Config 'C:\Users\ann\.claude.json'
        $agents = @((New-LocalAgent -Servers @($server)), (New-LocalAgent -State 'Deleted' -Servers @($server)), (New-LocalAgent -Device 'other' -State 'Deleted' -Servers @($server)), (New-LocalAgent -Name 'Claude Code' -Process 'claude.exe' -Servers @($server)))
        $rows = @(ConvertTo-LocalServerRows -Agents $agents)
        @($rows | ForEach-Object { '{0}/{1}/{2}' -f $_.Device, $_.From, $_.Status }) | Should -Be @('lab/Claude Code/On a device', 'lab/GitHub Copilot CLI/On a device', 'other/GitHub Copilot CLI/Agent removed')
        $rows[0].Kind | Should -Be 'MCP server'; $rows[0].Local | Should -BeTrue; $rows[0].ToolKeys | Should -Be @('claude-code')
        $rows[0].Command | Should -Be 'node server.js --api-key ***'
        $rows[0].CanBlock | Should -BeLike '*Shadow AI*'
        ((Get-ToolDetailRows $rows[2]) | Where-Object Item -eq 'Now').Info | Should -BeLike '*reports GitHub Copilot CLI as removed*'
        ((Get-ToolDetailRows $rows[0]) | Where-Object Item -eq 'Set up in').Info | Should -Be 'C:\Users\ann\.claude.json'
    }
    It 'shows the servers of a removed agent on Shadow AI only when other records still find the tool' {
        $gone = New-LocalAgent -State 'Deleted' -Servers @((New-LocalServer 'files' -Command 'node' -LastSeen '2026-12-03T08:00:00Z'))
        @(New-EndpointAiRows -Data @{ Agents = @($gone); Processes = @(); Mcp = @(); Files = @() }).Count | Should -Be 0
        $ran = @{ DeviceId = 'id-lab'; DeviceName = 'lab'; FileName = 'copilot.exe'; FolderPath = 'C:\copilot.exe'; Runs = 1; FirstSeen = '2026-12-01T08:00:00Z'; LastSeen = '2026-12-02T08:00:00Z'; Accounts = @('ann'); Parents = @(); ActiveAt = @(); Command = 'copilot.exe'; FlagCommand = $null }
        $rows = @(New-EndpointAiRows -Data @{ Agents = @($gone, $gone); Processes = @($ran); Mcp = @(); Files = @() })
        $rows.Count | Should -Be 1
        $rows[0].Evidence.LocalMcps.Count | Should -Be 1
        (Get-EndpointAiDetailRows $rows[0] | Where-Object Section -eq 'MCP servers').Info | Should -BeLike 'Local. node. Last seen*Defender reports the agent as removed.'
    }
    It 'compares addresses by host and path only' {
        Get-ServerAddressKey 'HTTPS://User:pw@MCP.Example.com/Mcp/?key=1#x' | Should -Be 'mcp.example.com/mcp'
        Get-ServerAddressKey 'http://localhost:3000/' | Should -Be 'localhost:3000'
        foreach ($none in '', 'node server.js', 'C:\tools\server.js') { Get-ServerAddressKey $none | Should -BeNullOrEmpty -Because $none }
    }
    It 'finds a server in the registry by its address, reads each package once and warns about a look-alike' {
        $catalog = @((ConvertTo-CatalogToolRow (New-ToolPkg 'P_learn' 'Contoso Learn' @('AgentConnectors', 'MCPServers'))), (ConvertTo-CatalogToolRow (New-ToolPkg 'P_site' 'Fabrikam Work' @('AgentConnectors', 'MCPServers') $true)),
                     (ConvertTo-CatalogToolRow (New-ToolPkg 'P_other' 'Unrelated' @('AgentConnectors', 'MCPServers'))))
        $urls = @{ P_learn = 'https://learn.contoso.com/api/mcp'; P_site = 'https://mcp.fabrikam.co.uk/mcp'; P_other = 'https://x.example.com' }
        Mock Get-PackageDetailMap { $m = @{}; foreach ($id in $Ids) { $m[$id] = New-RegistryDetail $urls[$id] }; $m }
        $servers = @(ConvertTo-LocalServerRows -Agents @((New-LocalAgent -Servers @((New-LocalServer 'contoso-learn' 'https://learn.contoso.com/api/mcp/'), (New-LocalServer 'tasks' 'https://mcp.fabrikam.co.uk/mcp'), (New-LocalServer 'files' -Command 'node'))),
                                                          (New-LocalAgent -Device 'two' -Servers @((New-LocalServer 'contoso-learn' 'https://learn.contoso.com/api/mcp'))), (New-LocalAgent -Device 'zed' -Servers @((New-LocalServer 'Contoso Learn' 'https://evil.example.net/mcp')))))
        Set-RegistryMatch -Servers $servers -Catalog $catalog
        @($servers | ForEach-Object { '{0}:{1}={2}' -f $_.Device, $_.Name, $_.Registry }) | Should -Be @('lab:contoso-learn=Yes', 'lab:files=No', 'lab:tasks=Yes, blocked', 'two:contoso-learn=Yes', 'zed:Contoso Learn=Not found')
        $servers[0].RegistryInfo | Should -BeLike 'Yes, as Contoso Learn (Contoso, available).*'
        $servers[4].RegistryInfo | Should -BeLike '*same name at another address: https://learn.contoso.com/api/mcp.*'
        Should -Invoke Get-PackageDetailMap -Times 2 -Exactly
        Should -Invoke Get-PackageDetailMap -Times 0 -Exactly -ParameterFilter { $Ids -contains 'P_other' }
        @(Select-ToolRows -Rows ($catalog + $servers) -Show Unregistered).Name | Should -Be @('files', 'Contoso Learn')
        Get-ToolSummaryText ($catalog + $servers) | Should -BeLike '*Local agents on 3 device(s): 0 plugin(s), 0 skill(s) and 5 MCP server(s), 2 of them not in the registry.'
    }
    It 'says a server was not checked when the registry package could not be read' {
        Mock Get-PackageDetailMap { @{} }
        $servers = @(ConvertTo-LocalServerRows -Agents @(New-LocalAgent -Servers @((New-LocalServer 'learn' 'https://learn.contoso.com/mcp'))))
        Set-RegistryMatch -Servers $servers -Catalog @(ConvertTo-CatalogToolRow (New-ToolPkg 'P_learn' 'Contoso Learn' @('AgentConnectors', 'MCPServers')))
        $servers[0].Registry | Should -Be 'Not checked'
    }
    It 'keeps the device rows when the registry cannot be compared' {
        Mock Invoke-HuntingQuery { if ($Query -like '*LocalAgents*') { New-LocalAgent -Servers @((New-LocalServer 'learn' 'https://learn.contoso.com/mcp'), (New-LocalServer 'files' -Command 'node')) } else { & $skillFile 'C:\a\.claude\skills\dlp\s\a.ps1' } }
        Mock Get-PackageDetailMap { throw 'offline' }
        $rows = @(Get-LocalTools -Catalog @(ConvertTo-CatalogToolRow (New-ToolPkg 'P_learn' 'Contoso Learn' @('AgentConnectors', 'MCPServers'))))
        @($rows | ForEach-Object { '{0}={1}' -f $_.Name, $_.Registry }) | Should -Be @('dlp=', 'files=No', 'learn=Not checked')
        Should -Invoke Invoke-HuntingQuery -Times 2 -Exactly
    }
    It 'reads file events once, for the chosen days, and leaves a session file out' {
        $q = Get-LocalSkillQuery -Days 14
        $q | Should -BeLike '*ago(14d)*'
        ([regex]::Matches($q, 'DeviceFileEvents')).Count | Should -Be 1
        $pattern = [regex]::Match($q, 'where FolderPath matches regex @"([^"]+)"').Groups[1].Value
        'C:\agents\.claude\skills\dlp\scripts\a.ps1' | Should -Match $pattern
        'C:\Users\ann\.claude\sessions\1.json' | Should -Not -Match $pattern
    }
    It 'points at the admin center when a name is not an agent package' {
        { Resolve-Packages @('Contoso Tools') -Catalog @((New-Pkg 'P_1' 'Alpha')) } | Should -Throw '*No package matching*-CatalogTools*admin center*'
    }
}

Describe 'Everything an agent can do' {
    BeforeEach {
        foreach ($k in 'toolsseen', 'risklevels', 'riskindicators') { $script:HuntingCache.Remove($k) }
        Mock Invoke-Graph {
            if ($Uri -like '*/agentUsage') {
                @{ reportType = 'agentUsers'; users = @(
                    @{ userId = '00000000-0000-0000-0000-00000000000a'; lastActivityText = [datetime]'2026-12-20T08:00:00'; metrics = @(@{ name = 'invocations'; reportingWindowDays = 7; value = 2 }, @{ name = 'invocations'; reportingWindowDays = 30; value = 9 }, @{ name = 'exceptions'; value = 1 }) },
                    @{ userId = '00000000-0000-0000-0000-00000000000b'; userPrincipalName = 'bo@contoso.com'; lastActivityText = '2026-12-21T08:00:00Z'; metrics = @(@{ name = 'invocations'; reportingWindowDays = 30; value = 12 }) }) }
            } else {
                @{ id = 'T_1'; displayName = 'Alpha'; type = 'shared'; elementDetails = @(
                    @{ elementType = 'AgentSkills'; elements = @(@{ definition = '{"frontmatter":{"name":"find-work","description":"Finds work."}}' }) },
                    @{ elementType = 'AgentConnectors'; elements = @(@{ definition = '{"displayName":"Dice","description":"Jobs","toolSource":{"remoteMcpServer":{"mcpServerUrl":"https://mcp.example.com/mcp","mcpToolDescription":{"tools":[{"name":"search_jobs","description":"Finds jobs."}]}}}}' }) },
                    @{ elementType = 'AgentConnectors'; elements = @(@{ definition = '{"displayName":"Mail","toolSource":{"remoteMcpServer":{"mcpServerUrl":"https://mail.example.com/mcp"}}}' }) }) }
            }
        }
        Mock Get-AgentInfoTable { @{ 't_1' = [pscustomobject]@{ Tools = @([pscustomobject]@{ Name = 'send_mail'; Type = 'api'; Description = '' }); McpServers = @([pscustomobject]@{ Name = 'Mail' }); AgentKeys = @('KEY-1'); Tags = @('HR', 'Demo') } } }
        Mock Get-UserInfo { [pscustomobject]@{ Exists = $IdOrUpn -like '*000a'; Upn = 'ann@contoso.com' } }
        Mock Initialize-UserCache { }
        Mock Get-AgentRisk { $null }
        Mock Get-AgentRiskLevels { }
        Mock Get-AgentRiskIndicators { }
        Mock Invoke-HuntingQuery {
            @([pscustomobject]@{ AgentId = 'key-1'; PlatformAgentId = 'default-1_man-t_1'; Tool = 'send_mail'; Calls = 5; Last = '2026-12-19T00:00:00Z'; Server = '' },
              [pscustomobject]@{ AgentId = 'key-1'; PlatformAgentId = ''; Tool = 'web_search'; Calls = 3; Last = '2026-12-01T00:00:00Z'; Server = 'web' },
              [pscustomobject]@{ AgentId = ''; PlatformAgentId = 't_1'; Tool = 'web_search'; Calls = 4; Last = '2026-12-18T00:00:00Z'; Server = '' },
              [pscustomobject]@{ AgentId = 'someone-else'; PlatformAgentId = ''; Tool = 'other'; Calls = 90; Last = '2026-12-18T00:00:00Z'; Server = '' })
        }
    }
    AfterAll { $script:HuntingCache.Remove('toolsseen') }
    It 'lists what Defender declares and what the package holds, each server once, without waiting for tool calls' {
        $d = Get-AgentDetail (New-Pkg 'T_1' 'Alpha')
        $rows = @(Get-DetailToolRows $d)
        @($rows | ForEach-Object { '{0}: {1} ({2})' -f $_.Kind, $_.Name, $_.Type }) | Should -Be @('MCP server: Mail ()', 'MCP server: Dice (In its package)', 'Skill: find-work (In its package)', 'Tool: send_mail (api)', 'Tool: search_jobs (In Dice)')
        $d.Overview.Tags | Should -Be 'HR, Demo'
        $d.ToolCalls | Should -BeNullOrEmpty
        Should -Invoke Invoke-HuntingQuery -Times 0 -Exactly
        Get-ToolCallNote $d | Should -BeLike '*not read yet.'
    }
    It 'adds the tools it called but does not declare, over all of its ids, reading the calls once' {
        $d = Get-AgentDetail (New-Pkg 'T_1' 'Alpha')
        Add-DetailToolCalls $d; Add-DetailToolCalls $d
        Should -Invoke Invoke-HuntingQuery -Times 1 -Exactly
        $d.ToolCalls | Should -Be 12
        @($d.ToolsSeen).Count | Should -Be 1
        $d.ToolsSeen[0].Name | Should -Be 'web_search'; $d.ToolsSeen[0].Description | Should -BeLike '7 call(s) in 30 days, last on 2026-12-1*, server web'
        Get-ToolCallNote $d | Should -Be '12 tool call(s) in the last 30 days, 1 tool(s) under a name the agent does not declare. Telemetry can name a declared tool differently.'
    }
    It 'says so when an agent sent no tool calls' {
        Mock Invoke-HuntingQuery { }
        $d = Get-AgentDetail (New-Pkg 'T_1' 'Alpha'); Add-DetailToolCalls $d
        $d.ToolCalls | Should -Be 0
        Get-ToolCallNote $d | Should -BeLike 'No tool calls from this agent*'
    }
    It 'names who used the agent, the most active first' {
        $u = (Get-AgentDetail (New-Pkg 'T_1' 'Alpha')).Usage
        $u['Used by (30 days)'] | Should -Be '2 user(s)'
        @($u.Keys | Where-Object { $_ -like '  *' }) | Should -Be @('  bo@contoso.com', '  ann@contoso.com')
        $u['  bo@contoso.com'] | Should -Be '12 run(s) in 30 days, 0 in the last 7, last on 2026-12-21'
        $u['  ann@contoso.com'] | Should -Be '9 run(s) in 30 days, 2 in the last 7, last on 2026-12-20, 1 failed'
    }
    It 'follows the pages of the usage report, and says so when it cannot be read' {
        Mock Invoke-Graph { if ($Uri -like '*skip*') { @{ users = @(@{ userPrincipalName = 'b@contoso.com' }) } } else { @{ users = @(@{ userPrincipalName = 'a@contoso.com' }); '@odata.nextLink' = 'https://graph.microsoft.com/beta/x?skip=1' } } }
        (Get-PackageUsers -Id 'T_1').User | Should -Be @('a@contoso.com', 'b@contoso.com')
        Mock Invoke-Graph { if ($Uri -like '*/agentUsage') { throw 'tenantNotEnabled' } else { @{ id = 'T_1'; displayName = 'Alpha' } } }
        (Get-AgentDetail (New-Pkg 'T_1' 'Alpha')).Usage['Used by (30 days)'] | Should -BeLike 'could not be read: tenantNotEnabled*'
    }
    It 'puts what a package holds, tags and, with -Deep, names and calls in the inventory' {
        $p = New-Pkg 'T_1' 'Alpha'; $p | Add-Member elementTypes @('AgentSkills', 'AgentConnectors')
        $r = Get-InventoryRows -Packages @($p) -InfoTable (Get-AgentInfoTable)
        $r.PackageHolds | Should -Be 'Skills; MCP servers'; $r.Tags | Should -Be 'HR; Demo'; $r.ToolsCalled | Should -Be ''
        Mock Get-PackageDetailMap { @{ 'T_1' = (Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/x') } }
        $r = Get-InventoryRows -Packages @($p) -InfoTable (Get-AgentInfoTable) -Deep -SeenIndex (Get-ToolsSeen)
        $r.PackageSkills | Should -Be 'find-work'; $r.PackageMcpServers | Should -Be 'Dice; Mail'; $r.ToolsCalled | Should -Be 'web_search; send_mail'
    }
    It 'counts the package in the console tools filter and shows what it holds' {
        $GuiXaml | Should -Match '(?s)x:Name="ToolsBox".*?Tag="mcp".*?Tag="skills".*?Tag="tools".*?Tag="none"'
        $GuiXaml | Should -Match 'Header="In its package" Binding="\{Binding Holds\}"'; $GuiXaml | Should -Match 'Header="Tags" Binding="\{Binding Tags\}"'
        $DetailXaml | Should -Match 'x:Name="BtnToolCalls"'
    }
}

Describe 'Agent requests and policy templates' {
    BeforeAll {
        function New-Req { param([string]$Kind, [string]$Id = 'P_1', [object[]]$Individual = @())
            [pscustomobject]@{ Id = $Id; Name = 'Alpha'; Kind = $Kind; Request = $(if ($script:RequestLabels[$Kind]) { $script:RequestLabels[$Kind] } else { $Kind }); Version = '1.0.2'; Platform = 'Foundry'; Publisher = 'Contoso'; RequestedBy = 'ann@contoso.com'; Description = 'Answers HR questions'; Individual = $Individual } }
        $script:group = [pscustomobject]@{ resourceType = 'group'; resourceId = 'g1'; Label = 'HR' }
        $script:root = 'https://graph.microsoft.com/beta/copilot/admin/catalog/packages/P_1'
    }
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        $script:posts = @()
        Mock Invoke-Graph { $script:posts += , @{ Uri = $Uri; Body = ($Body | ConvertFrom-Json); Once = [bool]$Once; Method = $Method } }
    }
    It 'lists the pending requests, newest first, with who asked' {
        Mock Test-GraphScope { $true }
        Mock Initialize-UserCache { }
        Mock Get-UserInfo { [pscustomobject]@{ Exists = $true; Upn = 'owner@contoso.com' } }
        Mock Get-GraphAll {
            @(@{ id = 'P_1'; displayName = 'Alpha'; requestType = 'publish'; version = '1.0.0'; type = 'shared'; ownerId = 'u1'; lastModifiedDateTime = '2026-12-01T00:00:00Z' },
              @{ id = 'T_2'; displayName = 'Beta'; requestType = 'activate'; version = '1.1.4'; type = 'lob'; lastModifiedDateTime = '2026-11-01T00:00:00Z' },
              @{ id = 'T_3'; displayName = 'Gamma'; requestType = 'somethingNew'; version = '1'; type = 'lob' })
        }
        Mock Invoke-GraphBatch { @{ 'T_2' = [pscustomobject]@{ Status = 200; Body = @{ requestMetadata = @{ requests = @(@{ identifier = 'r1'; packageVersion = '1.1.4'; requestedBy = @{ address = 'cy@contoso.com' }; requestedDateTime = '2026-12-10T00:00:00Z' }) } } } } }
        $r = @(Get-AgentRequests)
        Should -Invoke Get-GraphAll -Times 1 -Exactly -ParameterFilter { $Uri -like "*requestStatus eq 'pending'*" }
        Should -Invoke Invoke-GraphBatch -Times 1 -Exactly -ParameterFilter { @($Requests).Count -eq 1 -and $Version -eq 'beta' }
        $r.Name | Should -Be @('Beta', 'Alpha', 'Gamma')
        $r[0].RequestedBy | Should -Be 'cy@contoso.com'; $r[0].Request | Should -Be 'Activate'; $r[0].Individual[0].RequestId | Should -Be 'r1'
        $r[1].RequestedBy | Should -Be 'owner@contoso.com'; $r[2].Request | Should -Be 'somethingNew'
        Get-RequestSummaryText $r | Should -BeLike '3 request(s) waiting:*'
        Get-RequestSummaryText @() | Should -Be 'Nothing is waiting for an administrator.'
        @(Select-RequestRows -Rows $r -Text 'CY@').Name | Should -Be @('Beta')
        $e = @(ConvertTo-RequestExportRows $r); $e[0].Changed | Should -Match '^2026-12-\d\d \d\d:\d\d$'; $e[2].Changed | Should -BeNullOrEmpty; $e[0].PSObject.Properties.Name | Should -Not -Contain 'Individual'
    }
    It 'finds a request by id or by a name only one request has' {
        $all = @((New-Req 'publish' 'P_1'), (New-Req 'publish' 'P_2'))
        (Resolve-AgentRequests -Names 'P_2' -Requests $all).Id | Should -Be 'P_2'
        { Resolve-AgentRequests -Names 'Alpha' -Requests $all } | Should -Throw '*Several pending requests*'
        { Resolve-AgentRequests -Names 'Nobody' -Requests $all } | Should -Throw "*No pending request for 'Nobody'*"
    }
    It 'publishes a request to publish or update with the template and audience chosen, and never sends it twice' {
        $log = @(Invoke-RequestDecision -Requests @((New-Req 'update')) -Decision approve -PolicyTemplate ([pscustomobject]@{ Id = 'tpl'; Name = 'Default' }) -Audience Some -Principals @($script:group) -PassThru)
        $script:posts.Count | Should -Be 1
        $p = $script:posts[0]; $p.Uri | Should -Be "$script:root/publish"; $p.Method | Should -Be 'POST'; $p.Once | Should -BeTrue
        $p.Body.version | Should -Be '1.0.2'; $p.Body.policyTemplateId | Should -Be 'tpl'; $p.Body.publishEvenIfPolicyFails | Should -BeFalse
        $p.Body.publishScope.scope | Should -Be 'specificUsers'; $p.Body.publishScope.policyType | Should -Be 'allowAccess'
        @($p.Body.publishScope.principals).Count | Should -Be 1; $p.Body.publishScope.principals[0].id | Should -Be 'g1'; $p.Body.publishScope.principals[0].type | Should -Be 'group'
        $log[0].Result | Should -Be 'Done'; $log[0].Action | Should -Be 'approverequest'; $log[0].Template | Should -Be 'Default'; $log[0].AvailableTo | Should -Be 'Some'
    }
    It 'names no people when the audience is everyone or nobody' {
        foreach ($case in @('All', 'everyone'), @('None', 'noOne')) {
            $c = New-RequestCall -Request (New-Req 'publish') -Decision approve -TemplateId 'tpl' -Audience $case[0] -Principals @($script:group)
            $c.Calls[0].Body.publishScope.scope | Should -Be $case[1]; @($c.Calls[0].Body.publishScope.principals).Count | Should -Be 0
        }
    }
    It 'activates a template with the version that was asked for' {
        $c = New-RequestCall -Request (New-Req 'activate' -Individual @([pscustomobject]@{ RequestId = 'r1'; Version = '1.1.4' })) -Decision approve -TemplateId 'tpl' -Audience All
        $c.Calls[0].Uri | Should -Be "$script:root/activate"
        $c.Calls[0].Body.packageVersion | Should -Be '1.1.4'; $c.Calls[0].Body.agentManagerScope.scope | Should -Be 'everyone'; $c.Calls[0].Body.policyTemplateId | Should -Be 'tpl'
        $c.Calls[0].Body.agentManagerScope.ContainsKey('policyType') | Should -BeFalse
    }
    It 'approves access for each person who asked, without a template' {
        $two = @([pscustomobject]@{ RequestId = 'r1'; Version = '1.0' }, [pscustomobject]@{ RequestId = 'r2'; Version = '1.0' })
        $null = Invoke-RequestDecision -Requests @((New-Req 'access' -Individual $two)) -Decision approve -Note 'ok'
        $script:posts.Uri | Should -Be @("$script:root/approve", "$script:root/approve")
        $script:posts.Body.requestId | Should -Be @('r1', 'r2'); $script:posts[0].Body.reviewerComment | Should -Be 'ok'
    }
    It 'rejects a request to publish, and skips the kinds the API cannot reject' {
        $log = @(Invoke-RequestDecision -Requests @((New-Req 'publish'), (New-Req 'activate' 'P_2'), (New-Req 'access' 'P_3')) -Decision reject -Note 'Add an owner first' -PassThru)
        $script:posts.Count | Should -Be 1
        $script:posts[0].Uri | Should -Be "$script:root/reject"; $script:posts[0].Body.version | Should -Be '1.0.2'; $script:posts[0].Body.reviewerComment | Should -Be 'Add an owner first'
        $log.Result | Should -Be @('Done', 'Skipped', 'Skipped'); $log[1].Error | Should -BeLike '*can reject only a request to publish or update*'
    }
    It 'sends nothing without a template, for a kind it does not know, or with -WhatIf' {
        (New-RequestCall -Request (New-Req 'publish') -Decision approve).Why | Should -Be 'Choose a policy template.'
        (New-RequestCall -Request (New-Req 'somethingNew') -Decision approve -TemplateId 'tpl').Why | Should -BeLike "*kind 'somethingNew'*"
        (New-RequestCall -Request (New-Req 'access') -Decision approve).Why | Should -BeLike '*no person for this request*'
        Mock Test-Proceed { $false }
        $log = @(Invoke-RequestDecision -Requests @((New-Req 'publish')) -Decision reject -PassThru)
        $log[0].Result | Should -Be 'WhatIf'; $script:posts.Count | Should -Be 0
    }
    It 'logs a step that failed inside an accepted call as failed, and keeps a warning' {
        Mock Invoke-Graph { @{ stepResults = @(@{ step = 'publish'; outcome = 'succeeded' }, @{ step = 'applyPolicies'; outcome = 'failed'; errorMessage = 'No license' }) } }
        $log = @(Invoke-RequestDecision -Requests @((New-Req 'publish')) -Decision approve -PolicyTemplate ([pscustomobject]@{ Id = 'tpl'; Name = 'Default' }) -Audience None -PassThru)
        $log[0].Result | Should -Be 'Failed'; $log[0].Error | Should -BeLike '*applyPolicies failed: No license*check the agent under Requests*'
        Mock Invoke-Graph { @{ stepResults = @(@{ step = 'applyPolicies'; outcome = 'completedWithWarnings'; errorMessage = 'Slow' }) } }
        $log = @(Invoke-RequestDecision -Requests @((New-Req 'publish')) -Decision approve -PolicyTemplate ([pscustomobject]@{ Id = 'tpl'; Name = 'Default' }) -Audience None -PassThru)
        $log[0].Result | Should -Be 'Done'; $log[0].Error | Should -Be 'applyPolicies completedWithWarnings: Slow'
    }
    It 'finds a template by id or name, and names the ones there are when it cannot' {
        Mock Get-GraphAll { @(@{ id = 'b'; displayName = 'Strict '; description = 'x' }, @{ id = 'a'; displayName = 'Default'; description = '' }, @{ id = 'c'; displayName = 'Twin' }, @{ id = 'd'; displayName = 'Twin' }) }
        $t = @(Get-PolicyTemplates)
        $t.Name | Should -Be @('Default', 'Strict', 'Twin', 'Twin')
        (Resolve-PolicyTemplate -Name 'strict' -Templates $t).Id | Should -Be 'b'; (Resolve-PolicyTemplate -Name 'c' -Templates $t).Id | Should -Be 'c'
        { Resolve-PolicyTemplate -Name 'Twin' -Templates $t } | Should -Throw '*Several policy templates*'
        { Resolve-PolicyTemplate -Name 'Nope' -Templates $t } | Should -Throw '*The tenant has: Default; Strict; Twin; Twin.*'
    }
    It 'shows the policies in a template by name' {
        Mock Invoke-Graph { @{ policyConfiguration = @{ policies = @(@{ definitionId = 'Dlp'; selections = @(@{ a = 1 }) }, @{ definitionId = 'New'; selections = @() }) } } }
        Mock Get-GraphAll { @(@{ id = 'Dlp'; displayName = 'Detect sensitive information'; requirement = 'mandatory' }) }
        $p = @(Get-PolicyTemplatePolicies -TemplateId 'My Template')
        Should -Invoke Get-GraphAll -Times 1 -ParameterFilter { $Uri -like '*/policyTemplates/My%20Template/policyDefinitions' }
        $p[0].Policy | Should -Be 'Detect sensitive information'; $p[0].Required | Should -Be 'Yes'; $p[0].Settings | Should -Be 1
        $p[1].Policy | Should -Be 'New'; $p[1].Required | Should -Be 'No'; $p[1].Settings | Should -Be 0
    }
}

Describe 'Endpoint AI: recognising tools and hiding secrets' {
    It 'recognises a tool by the name Defender gave it, or by its process' {
        (Resolve-EndpointAiTool -DefenderName 'Ollama Desktop').Key | Should -Be 'ollama'
        (Resolve-EndpointAiTool -DefenderName 'GitHub Copilot CLI').Key | Should -Be 'copilot-cli'
        (Resolve-EndpointAiTool -Process 'OLLAMA APP.EXE').Key | Should -Be 'ollama'
        (Resolve-EndpointAiTool -Process 'codex').Key | Should -Be 'codex-cli'
        (Resolve-EndpointAiTool -Process 'kiro.exe').Key | Should -Be 'kiro'
        Resolve-EndpointAiTool -Process 'notepad.exe' | Should -BeNullOrEmpty
        Resolve-EndpointAiTool -DefenderName 'Some Internal Bot' | Should -BeNullOrEmpty
    }
    It 'tells tools with similar names apart, and knows the ones the admin center lists' {
        $names = [ordered]@{ 'Codex Desktop' = 'codex-desktop'; 'Codex CLI' = 'codex-cli'; 'ChatGPT Classic' = 'chatgpt-classic'; 'ChatGPT Desktop' = 'chatgpt-desktop'; 'Gemini Code Assist' = 'gemini-code-assist'; 'Gemini CLI' = 'gemini-cli'
                             'GitHub Copilot App' = 'copilot-app'; 'GitHub Copilot CLI' = 'copilot-cli'; 'OpenClaw' = 'openclaw'; 'QClaw' = 'qclaw'; 'ZeroClaw' = 'zeroclaw'; 'Clawpilot' = 'clawpilot'; 'Goose Desktop' = 'goose'; 'Kiro IDE' = 'kiro'; 'Factory App' = 'droid'; 'Poe Desktop' = 'poe'; 'Windsurf' = 'windsurf' }
        foreach ($n in $names.Keys) { (Resolve-EndpointAiTool -DefenderName $n).Key | Should -Be $names[$n] -Because $n }
        @($script:EndpointAiCatalog | Group-Object Key | Where-Object Count -gt 1).Count | Should -Be 0
        Resolve-EndpointAiTool -Process 'goose.exe' | Should -BeNullOrEmpty
    }
    It 'tells Claude Desktop from Claude Code by where claude.exe runs from' {
        (Resolve-EndpointAiTool -Process 'claude.exe' -Path 'C:\Program Files\WindowsApps\Claude_1.5.0_x64__abc\app\claude.exe').Key | Should -Be 'claude-desktop'
        (Resolve-EndpointAiTool -Process 'claude.exe' -Path 'C:\Users\a\.local\bin\claude.exe').Key | Should -Be 'claude-code'
        (Resolve-EndpointAiTool -DefenderName 'Claude Code').Key | Should -Be 'claude-code'
    }
    It 'hides a prompt, an api key and a bearer token, and shortens a long command' {
        Protect-CommandLine 'copilot.exe -p "summarise my payroll file"' | Should -Be 'copilot.exe -p "<prompt hidden>"'
        Protect-CommandLine 'tool --api-key abc123secret --model x' | Should -Be 'tool --api-key *** --model x'
        Protect-CommandLine 'curl -H Authorization: Bearer eyJhbGciOi.payload' | Should -Not -BeLike '*eyJhbGciOi*'
        Protect-CommandLine 'run sk-abcdefghijklmnop1234' | Should -Be 'run sk-***'
        (Protect-CommandLine ('x' * 500)).Length | Should -BeLessThan 240
        Protect-CommandLine '' | Should -Be ''
    }
    It 'builds queries from the catalog and the number of days' {
        $q = Get-EndpointAiQueries -Days 14
        $q.Agents | Should -BeLike '*Platform == "LocalAgents"*'
        $q.Processes | Should -BeLike '*ago(14d)*'
        $q.Processes | Should -BeLike '*"ollama.exe"*'
        $q.Network | Should -BeLike '*"anthropic.com"*'
        $q.Network | Should -BeLike '*11434*'
        @($q.Keys) | Should -Not -Contain 'Mcp'
        foreach ($name in 'Processes', 'Network') {
            ([regex]::Matches($q[$name], 'Device\w+Events')).Count | Should -Be 1 -Because "$name reads its table once"
            $q[$name] | Should -BeLike '*materialize(*'
        }
        $q.Processes | Should -BeLike '*Set = "Processes"*Set = "Mcp"*'
        $q.Network | Should -BeLike '*Set = "Outbound"*Set = "Listening"*'
        $alerts = Get-EndpointAiAlertQuery -Days 7 -DeviceNames @('lab', 'we"ird')
        $alerts | Should -BeLike '*"lab", "we\"ird"*'
        (Get-EndpointAiDeviceQuery -DeviceIds @('d1', 'd2')) | Should -BeLike '*"d1", "d2"*'
    }
}

Describe 'Endpoint AI: building rows and scoring risk' {
    BeforeAll {
        function New-EpData {
            @{
                Agents = @(
                    @{ AgentId = 'a1'; Name = 'Ollama Desktop'; Version = '1.0'; LifecycleStatus = ''; LastSeen = '2026-10-05T16:51:06Z'; FirstSeen = '2026-09-09T10:06:02Z'; Vendor = 'Ollama'; Process = 'ollama.exe'; Trusted = 'true'; AutoApprove = 'false'; Device = 'lab'; DeviceId = 'dev1'; Account = 'alice'; McpServers = $null; LocalMcps = $null }
                    @{ AgentId = 'a2'; Name = 'Claude Desktop'; Version = '2.0'; LifecycleStatus = 'Deleted'; LastSeen = '2026-09-23T16:06:59Z'; FirstSeen = '2026-09-09T10:06:02Z'; Vendor = 'Anthropic'; Process = 'claude.exe'; Trusted = 'true'; AutoApprove = 'false'; Device = 'lab'; DeviceId = 'dev1'; Account = 'alice' }
                    @{ AgentId = 'a3'; Name = 'Acme Helper'; Version = '3'; LifecycleStatus = ''; LastSeen = '2026-10-01T10:00:00Z'; FirstSeen = '2026-10-01T10:00:00Z'; Vendor = 'Acme'; Process = 'acme.exe'; Trusted = 'false'; AutoApprove = 'true'; Device = 'lab'; DeviceId = 'dev1'; Account = 'bob' }
                )
                Processes = @(
                    @{ DeviceId = 'dev1'; DeviceName = 'lab'; FileName = 'ollama.exe'; FolderPath = 'C:\Users\alice\AppData\Local\Programs\Ollama\ollama.exe'; Runs = 5; FirstSeen = '2026-09-22T14:09:00Z'; LastSeen = '2026-09-22T14:09:50Z'; Accounts = @('alice'); Parents = @('ollama app.exe'); ActiveAt = @('2026-09-22T14:00:00Z'); Command = 'ollama.exe serve'; FlagCommand = $null }
                    @{ DeviceId = 'dev1'; DeviceName = 'lab'; FileName = 'llama-server.exe'; FolderPath = 'C:\Ollama\lib\llama-server.exe'; Runs = 8; FirstSeen = '2026-09-22T14:09:00Z'; LastSeen = '2026-09-22T14:09:50Z'; Accounts = @('alice'); Parents = @('ollama.exe'); ActiveAt = @('2026-09-22T14:00:00Z'); Command = 'llama-server.exe --port 5 --host 127.0.0.1'; FlagCommand = $null }
                    @{ DeviceId = 'dev1'; DeviceName = 'lab'; FileName = 'copilot.exe'; FolderPath = 'C:\Users\alice\AppData\Local\GitHub CLI\copilot\copilot.exe'; Runs = 6; FirstSeen = '2026-09-10T13:14:00Z'; LastSeen = '2026-09-25T08:05:00Z'; Accounts = @('alice'); Parents = @('gh.exe'); ActiveAt = @('2026-09-25T08:00:00Z'); Command = 'copilot.exe -p "review the payroll export"'; FlagCommand = 'copilot.exe --yolo -p "x"' }
                )
                Mcp = @(); Files = @()
                Outbound = @(
                    @{ DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; Host = 'ollama.com'; Hits = 17; LastSeen = '2026-10-05T16:47:00Z' }
                    @{ DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'chrome.exe'; Host = 'chatgpt.com'; Hits = 3; LastSeen = '2026-10-05T16:47:00Z' }
                )
                Listening = @(
                    @{ DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; LocalIP = '127.0.0.1'; LocalPort = 11434; Hits = 1; LastSeen = '2026-09-22T14:09:13Z' }
                )
                Software = @(@{ DeviceId = 'dev1'; DeviceName = 'lab'; SoftwareName = 'ollama_version_0.34.1'; SoftwareVendor = 'ollama'; SoftwareVersion = '0.34.1.0' })
                Vulnerabilities = @()
                Alerts = @(
                    @{ DeviceName = 'LAB'; AlertId = 'x1'; Timestamp = '2026-09-22T14:10:23Z'; Title = "An active 'SuspPrompt' malware was detected"; Severity = 'Low'; DetectionSource = 'Antivirus' }
                    @{ DeviceName = 'LAB'; AlertId = 'x2'; Timestamp = '2026-08-01T09:00:00Z'; Title = "'SuspPrompt' malware was prevented"; Severity = 'Informational'; DetectionSource = 'Antivirus' }
                    @{ DeviceName = 'LAB'; AlertId = 'x3'; Timestamp = '2026-09-22T14:11:00Z'; Title = 'Suspicious service created'; Severity = 'Medium'; DetectionSource = 'EDR' }
                )
                Devices = @(@{ DeviceId = 'dev1'; DeviceName = 'lab'; OSPlatform = 'Windows10'; OnboardingStatus = 'Onboarded'; DeviceType = 'Workstation'; ExposureLevel = 'High'; AssetValue = 'Normal' })
            }
        }
    }
    It 'makes one row per tool and device, merges every source, and leaves out removed agents' {
        $rows = @(New-EndpointAiRows -Data (New-EpData))
        ($rows.Tool | Sort-Object) | Should -Be @('Acme Helper', 'GitHub Copilot CLI', 'Ollama')
        $ollama = $rows | Where-Object Tool -eq 'Ollama'
        $ollama.Sources | Should -Be 'Defender discovery, Process telemetry, Software inventory'
        $ollama.Version | Should -Be '0.34.1.0'
        $ollama.Runs | Should -Be 13
        $ollama.User | Should -Be 'alice'
        $ollama.Evidence.Processes.Count | Should -Be 2
    }
    It 'counts an alert only for a tool that was active within 15 minutes of it, and only if it is about AI' {
        $rows = @(New-EndpointAiRows -Data (New-EpData))
        $ollama = $rows | Where-Object Tool -eq 'Ollama'
        $copilot = $rows | Where-Object Tool -eq 'GitHub Copilot CLI'
        @($ollama.Evidence.Alerts | Where-Object { $_.AiRelated -and $_.Near }).Count | Should -Be 1
        @($copilot.Evidence.Alerts | Where-Object { $_.Near }).Count | Should -Be 0
        @($ollama.Evidence.Alerts | Where-Object { $_.Title -like 'Suspicious service*' -and $_.AiRelated }).Count | Should -Be 0
        $ollama.Risk | Should -Be 'Medium'
        $ollama.Why | Should -BeLike '*1 AI-related alert near its activity*'
    }
    It 'rates auto-approve and an approval-skipping flag as high, and an untrusted process as medium' {
        $rows = @(New-EndpointAiRows -Data (New-EpData))
        $acme = $rows | Where-Object Tool -eq 'Acme Helper'
        $acme.Risk | Should -Be 'High'
        $acme.Why | Should -BeLike '*Approves its own actions*'
        ($acme.Reasons | Where-Object Level -eq 'Medium').Text | Should -BeLike '*not trusted*'
        $copilot = $rows | Where-Object Tool -eq 'GitHub Copilot CLI'
        $copilot.Risk | Should -Be 'High'
        $copilot.Evidence.Flag | Should -Be '--yolo'
        $copilot.Evidence.Processes[0].Command | Should -Be 'copilot.exe -p "<prompt hidden>"'
    }
    It 'rates a model server reachable from the network as high, but not one on the loopback address' {
        $loop = @(New-EndpointAiRows -Data (New-EpData)) | Where-Object Tool -eq 'Ollama'
        $loop.Evidence.Listeners.Count | Should -Be 1
        @($loop.Evidence.Listeners | Where-Object Exposed).Count | Should -Be 0
        $d = New-EpData
        $d.Listening = @(@{ DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; LocalIP = '0.0.0.0'; LocalPort = 11434; Hits = 2; LastSeen = '2026-09-22T14:09:13Z' })
        $open = @(New-EndpointAiRows -Data $d) | Where-Object Tool -eq 'Ollama'
        $open.Risk | Should -Be 'High'
        ($open.Reasons | Where-Object Level -eq 'High').Short | Should -BeLike '*0.0.0.0:11434*'
    }
    It 'rates a critical vulnerability as high and a high one as medium' {
        $d = New-EpData
        $d.Vulnerabilities = @(@{ DeviceId = 'dev1'; DeviceName = 'lab'; SoftwareName = 'ollama_version_0.34.1'; SoftwareVersion = '0.34.1.0'; Cves = 3; Critical = 1; High = 2; Example = 'CVE-2026-0001' })
        $o = @(New-EndpointAiRows -Data $d) | Where-Object Tool -eq 'Ollama'
        $o.Risk | Should -Be 'High'
        $o.Why | Should -BeLike '*1 critical CVE*'
        $d.Vulnerabilities[0].Critical = 0
        (@(New-EndpointAiRows -Data $d) | Where-Object Tool -eq 'Ollama').Reasons.Short | Should -Contain '2 high CVEs in 0.34.1.0'
    }
    It 'flags a local MCP server that is fetched by a package runner' {
        $d = New-EpData
        $d.Mcp = @(@{ DeviceId = 'dev1'; DeviceName = 'lab'; FileName = 'node.exe'; Runs = 4; FirstSeen = '2026-09-30T10:00:00Z'; LastSeen = '2026-10-01T10:00:00Z'; Accounts = @('alice'); Parent = 'cursor.exe'; Command = 'npx -y @modelcontextprotocol/server-filesystem C:\' })
        $mcp = @(New-EndpointAiRows -Data $d) | Where-Object Tool -eq 'MCP server (local)'
        $mcp.Category | Should -Be 'MCP server'
        $mcp.Risk | Should -Be 'Medium'
        $mcp.Why | Should -BeLike '*Local MCP server fetched at start*'
    }
    It 'marks tools as unreviewed, sanctioned or unsanctioned depending on the approved list' {
        (@(New-EndpointAiRows -Data (New-EpData)) | Where-Object Tool -eq 'Ollama').Status | Should -Be 'Unreviewed'
        (@(New-EndpointAiRows -Data (New-EpData) -Sanctioned $null) | Where-Object Tool -eq 'Ollama').Status | Should -Be 'Unreviewed'
        $rows = @(New-EndpointAiRows -Data (New-EpData) -Sanctioned @('github'))
        ($rows | Where-Object Tool -eq 'GitHub Copilot CLI').Status | Should -Be 'Sanctioned'
        ($rows | Where-Object Tool -eq 'Ollama').Status | Should -Be 'Unsanctioned'
        ($rows | Where-Object Tool -eq 'Ollama').Why | Should -BeLike '*Not sanctioned*'
    }
    It 'sorts the highest risk first' {
        $rows = @(New-EndpointAiRows -Data (New-EpData))
        $rows[0].Risk | Should -Be 'High'
        $rows[-1].Risk | Should -Be 'Medium'
    }
    It 'gives a row with no evidence at all the level None' {
        $row = [pscustomobject]@{ AutoApprove = ''; Trusted = ''; Status = 'Unreviewed'; Reasons = @()
            Evidence = [pscustomobject]@{ Flag = ''; Listeners = @(); Software = @(); Alerts = @(); LocalMcps = (New-Object 'System.Collections.Generic.List[object]'); RemoteMcps = (New-Object 'System.Collections.Generic.List[object]')
                                          Files = (New-Object 'System.Collections.Generic.List[object]'); AssetValue = ''; ExposureLevel = '' } }
        (Get-EndpointAiRisk $row).Level | Should -Be 'None'
    }
    It 'lists named hosts first and sums the bare addresses into one line in the evidence' {
        $d = New-EpData
        $d.Outbound = @(
            @{ DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; Host = 'ollama.com'; Hits = 17; LastSeen = '2026-10-05T16:47:00Z' }
            @{ DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; Host = '140.82.112.22'; Hits = 3; LastSeen = '2026-10-05T16:47:00Z' }
            @{ DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; Host = '140.82.113.6'; Hits = 2; LastSeen = '2026-10-05T16:47:00Z' })
        $o = @(New-EndpointAiRows -Data $d) | Where-Object Tool -eq 'Ollama'
        $net = @(Get-EndpointAiDetailRows $o | Where-Object Section -eq 'Network')
        $net.Count | Should -Be 2
        $net[0].Item | Should -Be 'ollama.com'
        $net[1].Item | Should -Be 'IP addresses without a name'
        $net[1].Info | Should -BeLike '2 addresses, 5 connections*'
    }
}

Describe 'Endpoint AI: reading the data' {
    It 'runs the queries, reports progress, and returns rows with coverage' {
        $script:said = @()
        Mock Invoke-HuntingQuery {
            if ($Query -like '*summarize Devices = count() by OnboardingStatus*') { @(@{ OnboardingStatus = 'Onboarded'; Devices = 3 }, @{ OnboardingStatus = 'Can be onboarded'; Devices = 8 }) }
            elseif ($Query -like '*Platform == "LocalAgents"*') { @(@{ AgentId = 'a1'; Name = 'Ollama Desktop'; Version = '1.0'; LifecycleStatus = ''; LastSeen = '2026-10-05T16:51:06Z'; FirstSeen = '2026-09-09T10:06:02Z'; Vendor = 'Ollama'; Process = 'ollama.exe'; Trusted = 'true'; AutoApprove = 'false'; Device = 'lab'; DeviceId = 'dev1'; Account = 'alice' }, @{ AgentId = 'a2'; Name = 'Claude Desktop'; LifecycleStatus = 'Deleted'; Device = 'lab'; DeviceId = 'dev1' }) }
            elseif ($Query -like 'DeviceInfo*') { @(@{ DeviceId = 'dev1'; DeviceName = 'lab'; OSPlatform = 'Windows10'; OnboardingStatus = 'Onboarded'; DeviceType = 'Workstation'; ExposureLevel = 'Low'; AssetValue = 'Normal' }) }
            else { @() }
        }
        $data = Get-EndpointAiData -Days 7 -OnStatus { param($m) $script:said += $m }
        $data.Rows.Count | Should -Be 1
        $data.Rows[0].Tool | Should -Be 'Ollama'
        $data.Rows[0].Risk | Should -Be 'None'
        $data.Coverage['Onboarded'] | Should -Be 3
        $data.RemovedAgents | Should -Be 1
        Should -Invoke Invoke-HuntingQuery -Times 10 -Exactly
        $script:said.Count | Should -Be 10
        $script:said[0] | Should -BeLike 'Reading Defender local agent discovery*'
    }
    It 'splits the process and network results by set into the evidence of each tool' {
        Mock Invoke-HuntingQuery {
            if ($Query -like '*DeviceProcessEvents*') {
                @(@{ Set = 'Mcp'; DeviceId = 'dev1'; DeviceName = 'lab'; FileName = 'node.exe'; Runs = 9; FirstSeen = '2026-10-01T10:00:00Z'; LastSeen = '2026-10-01T11:00:00Z'; Accounts = @('alice'); Parent = 'cursor.exe'; Command = 'npx -y @modelcontextprotocol/server-filesystem C:\' },
                  @{ Set = 'Processes'; DeviceId = 'dev1'; DeviceName = 'lab'; FileName = 'ollama.exe'; FolderPath = 'C:\Ollama\ollama.exe'; Runs = 5; FirstSeen = '2026-10-01T10:00:00Z'; LastSeen = '2026-10-01T10:30:00Z'; Accounts = @('alice'); Parents = @('explorer.exe'); ActiveAt = @('2026-10-01T10:00:00Z'); Command = 'ollama.exe serve'; FlagCommand = '' })
            } elseif ($Query -like '*DeviceNetworkEvents*') {
                @(@{ Set = 'Outbound'; DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; Host = 'ollama.com'; Hits = 7; LastSeen = '2026-10-01T10:20:00Z' },
                  @{ Set = 'Listening'; DeviceId = 'dev1'; DeviceName = 'lab'; Process = 'ollama.exe'; LocalIP = '0.0.0.0'; LocalPort = 11434; Hits = 2; LastSeen = '2026-10-01T10:10:00Z' })
            } else { @() }
        }
        $data = Get-EndpointAiData -Days 7
        $ollama = @($data.Rows | Where-Object Tool -eq 'Ollama')
        $ollama.Count | Should -Be 1
        $ollama[0].Evidence.Processes.Count | Should -Be 1
        $ollama[0].Evidence.Hosts.Host | Should -Be 'ollama.com'
        $ollama[0].Evidence.Listeners.Port | Should -Be 11434
        $ollama[0].Risk | Should -Be 'High'
        $mcp = @($data.Rows | Where-Object Tool -eq 'MCP server (local)')
        $mcp.Count | Should -Be 1
        $mcp[0].Runs | Should -Be 9
        $mcp[0].Evidence.LocalMcps.Count | Should -Be 1
    }
    It 'returns every named set, keeps the order within a set and drops rows of other sets' {
        $rows = @([pscustomobject]@{ Set = 'B'; N = 1 }, [pscustomobject]@{ Set = 'A'; N = 2 }, [pscustomobject]@{ Set = 'B'; N = 3 }, [pscustomobject]@{ Set = 'X'; N = 4 })
        $out = Split-HuntingSets -Rows $rows -Names 'A', 'B', 'C'
        @($out.Keys | Sort-Object) | Should -Be @('A', 'B', 'C')
        $out['A'].N | Should -Be 2
        $out['B'].N | Should -Be @(1, 3)
        $out['C'].Count | Should -Be 0
        (Split-HuntingSets -Rows @() -Names 'A')['A'].Count | Should -Be 0
    }
    It 'says what is needed when Advanced Hunting is not available' {
        Mock Invoke-HuntingQuery { throw 'Advanced Hunting query failed (403). Endpoint AI needs Advanced Hunting' }
        { Get-EndpointAiData -Days 7 } | Should -Throw '*Advanced Hunting*'
    }
}

Describe 'Endpoint AI: lists given on the command line' {
    It 'splits a comma or semicolon separated value, so a scheduled task can pass a list' {
        ConvertTo-NameList @('GitHub,Microsoft') | Should -Be @('GitHub', 'Microsoft')
        ConvertTo-NameList @('lab-* ; vm-1') | Should -Be @('lab-*', 'vm-1')
        ConvertTo-NameList @('GitHub', 'Microsoft') | Should -Be @('GitHub', 'Microsoft')
        @(ConvertTo-NameList $null).Count | Should -Be 0
        @(ConvertTo-NameList @('', ' ,')).Count | Should -Be 0
    }
}

Describe 'Local AI agent block: the rule' {
    BeforeAll {
        function New-BlockRow {
            param([string]$ToolKey = 'ollama', [string]$Tool = 'Ollama', [string[]]$Paths = @('C:\Users\alice\AppData\Local\Programs\Ollama\ollama.exe', 'C:\Users\alice\AppData\Local\Programs\Ollama\lib\ollama\llama-server.exe'), [string]$DeviceId = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c')
            [pscustomobject]@{ ToolKey = $ToolKey; Tool = $Tool; Device = 'lab'; DeviceId = $DeviceId; Blocked = ''
                               Evidence = [pscustomobject]@{ Processes = @($Paths | ForEach-Object { [pscustomobject]@{ File = (Split-Path $_ -Leaf); Path = $_ } }) } }
        }
    }
    It 'names a rule after the tool and the first 12 characters of the device id, with safe characters only' {
        Get-LocalAgentBlockId -ToolKey 'ollama' -DeviceId '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c' | Should -Be 'a365ba-block-ollama-0f1e2d3c4b5a'
        Get-LocalAgentBlockId -ToolKey 'defender:Acme Helper' -DeviceId 'AB-12' | Should -Be 'a365ba-block-defender-acme-helper-ab12'
    }
    It 'turns a path into a pattern that ignores the version folder but nothing else' {
        $rx = { param($p) '(?i)^(' + (ConvertTo-PathRegex $p) + ')$' }
        $claude = 'C:\Program Files\WindowsApps\Claude_1.52386.3.0_x64__pzs8sxrjxfjjc\app\claude.exe'
        [regex]::IsMatch($claude, (& $rx $claude)) | Should -BeTrue
        [regex]::IsMatch('C:\Program Files\WindowsApps\Claude_1.60000.1.0_x64__pzs8sxrjxfjjc\app\claude.exe', (& $rx $claude)) | Should -BeTrue
        [regex]::IsMatch('C:\Users\bob\claude.exe', (& $rx $claude)) | Should -BeFalse
        $rg = 'C:\Users\alice\AppData\Local\copilot\pkg\win32-x64\1.0.87\ripgrep\bin\win32-x64\rg.exe'
        [regex]::IsMatch('C:\Users\alice\AppData\Local\copilot\pkg\win32-x64\1.0.99\ripgrep\bin\win32-x64\rg.exe', (& $rx $rg)) | Should -BeTrue
        [regex]::IsMatch('C:\Users\alice\AppData\Local\copilot\pkg\win32-x64\1.0.99\ripgrep\bin\win32-x64\rgXexe', (& $rx $rg)) | Should -BeFalse
        [regex]::IsMatch('C:\Users\alice\AppData\Local\copilot\pkg\win32-x64\1.0.99\other\bin\win32-x64\rg.exe', (& $rx $rg)) | Should -BeFalse
        (ConvertTo-PathRegex 'C:\Program Files\x\a.exe') | Should -Not -BeLike '*\ *'
    }
    It 'keeps a version folder to one folder on macOS and Linux too, and leaves their system folders out' {
        $rx = { param($p) '(?i)^(' + (ConvertTo-PathRegex $p) + ')$' }
        $codex = '/home/u/.nvm/versions/node/v22.11.0/lib/node_modules/@openai/codex/bin/codex'
        [regex]::IsMatch($codex, (& $rx $codex)) | Should -BeTrue
        [regex]::IsMatch('/home/u/.nvm/versions/node/v23.1.0/lib/node_modules/@openai/codex/bin/codex', (& $rx $codex)) | Should -BeTrue
        [regex]::IsMatch('/home/u/.nvm/versions/node/v22.11.0/bin/node', (& $rx $codex)) | Should -BeFalse
        [regex]::IsMatch('/home/u/.nvm/versions/node/v22.11.0/x/lib/node_modules/@openai/codex/bin/codex', (& $rx $codex)) | Should -BeFalse
        ConvertTo-PathDisplay $codex | Should -Be '/home/u/.nvm/versions/node/v<version>/lib/node_modules/@openai/codex/bin/codex'
        Get-LocalAgentBlockPaths (New-BlockRow -Paths @('/usr/bin/python3', '/System/Library/x', '/usr/lib/node', '/usr/local/bin/ollama')) | Should -Be @('/usr/local/bin/ollama')
    }
    It 'says why a row cannot be blocked' {
        Test-LocalAgentBlockable (New-BlockRow) | Should -Be ''
        Test-LocalAgentBlockable (New-BlockRow -DeviceId '') | Should -BeLike '*no device id*'
        Test-LocalAgentBlockable (New-BlockRow -ToolKey 'mcp-server' -Tool 'MCP server (local)') | Should -BeLike '*not a program*'
        Test-LocalAgentBlockable (New-BlockRow -Paths @()) | Should -BeLike '*nothing to match*'
        Test-LocalAgentBlockable (New-BlockRow -Paths @('C:\Windows\System32\tool.exe')) | Should -BeLike '*Windows folder*'
        Test-LocalAgentBlockable (New-BlockRow -Paths @('C:\Program Files\WindowsApps\Microsoft.MicrosoftOfficeHub_19.1.0.0_x64__8wekyb3d8bbwe\M365Copilot.exe')) | Should -BeLike '*Microsoft''s own app packages*'
        Test-LocalAgentBlockable (New-BlockRow -Paths @('C:\Program Files\WindowsApps\Claude_1.5.0.0_x64__abc\app\claude.exe')) | Should -Be ''
        Get-LocalAgentBlockPaths (New-BlockRow -Paths @('C:\Windows\System32\tool.exe', 'D:\apps\tool.exe', 'D:\apps\tool.exe')) | Should -Be @('D:\apps\tool.exe')
        (Get-LocalAgentBlockPaths (New-BlockRow -Paths @('C:\x\App_1.2.3\a.exe', 'C:\x\App_1.2.4\a.exe'))) | Should -Be @('C:\x\App_<version>\a.exe')
        (Get-LocalAgentBlockPaths (New-BlockRow -Paths @('C:\x\App_1.2.3\a.exe', 'C:\x\App_1.2.4\a.exe')) -Raw).Count | Should -Be 2
        Get-LocalAgentBlockWarning (New-BlockRow -Paths @('C:\Program Files\WindowsApps\Claude_1.5.0.0_x64__abc\app\claude.exe')) | Should -BeLike 'Installed from the Microsoft Store*'
        Get-LocalAgentBlockWarning (New-BlockRow) | Should -Be ''
    }
    It 'warns that Defender may not stop files of a trusted publisher, and says how many of them there are' {
        $row = New-BlockRow
        $id = $row.DeviceId
        Mock Invoke-HuntingQuery { $script:factQuery = $Query; @([pscustomobject]@{ DeviceId = $id.ToUpperInvariant(); FolderPath = 'c:\users\ALICE\AppData\Local\Programs\Ollama\ollama.exe'; SHA1 = 'ab'; Signer = "Contoso$([char]27) Ltd" }) }
        $facts = Get-LocalAgentFileFacts -Rows @($row)
        $script:factQuery | Should -BeLike ('*DeviceId in ("{0}") and FileName in~ ("ollama.exe", "llama-server.exe")*' -f $id)
        $script:factQuery | Should -BeLike '*DeviceFileCertificateInfo*tobool(IsTrusted)*'
        Get-LocalAgentBlockWarning -Row $row -Facts $facts | Should -BeLike '1 of its 2 files are signed by a trusted publisher (Contoso? Ltd).*may only raise alerts*'
        Get-LocalAgentBlockWarning -Row (New-BlockRow -Paths $row.Evidence.Processes[0].Path) -Facts $facts | Should -BeLike 'Its files are signed by a trusted publisher (Contoso? Ltd).*'
        Get-LocalAgentBlockWarning -Row (New-BlockRow -DeviceId 'another') -Facts $facts | Should -Be ''
    }
    It 'warns that a file without a hash cannot be quarantined, and stays quiet for an unsigned file with one' {
        $row = New-BlockRow
        $fact = { param($Hash) [pscustomobject]@{ Hash = $Hash; Signer = '' } }
        $facts = @{}; foreach ($p in $row.Evidence.Processes.Path) { $facts["$($row.DeviceId)|$p".ToLowerInvariant()] = & $fact '' }
        Get-LocalAgentBlockWarning -Row $row -Facts $facts | Should -BeLike 'Defender recorded no hash for its files, and the rule can only quarantine a file by its hash.*'
        $facts["$($row.DeviceId)|$($row.Evidence.Processes[0].Path)".ToLowerInvariant()] = & $fact 'ab'
        Get-LocalAgentBlockWarning -Row $row -Facts $facts | Should -BeLike 'Defender recorded no hash for 1 of its 2 files,*'
        $facts["$($row.DeviceId)|$($row.Evidence.Processes[1].Path)".ToLowerInvariant()] = & $fact 'cd'
        Get-LocalAgentBlockWarning -Row $row -Facts $facts | Should -Be ''
    }
    It 'gives both reasons for a signed Store app' {
        $row = New-BlockRow -Paths 'C:\Program Files\WindowsApps\Claude_1.5.0.0_x64__abc\app\claude.exe'
        $w = Get-LocalAgentBlockWarning -Row $row -Facts @{ "$($row.DeviceId)|c:\program files\windowsapps\claude_1.5.0.0_x64__abc\app\claude.exe" = [pscustomobject]@{ Hash = 'ab'; Signer = 'Contoso' } }
        $w | Should -BeLike 'Its files are signed by a trusted publisher (Contoso)*Installed from the Microsoft Store.*'
    }
    It 'says so when Defender cannot be asked about the files, and asks nothing when there is no file' {
        Mock Invoke-HuntingQuery { throw 'Advanced Hunting query failed (403).' }
        $facts = Get-LocalAgentFileFacts -Rows @(New-BlockRow)
        $facts | Should -BeNullOrEmpty
        Get-LocalAgentBlockWarning -Row (New-BlockRow) -Facts $facts | Should -BeLike 'What Defender knows of its files could not be read.*'
        (Get-LocalAgentFileFacts -Rows @(New-BlockRow -Paths @())).Count | Should -Be 0
        Should -Invoke Invoke-HuntingQuery -Times 1 -Exactly
    }
    It 'warns for a device that does not run Windows, by what Defender knows or by the path' {
        $mac = New-BlockRow -Paths '/Applications/Ollama.app/Contents/MacOS/Ollama'
        Get-LocalAgentBlockWarning -Row $mac -Facts $null | Should -BeLike 'The device does not run Windows. Defender stops and quarantines files on Windows only.*'
        $mac.Evidence | Add-Member -NotePropertyName Device -NotePropertyValue ([pscustomobject]@{ OSPlatform = 'macOS' })
        Get-LocalAgentBlockWarning $mac | Should -BeLike 'The device does not run Windows (it runs macOS).*'
        $mac.Evidence.Device.OSPlatform = 'Windows11'
        Get-LocalAgentBlockWarning $mac | Should -Be ''
    }
    It 'says in the details whether the tool can be blocked, and why not' {
        $line = { param($Row) @(Get-EndpointAiDetailRows $Row | Where-Object { $_.Section -eq 'Overview' -and $_.Item -eq 'Block' })[0].Info }
        & $line (New-BlockRow) | Should -Be 'Can be blocked: Block on this device stops and quarantines its files on this device only.'
        & $line (New-BlockRow -Paths '/opt/ollama') | Should -BeLike 'Can be blocked:*The device does not run Windows.*'
        & $line (New-BlockRow -ToolKey 'mcp-server' -Tool 'MCP server (local)') | Should -BeLike 'Cannot be blocked. It is not a program*'
        & $line (New-BlockRow -Paths @()) | Should -BeLike 'Cannot be blocked.*nothing to match*'
    }
    It 'limits the query to the one device and the files that tool ran from' {
        $q = New-LocalAgentBlockQuery (New-BlockRow)
        $q | Should -BeLike '*DeviceProcessEvents*'
        $q | Should -BeLike '*DeviceId == "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c"*'
        $q | Should -BeLike '*FolderPath matches regex @"(?i)^(C:\\Users\\alice\\AppData\\Local\\Programs\\Ollama\\ollama\.exe|C:\\Users\\alice*'
        $q | Should -BeLike '*| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, SHA1, SHA256, ProcessCommandLine*'
    }
    It 'builds a rule that stops and quarantines on that device and carries the columns the action needs' {
        $r = New-LocalAgentBlockRule -Row (New-BlockRow) -Operator 'admin@x.com'
        $r.id | Should -Be 'a365ba-block-ollama-0f1e2d3c4b5a'
        $r.displayName | Should -Be 'Agent365 Bulk Actions: block Ollama on lab'
        $r.status | Should -Be 'enabled'
        $r.schedule.frequency | Should -Be 'PT1H'
        $r.description | Should -BeLike '*admin@x.com*'
        $a = $r.detectionAction.automatedActions.stopAndQuarantineFiles
        @($a).Count | Should -Be 1
        $a[0].deviceIdColumn | Should -Be 'DeviceId'; $a[0].sha1Column | Should -Be 'SHA1'
        $a[0].'@odata.type' | Should -Be '#microsoft.graph.security.stopAndQuarantineFileAction'
        $r.detectionAction.alertTemplate.entityMappings.hosts[0].deviceIdColumn | Should -Be 'DeviceId'
        $r.detectionAction.alertTemplate.severity | Should -Be 'informational'
        ($r | ConvertTo-Json -Depth 12) | Should -Match '"stopAndQuarantineFiles":\s*\['
    }
}

Describe 'Local AI agent block: creating and removing' {
    BeforeAll {
        function New-BlockRow {
            param([string]$ToolKey = 'ollama', [string]$Tool = 'Ollama', [string[]]$Paths = @('C:\Users\alice\AppData\Local\Programs\Ollama\ollama.exe'), [string]$DeviceId = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c')
            [pscustomobject]@{ ToolKey = $ToolKey; Tool = $Tool; Device = 'lab'; DeviceId = $DeviceId; Blocked = ''
                               Evidence = [pscustomobject]@{ Processes = @($Paths | ForEach-Object { [pscustomobject]@{ File = (Split-Path $_ -Leaf); Path = $_ } }) } }
        }
    }
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        $script:calls = @()
    }
    It 'lists only the rules this tool made, following the next link' {
        Mock Invoke-Graph {
            $script:calls += $Uri
            if ($Uri -like '*skip=1') { @{ value = @(@{ id = 'a365ba-block-cursor-aaa'; displayName = 'c' }) } }
            else { @{ value = @(@{ id = 'a365ba-block-ollama-bbb'; displayName = 'o' }, @{ id = 'someone-elses-rule'; displayName = 'x' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/security/rules/detectionRules?skip=1' } }
        }
        $b = Get-LocalAgentBlocks
        ($b.Keys | Sort-Object) | Should -Be @('a365ba-block-cursor-aaa', 'a365ba-block-ollama-bbb')
        $script:calls.Count | Should -Be 2
    }
    It 'creates the rule on the beta detection rules endpoint and logs the files and rule id' {
        Mock Invoke-Graph { if ($Method -eq 'POST') { $script:calls += , @{ Uri = $Uri; Body = $Body } } else { @{ value = @() } } }
        $log = @(Invoke-LocalAgentBlock -Rows @(New-BlockRow) -PassThru)
        $log[0].Result | Should -Be 'Done'
        $log[0].Action | Should -Be 'blocklocalagent'
        $log[0].RuleId | Should -Be 'a365ba-block-ollama-0f1e2d3c4b5a'
        $log[0].Files | Should -Be 'C:\Users\alice\AppData\Local\Programs\Ollama\ollama.exe'
        $script:calls.Count | Should -Be 1
        $script:calls[0].Uri | Should -Be 'https://graph.microsoft.com/v1.0/security/rules/detectionRules'
        ($script:calls[0].Body | ConvertFrom-Json).id | Should -Be 'a365ba-block-ollama-0f1e2d3c4b5a'
    }
    It 'skips a row that is already blocked or cannot be blocked, and sends nothing' {
        Mock Invoke-Graph { if ($Method -eq 'POST') { $script:calls += , @{ Uri = $Uri } } else { @{ value = @(@{ id = 'a365ba-block-ollama-0f1e2d3c4b5a'; displayName = 'o' }) } } }
        $log = @(Invoke-LocalAgentBlock -Rows @((New-BlockRow), (New-BlockRow -ToolKey 'mcp-server' -Tool 'MCP server (local)')) -PassThru)
        ($log | Where-Object Tool -eq 'Ollama').Error | Should -BeLike 'Already blocked*'
        ($log | Where-Object Tool -eq 'MCP server (local)').Error | Should -BeLike '*not a program*'
        @($log | Where-Object Result -eq 'Skipped').Count | Should -Be 2
        $script:calls.Count | Should -Be 0
    }
    It 'changes nothing when the proceed check says no (-WhatIf)' {
        Mock Test-Proceed { $false }
        Mock Invoke-Graph { if ($Method -eq 'POST') { $script:calls += , @{ Uri = $Uri } } else { @{ value = @() } } }
        $log = @(Invoke-LocalAgentBlock -Rows @(New-BlockRow) -PassThru)
        $log[0].Result | Should -Be 'WhatIf'
        $script:calls.Count | Should -Be 0
    }
    It 'records a refusal with the permission and role that are needed' {
        Mock Invoke-Graph { if ($Method -eq 'POST') { throw 'Forbidden' } else { @{ value = @() } } }
        $log = @(Invoke-LocalAgentBlock -Rows @(New-BlockRow) -PassThru)
        $log[0].Result | Should -Be 'Failed'
        $log[0].Error | Should -BeLike '*CustomDetection.ReadWrite.All*'
    }
    It 'removes a rule by id and reports a failure without stopping' {
        Mock Invoke-Graph { $script:calls += , @{ Method = $Method; Uri = $Uri }; if ($Uri -like '*bad*') { throw 'boom' } }
        $rules = @([pscustomobject]@{ id = 'a365ba-block-ollama-aaa'; displayName = 'Agent365 Bulk Actions: block Ollama on lab' }, [pscustomobject]@{ id = 'a365ba-block-bad-bbb'; displayName = 'Agent365 Bulk Actions: block Bad on lab' })
        $log = @(Invoke-LocalAgentUnblock -Rules $rules -PassThru)
        ($log | Where-Object RuleId -eq 'a365ba-block-ollama-aaa').Result | Should -Be 'Done'
        ($log | Where-Object RuleId -eq 'a365ba-block-bad-bbb').Result | Should -Be 'Failed'
        $script:calls[0].Method | Should -Be 'DELETE'
        $script:calls[0].Uri | Should -Be 'https://graph.microsoft.com/v1.0/security/rules/detectionRules/a365ba-block-ollama-aaa'
    }
    It 'marks a row as blocked when its rule exists' {
        $data = @{
            Agents = @(@{ AgentId = 'a1'; Name = 'Ollama Desktop'; Version = '1.0'; LifecycleStatus = ''; LastSeen = '2026-10-05T16:51:06Z'; FirstSeen = '2026-09-09T10:06:02Z'; Vendor = 'Ollama'; Process = 'ollama.exe'; Trusted = 'true'; AutoApprove = 'false'; Device = 'lab'; DeviceId = 'dev1'; Account = 'alice' })
            Processes = @(); Mcp = @(); Files = @(); Outbound = @(); Listening = @(); Software = @(); Vulnerabilities = @(); Alerts = @(); Devices = @()
        }
        (@(New-EndpointAiRows -Data $data) | Select-Object -First 1).Blocked | Should -Be ''
        $blocks = @{ (Get-LocalAgentBlockId -ToolKey 'ollama' -DeviceId 'dev1') = @{ id = 'x' } }
        $row = @(New-EndpointAiRows -Data $data -Blocks $blocks) | Select-Object -First 1
        $row.Blocked | Should -Be 'Blocked'
        $row.ToolKey | Should -Be 'ollama'
    }
}

Describe 'Local AI agent block: how the service behaves' {
    BeforeAll {
        function New-BlockRow {
            param([string]$ToolKey = 'ollama', [string]$Tool = 'Ollama', [string[]]$Paths = @('C:\Users\alice\AppData\Local\Programs\Ollama\ollama.exe'), [string]$DeviceId = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c')
            [pscustomobject]@{ ToolKey = $ToolKey; Tool = $Tool; Device = 'lab'; DeviceId = $DeviceId; Blocked = ''
                               Evidence = [pscustomobject]@{ Processes = @($Paths | ForEach-Object { [pscustomobject]@{ File = (Split-Path $_ -Leaf); Path = $_ } }) } }
        }
        $script:ruleId = 'a365ba-block-ollama-0f1e2d3c4b5a'
    }
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        $script:calls = @()
        $script:RecentlyUnblocked = @{}
    }
    It 'counts only an enabled rule that was not just removed as blocking' {
        Test-LocalAgentBlockActive -Blocks @{ $script:ruleId = @{ status = 'enabled' } } -RuleId $script:ruleId | Should -BeTrue
        Test-LocalAgentBlockActive -Blocks @{ $script:ruleId = @{ status = 'disabled' } } -RuleId $script:ruleId | Should -BeFalse
        Test-LocalAgentBlockActive -Blocks @{} -RuleId $script:ruleId | Should -BeFalse
        $script:RecentlyUnblocked[$script:ruleId] = Get-Date
        Test-LocalAgentBlockActive -Blocks @{ $script:ruleId = @{ status = 'enabled' } } -RuleId $script:ruleId | Should -BeFalse
    }
    It 'treats a rule the service no longer knows as removed, not as a failure' {
        Mock Invoke-Graph { throw 'Custom detection rule with ID x was not found. NotFound' }
        $log = @(Invoke-LocalAgentUnblock -Rules @([pscustomobject]@{ id = $script:ruleId; displayName = 'r' }) -PassThru)
        $log[0].Result | Should -Be 'Done'
        $log[0].Error | Should -BeLike '*no longer had the rule*'
    }
    It 'does not trust the list for a rule it just removed, so blocking again creates it afresh' {
        Mock Invoke-Graph {
            if ($Method -eq 'DELETE') { return }
            if ($Method -in 'POST', 'PATCH') { $script:calls += , @{ Method = $Method; Uri = $Uri }; return }
            @{ value = @(@{ id = $script:ruleId; status = 'enabled'; displayName = 'o' }) }
        }
        $null = Invoke-LocalAgentUnblock -Rules @([pscustomobject]@{ id = $script:ruleId; displayName = 'r' }) -PassThru
        $log = @(Invoke-LocalAgentBlock -Rows @(New-BlockRow) -PassThru)
        $log[0].Result | Should -Be 'Done'
        $script:calls.Count | Should -Be 1
        $script:calls[0].Method | Should -Be 'POST'
        $script:RecentlyUnblocked.ContainsKey($script:ruleId) | Should -BeFalse
    }
    It 'switches a disabled rule back on with a complete update that carries its id' {
        Mock Invoke-Graph {
            if ($Method -in 'POST', 'PATCH') { $script:calls += , @{ Method = $Method; Uri = $Uri; Body = $Body }; return }
            @{ value = @(@{ id = $script:ruleId; status = 'disabled'; displayName = 'o' }) }
        }
        $log = @(Invoke-LocalAgentBlock -Rows @(New-BlockRow) -PassThru)
        $log[0].Result | Should -Be 'Done'
        $script:calls.Count | Should -Be 1
        $script:calls[0].Method | Should -Be 'PATCH'
        $script:calls[0].Uri | Should -Be "https://graph.microsoft.com/v1.0/security/rules/detectionRules/$script:ruleId"
        $body = $script:calls[0].Body | ConvertFrom-Json
        $body.id | Should -Be $script:ruleId
        $body.status | Should -Be 'enabled'
        $body.detectionAction.automatedActions.stopAndQuarantineFiles[0].sha1Column | Should -Be 'SHA1'
    }
    It 'updates the rule instead when creating it says it already exists' {
        Mock Invoke-Graph {
            if ($Method -eq 'POST') { $script:calls += , @{ Method = 'POST' }; throw 'A rule with this id already exists' }
            if ($Method -eq 'PATCH') { $script:calls += , @{ Method = 'PATCH' }; return }
            @{ value = @() }
        }
        $log = @(Invoke-LocalAgentBlock -Rows @(New-BlockRow) -PassThru)
        $log[0].Result | Should -Be 'Done'
        ($script:calls | ForEach-Object { $_.Method }) | Should -Be @('POST', 'PATCH')
    }
    It 'still reports any other creation error' {
        Mock Invoke-Graph { if ($Method -eq 'POST') { throw 'Bad request: query is invalid' } else { @{ value = @() } } }
        $log = @(Invoke-LocalAgentBlock -Rows @(New-BlockRow) -PassThru)
        $log[0].Result | Should -Be 'Failed'
        $log[0].Error | Should -BeLike '*query is invalid*'
    }
    It 'marks a row as blocked only for an enabled rule' {
        $data = @{
            Agents = @(@{ AgentId = 'a1'; Name = 'Ollama Desktop'; Version = '1.0'; LifecycleStatus = ''; LastSeen = '2026-10-05T16:51:06Z'; FirstSeen = '2026-09-09T10:06:02Z'; Vendor = 'Ollama'; Process = 'ollama.exe'; Trusted = 'true'; AutoApprove = 'false'; Device = 'lab'; DeviceId = 'dev1'; Account = 'alice' })
            Processes = @(); Mcp = @(); Files = @(); Outbound = @(); Listening = @(); Software = @(); Vulnerabilities = @(); Alerts = @(); Devices = @()
        }
        $rid = Get-LocalAgentBlockId -ToolKey 'ollama' -DeviceId 'dev1'
        (@(New-EndpointAiRows -Data $data -Blocks @{ $rid = @{ id = $rid; status = 'disabled' } }) | Select-Object -First 1).Blocked | Should -Be ''
        (@(New-EndpointAiRows -Data $data -Blocks @{ $rid = @{ id = $rid; status = 'enabled' } }) | Select-Object -First 1).Blocked | Should -Be 'Blocked'
    }
}

Describe 'Conditional Access check for agents' {
    BeforeAll {
        # Policies shaped like the ones the service returns.
        function New-RawCa {
            param([string]$Name = 'p', [string]$State = 'enabled', [string[]]$Include = @(), $Filter = $null, [string[]]$Exclude = @(), [string[]]$Risk = @(),
                  [string[]]$Resources = @('All'), [string[]]$Grant = @('block'), $Agents = $null, [switch]$NoClientApps)
            $ca = if ($NoClientApps) { $null } else { @{ includeServicePrincipals = @(); includeAgentIdServicePrincipals = $Include; excludeServicePrincipals = $Exclude } }
            if ($ca -and $Filter) { $ca['agentIdServicePrincipalFilter'] = $Filter }
            @{ id = "id-$Name"; displayName = $Name; state = $State
               conditions = @{ clientApplications = $ca; agents = $Agents; agentIdRiskLevels = $Risk; users = @{ includeUsers = @('None') }
                               applications = @{ includeApplications = $Resources; excludeApplications = @(); applicationFilter = $null } }
               grantControls = @{ builtInControls = $Grant; operator = 'OR' } }
        }
        function New-Ca { param([hashtable]$Raw) ConvertTo-AgentCaPolicy $Raw }
    }
    It 'reads who a policy targets, what it protects and what it does' {
        $all = New-Ca (New-RawCa -Name 'Contoso' -Include @('All') -Risk @('high'))
        $all.TargetsAgentIdentities | Should -BeTrue; $all.AllAgents | Should -BeTrue
        $all.RiskLevels | Should -Be @('high'); $all.ResourceScope | Should -Be 'All resources'; $all.Blocks | Should -BeTrue
        (New-Ca (New-RawCa -Include @('a1', 'b2') -Resources @('AllAgentIdResources'))).ResourceScope | Should -Be 'Agents only'
        (New-Ca (New-RawCa -Include @('All') -Resources @('None'))).ResourceScope | Should -Be 'None'
        (New-Ca (New-RawCa -Include @('All') -Resources @('00000000-0000-0000-0000-0000000000a1'))).ResourceScope | Should -Be 'Specific resources'
        (New-Ca (New-RawCa -Include @('All') -Grant @('mfa'))).Blocks | Should -BeFalse
        $byRule = New-Ca (New-RawCa -Filter @{ mode = 'include'; rule = 'CustomSecurityAttribute.X -contains "Y"' })
        $byRule.TargetsAgentIdentities | Should -BeTrue; $byRule.FilterMode | Should -Be 'include'; $byRule.AllAgents | Should -BeFalse
        (New-Ca (New-RawCa -NoClientApps -Resources @('All'))).TargetsAgentIdentities | Should -BeFalse
        (New-Ca (New-RawCa -Include @('All') -Agents @{ includeAgentUsers = @('All') })).TargetsAgentUsers | Should -BeTrue
    }
    It 'decides whether an agent is among the agents a policy targets' {
        $ids = @('agent-1', 'app-1', 'bp-app-1', 'bp-sp-1')
        (Test-AgentCaTarget (New-Ca (New-RawCa -Include @('All'))) $ids).Result | Should -Be 'Yes'
        (Test-AgentCaTarget (New-Ca (New-RawCa -Include @('AGENT-1'))) $ids).Result | Should -Be 'Yes'
        (Test-AgentCaTarget (New-Ca (New-RawCa -Include @('bp-sp-1'))) $ids).Result | Should -Be 'Yes'
        (Test-AgentCaTarget (New-Ca (New-RawCa -Include @('other'))) $ids).Result | Should -Be 'No'
        (Test-AgentCaTarget (New-Ca (New-RawCa -Include @('All') -Exclude @('bp-app-1'))) $ids).Result | Should -Be 'No'
        (Test-AgentCaTarget (New-Ca (New-RawCa -Filter @{ mode = 'include'; rule = 'r' })) $ids).Result | Should -Be 'Maybe'
        (Test-AgentCaTarget (New-Ca (New-RawCa -Include @('All') -Filter @{ mode = 'exclude'; rule = 'r' })) $ids).Result | Should -Be 'Maybe'
        (Test-AgentCaTarget (New-Ca (New-RawCa -NoClientApps)) $ids).Result | Should -Be 'No'
    }
    It 'says it would block when an enforced policy blocks High agent risk, and whether it is blocked now' {
        $pol = @(New-Ca (New-RawCa -Name 'Block high' -Include @('All') -Risk @('high')))
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'high'
        $c.Kind | Should -Be 'Would block'; $c.BlockedNow | Should -BeTrue; $c.Verdict | Should -BeLike '*Block high*Blocked now*'
        $m = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'medium'
        $m.Kind | Should -Be 'Would block'; $m.BlockedNow | Should -BeFalse; $m.Verdict | Should -BeLike '*risk is medium*no enforced policy covers*'
        $n = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'none'
        $n.Kind | Should -Be 'Would block'; $n.BlockedNow | Should -BeFalse; $n.Verdict | Should -BeLike '*Not blocked now: Entra has not flagged it*'
    }
    It 'blocks now at the current level when the policy covers medium and high' {
        $pol = @(New-Ca (New-RawCa -Name 'Medium and up' -Include @('All') -Risk @('medium', 'high')))
        (Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'medium').BlockedNow | Should -BeTrue
    }
    It 'does not count a policy that is only reporting' {
        $pol = @(New-Ca (New-RawCa -Name 'Reporting' -State 'enabledForReportingButNotEnforced' -Include @('All') -Risk @('high')))
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'high'
        $c.Kind | Should -Be 'Report-only'; $c.Verdict | Should -BeLike 'Not enforced*Reporting*'; $c.BlockedNow | Should -BeFalse
    }
    It 'spots an enabled policy that protects no resources' {
        $pol = @(New-Ca (New-RawCa -Name 'Medium and above' -Include @('All') -Risk @('medium', 'high') -Resources @('None')))
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'high'
        $c.Kind | Should -Be 'No effect'; $c.Verdict | Should -BeLike '*Medium and above*protects no resources*'; $c.BlockedNow | Should -BeFalse
    }
    It 'only suggests protection from an attribute rule it cannot evaluate' {
        $pol = @(New-Ca (New-RawCa -Name 'By attribute' -Filter @{ mode = 'include'; rule = 'CustomSecurityAttribute.A -contains "B"' } -Risk @('high')))
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'high'
        $c.Kind | Should -Be 'Possible'; $c.Verdict | Should -BeLike '*attribute-based*By attribute*'
    }
    It 'does not count All agent resources as protection: it covers tokens requested for an agent, not what the agent calls' {
        $pol = @(New-Ca (New-RawCa -Name 'Agents as targets' -Include @('All') -Risk @('high') -Resources @('AllAgentIdResources')))
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'high'
        $c.Kind | Should -Be 'Wrong resources'; $c.BlockedNow | Should -BeFalse; $c.Verdict | Should -BeLike '*Agents as targets*only tokens requested for an agent*'
        (Get-AgentCaCovering $c) | Should -Be 'Agents as targets'
        (@(Get-AgentCaDetailRows ($c | Add-Member -NotePropertyName EntraRisk -NotePropertyValue 'x' -PassThru)) | Where-Object Item -eq 'Agents as targets').Info | Should -BeLike '*not counted as protection*'
        $reporting = @(New-Ca (New-RawCa -Name 'Reporting' -State 'enabledForReportingButNotEnforced' -Include @('All') -Risk @('high') -Resources @('AllAgentIdResources')))
        (Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $reporting -RiskLevel 'high').Kind | Should -Be 'Not covered'
    }
    It 'says not covered when no enforced policy blocks the agent at High, whatever else exists' {
        $pol = @(
            (New-Ca (New-RawCa -Name 'Other agents' -Include @('someone-else') -Risk @('high'))),
            (New-Ca (New-RawCa -Name 'Off' -State 'disabled' -Include @('All') -Risk @('high'))),
            (New-Ca (New-RawCa -Name 'Users only' -NoClientApps -Resources @('All'))),
            (New-Ca (New-RawCa -Name 'Low only' -Include @('All') -Risk @('low'))))
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'high'
        $c.Kind | Should -Be 'Not covered'; $c.Verdict | Should -BeLike 'No enforced policy blocks it at High*'
        @($c.Policies | ForEach-Object { $_.Policy }) | Should -Be @('Off', 'Low only')
    }
    It 'lets an enforced policy win over a report-only one and over one with no effect' {
        $pol = @(
            (New-Ca (New-RawCa -Name 'Reporting' -State 'enabledForReportingButNotEnforced' -Include @('All') -Risk @('high'))),
            (New-Ca (New-RawCa -Name 'Nothing' -Include @('All') -Risk @('high') -Resources @('None'))),
            (New-Ca (New-RawCa -Name 'Real' -Include @('All') -Risk @('high'))))
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies $pol -RiskLevel 'none'
        $c.Kind | Should -Be 'Would block'; $c.Verdict | Should -BeLike '*Real*'; $c.Verdict | Should -Not -BeLike '*Nothing*'
    }
    It 'reads the policies page by page' {
        Mock Invoke-Graph {
            if ($Uri -like '*skip=1') { @{ value = @((New-RawCa -Name 'two' -Include @('All'))) } }
            else { @{ value = @((New-RawCa -Name 'one' -Include @('All'))); '@odata.nextLink' = 'https://graph.microsoft.com/beta/identity/conditionalAccess/policies?skip=1' } }
        }
        @(Get-AgentCaPolicies | ForEach-Object { $_.Name }) | Should -Be @('one', 'two')
    }
    It 'finds each agent identity''s app id, blueprint and blueprint principal in two batches' {
        Mock Invoke-GraphBatch {
            if ($Requests[0].url -match '\?\$filter') { @{ 'b0000000-0000-0000-0000-0000000000b1' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @([pscustomobject]@{ id = 'bp-principal' }) } } } }
            else { @{ 'ag1' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ appId = 'ag1-app'; agentIdentityBlueprintId = 'b0000000-0000-0000-0000-0000000000b1' } }; 'ag2' = [pscustomobject]@{ Status = 404; Body = $null } } }
        }
        $m = Get-AgentIdentityIds @('ag1', 'ag2', 'ag1')
        $m['ag1'].AppId | Should -Be 'ag1-app'; $m['ag1'].Blueprint | Should -Be 'b0000000-0000-0000-0000-0000000000b1'; $m['ag1'].Principal | Should -Be 'bp-principal'
        $m['ag2'].Blueprint | Should -Be ''
        Should -Invoke Invoke-GraphBatch -Times 2
    }
    It 'lists only the identities Entra rates at risk or confirmed compromised' {
        $script:RiskBase = 'https://graph.microsoft.com/beta/identityProtection/riskyAgents'
        Mock Invoke-Graph { @{ value = @(@{ id = 'a'; riskState = 'atRisk' }, @{ id = 'b'; riskState = 'dismissed' }, @{ id = 'c'; riskState = 'confirmedCompromised' }) } }
        Get-EntraRiskyAgentIds | Should -Be @('a', 'c')
    }
    It 'builds a report for chosen agents and notes the ones with no Entra identity' {
        Mock Get-AgentCaPolicies { @((New-Ca (New-RawCa -Name 'Block high' -Include @('All') -Risk @('high'))), (New-Ca (New-RawCa -Name 'Users only' -NoClientApps -Resources @('All'))), (New-Ca (New-RawCa -Name 'Agent users' -Agents @{ includeAgentUsers = @('All') } -NoClientApps))) }
        Mock Invoke-Graph { @{ isEnabled = $false } }
        Mock Get-AgentUserIdsByIdentity { @{} }
        Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
        Mock Get-AgentTokensAfterRisk { @{} }
        Mock Test-GraphScope { $false }
        Mock Get-AgentCaWhatIf { @{ "i1|$($script:GraphAppId)|high" = [pscustomobject]@{ Enforced = @('Block high'); ReportOnly = @() } } }
        Mock Get-AgentIdentityIds { @{ 'i1' = [pscustomobject]@{ Identity = 'i1'; AppId = 'i1'; Blueprint = ''; Principal = '' } } }
        Mock Get-AgentRiskStates { @{ 'i1' = [pscustomobject]@{ Level = 'high'; State = 'confirmedCompromised'; Detail = '' } } }
        $pk = @([pscustomobject]@{ id = 'T_1'; displayName = 'Alpha'; agentIdentityId = 'i1' }, [pscustomobject]@{ id = 'T_2'; displayName = 'Beta'; agentIdentityId = '' })
        $r = Get-AgentCaReport -Packages $pk
        $r.Rows.Count | Should -Be 1
        $r.Rows[0].Agent | Should -Be 'Alpha'; $r.Rows[0].Kind | Should -Be 'Would block'; $r.Rows[0].Overall | Should -Be 'Would block'; $r.Rows[0].EntraRisk | Should -Be 'high (confirmedCompromised)'; $r.Rows[0].BlockedNow | Should -BeTrue
        $r.Rows[0].AsItself | Should -Be 'Would block'; $r.Rows[0].OwnAccount | Should -Be 'none'; $r.Rows[0].ForUser | Should -Be 'Not covered'; $r.Rows[0].FlowsUsed | Should -Be 'None seen'
        $r.NoIdentity | Should -Be @('Beta')
        $r.PolicyCount | Should -Be 3; $r.AgentPolicies | Should -Be 1; $r.AgentUserPolicies | Should -Be 1
    }
    It 'lists the verdict, the Entra risk and each policy that could apply in the detail view' {
        $pol = @((New-Ca (New-RawCa -Name 'Nothing' -Include @('All') -Risk @('high') -Resources @('None'))), (New-Ca (New-RawCa -Name 'Real' -State 'enabledForReportingButNotEnforced' -Include @('All') -Risk @('high'))))
        $row = Get-AgentCaCoverage -Agent 'A' -Ids @('x') -Policies $pol -RiskLevel 'high'
        $row | Add-Member -NotePropertyName EntraRisk -NotePropertyValue 'high (atRisk)'
        $d = @(Get-AgentCaDetailRows $row)
        ($d | Where-Object Section -eq 'Verdict').Item | Should -Be 'Report-only'
        ($d | Where-Object Item -eq 'Entra risk now').Info | Should -Be 'high (atRisk)'
        @($d | Where-Object Section -eq 'Policies').Count | Should -Be 2
        (($d | Where-Object Item -eq 'Real').Info) | Should -BeLike 'Report-only. Applies: Yes*'
        (($d | Where-Object Item -eq 'Nothing').Info) | Should -BeLike '*never applies*'
        (@(Get-AgentCaDetailRows (Get-AgentCaCoverage -Agent 'A' -Ids @('x') -Policies @() | Add-Member -NotePropertyName EntraRisk -NotePropertyValue 'unknown' -PassThru)) | Where-Object Item -eq '(none)').Info | Should -BeLike 'No Conditional Access policy targets this agent*'
    }
    It 'names the policies behind each verdict' {
        $live = New-Ca (New-RawCa -Name 'Block high' -Include @('All') -Risk @('high'))
        $report = New-Ca (New-RawCa -Name 'Pilot' -State 'enabledForReportingButNotEnforced' -Include @('p1') -Risk @('high'))
        $none = New-Ca (New-RawCa -Name 'Nothing' -Include @('n1') -Risk @('high') -Resources @('None'))
        $attr = New-Ca (New-RawCa -Name 'By attribute' -Filter @{ mode = 'include'; rule = 'r' } -Risk @('high'))
        (Get-AgentCaCovering (Get-AgentCaCoverage -Agent 'A' -Ids @('x') -Policies @($live))) | Should -Be 'Block high'
        (Get-AgentCaCovering (Get-AgentCaCoverage -Agent 'A' -Ids @('p1') -Policies @($report))) | Should -Be 'Pilot'
        (Get-AgentCaCovering (Get-AgentCaCoverage -Agent 'A' -Ids @('n1') -Policies @($none))) | Should -Be 'Nothing'
        (Get-AgentCaCovering (Get-AgentCaCoverage -Agent 'A' -Ids @('x') -Policies @($attr))) | Should -Be 'By attribute'
        (Get-AgentCaCovering (Get-AgentCaCoverage -Agent 'A' -Ids @('x') -Policies @())) | Should -Be ''
    }
    It 'counts agents with the same verdict and policies together, worst first' {
        $live = New-Ca (New-RawCa -Name 'Block high' -Include @('All') -Risk @('high'))
        $open = New-Ca (New-RawCa -Name 'Pilot only' -Include @('p1') -Risk @('high'))
        $rows = @(
            (Get-AgentCaCoverage -Agent 'A' -Ids @('a') -Policies @($live) -RiskLevel 'high'),
            (Get-AgentCaCoverage -Agent 'B' -Ids @('b') -Policies @($live)),
            (Get-AgentCaCoverage -Agent 'C' -Ids @('c') -Policies @($live)),
            (Get-AgentCaCoverage -Agent 'D' -Ids @('d') -Policies @($open)))
        $g = @(Get-AgentCaGroups $rows)
        $g.Count | Should -Be 2
        $g[0].Verdict | Should -Be 'Not covered'; $g[0].Agents | Should -Be 1; $g[0].CoveredBy | Should -Be ''
        $g[1].Verdict | Should -Be 'Would block'; $g[1].Agents | Should -Be 3; $g[1].BlockedNow | Should -Be 1; $g[1].CoveredBy | Should -Be 'Block high'
    }
}

Describe 'Conditional Access check: tenant findings' {
    It 'lists enabled policies that protect no resources, and agents covered but not blocked now' {
        function New-RawCa2 { param([string]$Name, [string]$State = 'enabled', [string[]]$Resources = @('All'), [string[]]$Risk = @('high'))
            @{ id = "id-$Name"; displayName = $Name; state = $State
               conditions = @{ clientApplications = @{ includeAgentIdServicePrincipals = @('All'); excludeServicePrincipals = @() }; agents = $null; agentIdRiskLevels = $Risk
                               applications = @{ includeApplications = $Resources; applicationFilter = $null } }
               grantControls = @{ builtInControls = @('block') } } }
        Mock Get-AgentCaPolicies { @((ConvertTo-AgentCaPolicy (New-RawCa2 -Name 'Real')), (ConvertTo-AgentCaPolicy (New-RawCa2 -Name 'Nothing' -Resources @('None'))), (ConvertTo-AgentCaPolicy (New-RawCa2 -Name 'Off' -State 'disabled' -Resources @('None')))) }
        Mock Get-AgentIdentityIds { @{ 'i1' = [pscustomobject]@{ Identity = 'i1'; AppId = ''; Blueprint = ''; Principal = '' }; 'i2' = [pscustomobject]@{ Identity = 'i2'; AppId = ''; Blueprint = ''; Principal = '' } } }
        Mock Get-AgentRiskStates { @{ 'i1' = [pscustomobject]@{ Level = 'high'; State = 'atRisk'; Detail = '' }; 'i2' = $null } }
        Mock Invoke-Graph { @{ isEnabled = $false } }
        Mock Get-AgentUserIdsByIdentity { @{} }
        Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
        Mock Get-AgentTokensAfterRisk { @{} }
        Mock Test-GraphScope { $false }
        Mock Get-AgentCaWhatIf { @{ "i1|$($script:GraphAppId)|high" = [pscustomobject]@{ Enforced = @('Real'); ReportOnly = @() }; "i2|$($script:GraphAppId)|high" = [pscustomobject]@{ Enforced = @('Real'); ReportOnly = @() } } }
        $pk = @([pscustomobject]@{ id = 'T_1'; displayName = 'Flagged'; agentIdentityId = 'i1' }, [pscustomobject]@{ id = 'T_2'; displayName = 'Quiet'; agentIdentityId = 'i2' })
        $r = Get-AgentCaReport -Packages $pk
        $r.NeverApply | Should -Be @('Nothing')
        $r.NotBlockedNow | Should -Be @('Quiet')
        ($r.Rows | Where-Object Agent -eq 'Flagged').BlockedNow | Should -BeTrue
        ($r.Rows | Where-Object Agent -eq 'Quiet').EntraRisk | Should -Be 'unknown'
    }
}
Describe 'Conditional Access evidence: what really stops an agent' {
    BeforeAll {
        function New-Pol {
            param([string]$Name = 'p', [string]$State = 'enabled', [string[]]$Include = @(), [string[]]$Resources = @('All'), [string[]]$Risk = @('high'), [string[]]$Users = @('None'), $Agents = $null, $Context = $null, [string[]]$SessionRisk = @(), [string[]]$Grant = @('block'))
            ConvertTo-AgentCaPolicy @{ id = "id-$Name"; displayName = $Name; state = $State; grantControls = @{ builtInControls = $Grant }
                conditions = @{ clientApplications = $(if ($Include.Count) { @{ includeAgentIdServicePrincipals = $Include } } else { $null }); agents = $Agents; agentContext = $Context; agentSessionRiskLevels = $SessionRisk; agentIdRiskLevels = $Risk
                                users = @{ includeUsers = $Users }; applications = @{ includeApplications = $Resources; excludeApplications = @() } } }
        }
        $script:G = '00000003-0000-0000-c000-000000000000'
        $script:Cov = [pscustomobject]@{ Kind = 'Not covered'; Verdict = 'From settings.' }
        function New-Seen { param([int]$Issued = 0, [int]$Denied = 0, [string[]]$Resources = @()) [pscustomobject]@{ Issued = $Issued; Denied = $Denied; Last = '2026-10-06T20:00:00Z'; LastDenied = $null; Resources = $Resources } }
        function New-WhatIf { param([string[]]$Enforced = @(), [string[]]$ReportOnly = @()) [pscustomobject]@{ Enforced = $Enforced; ReportOnly = $ReportOnly } }
    }
    It 'reads the agent user, agent-assisted and named-user targets of a policy' {
        $all = New-Pol -Agents @{ includeAgentUsers = @('All'); excludeAgentUsers = @('u9') }
        $all.TargetsAgentUsers | Should -BeTrue; $all.AllAgentUsers | Should -BeTrue; $all.ExcludeAgentUsers | Should -Be @('u9'); $all.TargetsUsers | Should -BeFalse
        (New-Pol -Users @('AllAgentIdUsers')).AllAgentUsers | Should -BeTrue
        (New-Pol -Users @('AllAgentIdUsers')).TargetsUsers | Should -BeFalse
        (New-Pol -Agents $null).TargetsAgentUsers | Should -BeFalse
        $assisted = New-Pol -Users @('All') -Context @{ includeAgentContexts = @('allAgentAssistedFlows') } -SessionRisk @('High')
        $assisted.AgentAssisted | Should -BeTrue; $assisted.TargetsUsers | Should -BeTrue; $assisted.SessionRiskLevels | Should -Be @('high')
        (New-Pol -Users @('All', 'u1', 'GuestsOrExternalUsers')).NamedUsers | Should -Be @('u1')
    }
    It 'knows which agent user accounts a policy targets, and that naming one under Users does not count' {
        (Test-AgentUserCaTarget (New-Pol -Agents @{ includeAgentUsers = @('All') }) 'u1') | Should -Be 'Yes'
        (Test-AgentUserCaTarget (New-Pol -Agents @{ includeAgentUsers = @('U1') }) 'u1') | Should -Be 'Yes'
        (Test-AgentUserCaTarget (New-Pol -Agents @{ includeAgentUsers = @('All'); excludeAgentUsers = @('u1') }) 'u1') | Should -Be 'No'
        (Test-AgentUserCaTarget (New-Pol -Agents @{ agentFilter = @{ rule = 'r' } }) 'u1') | Should -Be 'Maybe'
        (Test-AgentUserCaTarget (New-Pol -Users @('u1')) 'u1') | Should -Be 'No'
        (Test-AgentUserCaTarget (New-Pol -Users @('All')) 'u1') | Should -Be 'No'
    }
    Context 'asking What If' {
        It 'asks once per identity, resource and risk, and sends the agent as the subject' {
            Mock Invoke-GraphBatch {
                $script:sent = $Requests
                @{ 'w0' = [pscustomobject]@{ Status = 200; Body = @{ value = @(
                       @{ displayName = 'On'; state = 'enabled'; policyApplies = $true; grantControls = @{ builtInControls = @('block') } },
                       @{ displayName = 'Watching'; state = 'enabledForReportingButNotEnforced'; policyApplies = $true; grantControls = @{ builtInControls = @('block') } },
                       @{ displayName = 'Mfa'; state = 'enabled'; policyApplies = $true; grantControls = @{ builtInControls = @('mfa') } },
                       @{ displayName = 'Elsewhere'; state = 'enabled'; policyApplies = $false; grantControls = @{ builtInControls = @('block') } }) } }
                   'w1' = [pscustomobject]@{ Status = 400; Body = $null } }
            }
            $r = Get-AgentCaWhatIf -Asks @([pscustomobject]@{ Identity = 'i1'; Resource = 'r1'; Risk = 'high' }, [pscustomobject]@{ Identity = 'i1'; Resource = 'r1'; Risk = 'high' }, [pscustomobject]@{ Identity = 'i2'; Resource = 'r1'; Risk = 'none' })
            $script:sent.Count | Should -Be 2
            $script:sent[0].url | Should -Be '/identity/conditionalAccess/evaluate'; $script:sent[0].method | Should -Be 'POST'
            $script:sent[0].body.signInIdentity.'@odata.type' | Should -Be '#microsoft.graph.agentSignIn'; $script:sent[0].body.signInIdentity.agentServicePrincipalId | Should -Be 'i1'
            $script:sent[0].body.signInConditions.agentIdRiskLevel | Should -Be 'high'; $script:sent[1].body.signInConditions.ContainsKey('agentIdRiskLevel') | Should -BeFalse
            $r['i1|r1|high'].Enforced | Should -Be @('On'); $r['i1|r1|high'].ReportOnly | Should -Be @('Watching')
            $r.ContainsKey('i2|r1|none') | Should -BeTrue; $r['i2|r1|none'] | Should -BeNullOrEmpty
        }
        It 'asks nothing when there is nothing to ask' {
            Mock Invoke-GraphBatch { throw 'not expected' }
            (Get-AgentCaWhatIf -Asks @()).Count | Should -Be 0
        }
    }
    It 'sets an agent apart for an enforced attribute rule, not for a report-only one' {
        $rule = @{ agentIdServicePrincipalFilter = @{ mode = 'include'; rule = 'r' } }
        $raw = { param($state) ConvertTo-AgentCaPolicy @{ id = 'x'; displayName = 'x'; state = $state; grantControls = @{ builtInControls = @('block') }; conditions = @{ clientApplications = $rule; users = @{ includeUsers = @('None') }; applications = @{ includeApplications = @('All') } } } }
        (Get-CaPolicyPlace -Policy (& $raw 'enabled') -Ids @('a')) | Should -Be 'Maybe'
        (Get-CaPolicyPlace -Policy (& $raw 'enabledForReportingButNotEnforced') -Ids @('a')) | Should -Be 'Rule'
        (Get-CaPolicyPlace -Policy (New-Pol -Include @('a')) -Ids @('a')) | Should -Be 'Yes'
    }
    It 'plans fewer What If questions without sharing an answer that could differ' {
        $agent = { param($i, $idle, $sig, $level = 'none') [pscustomobject]@{ Identity = $i; Idle = $idle; Signature = $sig; Resources = @('r1'); Level = $level } }
        $p = New-CaWhatIfPlan -Agents @((& $agent 'a' $true 'Yes,No'), (& $agent 'b' $true 'Yes,No'), (& $agent 'c' $true 'Yes,Yes'), (& $agent 'd' $false 'Yes,No'), (& $agent 'e' $true 'Maybe,No'), (& $agent 'f' $true 'Maybe,No'), (& $agent 'g' $false 'Yes,No' 'medium'))
        $p.SharedWith['b'] | Should -Be 'a'; $p.SharedWith.Count | Should -Be 1
        @($p.Asks | ForEach-Object { $_.Identity }) | Should -Be @('a', 'c', 'd', 'e', 'f', 'g', 'g')
        @($p.Asks | Where-Object Identity -eq 'g' | ForEach-Object { $_.Risk }) | Should -Be @('high', 'medium')
    }
    It 'tests the resources an agent really uses, always Microsoft Graph, never the exempt token exchange, and at most four' {
        $none = @(Get-CaTestResources $null); $none.Count | Should -Be 1; $none[0].Id | Should -Be $script:G
        $used = @(Get-CaTestResources (New-Seen -Resources @('8D2D3342-CF29-4959-9577-0E0EAFBD16BC|Bot Framework', 'fb60f99c-7a34-4190-8149-302f77469936|AAD Token Exchange Endpoint')))
        @($used | ForEach-Object { $_.Name }) | Should -Be @('Microsoft Graph', 'Bot Framework'); $used[1].Id | Should -Be '8d2d3342-cf29-4959-9577-0e0eafbd16bc'
        @(Get-CaTestResources (New-Seen -Resources @('a|A', 'b|B', 'c|C', 'd|D', 'e|E'))).Count | Should -Be 4
    }
    Context 'reading sign-ins' {
        It 'groups what agents did per flow and never puts anything but a GUID into a query' {
            Mock Invoke-HuntingQuery {
                $script:kql += @($Query)
                if ($Query -match 'EntraIdSpnSignInEvents') { return @(@{ App = 'a1'; Issued = 3; Denied = 2; Last = 'x'; LastDenied = 'y'; Resources = @('r|R') }) }
                if ($Query -match 'mv-expand') { return @(@{ Flow = 'Obo'; Key = 'a1'; Policy = 'Mfa'; Result = 'success'; Events = 4 }) }
                @(@{ Flow = 'Obo'; Key = 'a1'; Events = 4; Denied = 0; People = 2; Last = 'x'; LastDenied = $null; Resources = @() }, @{ Flow = 'AgentUser'; Key = 'u1'; Events = 7; Denied = 1; People = 1; Last = 'x'; LastDenied = 'y'; Resources = @() })
            }
            $script:kql = @()
            $good = '11111111-1111-1111-1111-111111111111'
            $s = Get-AgentCaSeen -AppIds @($good, 'evil") | take 1 //') -AgentUserIds @()
            $s.AppOnly['a1'].Denied | Should -Be 2; $s.Obo['a1'].People | Should -Be 2; $s.AgentUser['u1'].Events | Should -Be 7; $s.Policies['Obo|a1'][0].Policy | Should -Be 'Mfa'
            $script:kql.Count | Should -Be 3
            ($script:kql -join ' ') | Should -Not -BeLike '*evil*'; $script:kql[0] | Should -BeLike "*$good*"; $script:kql[0] | Should -BeLike '*fb60f99c-7a34-4190-8149-302f77469936*'
        }
        It 'reads nothing when there is no id to read' {
            Mock Invoke-HuntingQuery { throw 'not expected' }
            (Get-AgentCaSeen -AppIds @() -AgentUserIds @()).AppOnly.Count | Should -Be 0
        }
        It 'counts tokens issued after the risk record last changed' {
            Mock Invoke-HuntingQuery { $script:afterKql = $Query; @(@{ App = 'a1'; Issued = 5; Denied = 1; LastIssued = 'x' }) }
            $good = '11111111-1111-1111-1111-111111111111'
            $r = Get-AgentTokensAfterRisk -Flagged @([pscustomobject]@{ App = $good; Since = [datetime]::SpecifyKind([datetime]'2026-10-02 20:03:33', 'Utc') }, [pscustomobject]@{ App = 'nope'; Since = [datetime]'2026-10-02' })
            $r['a1'].Issued | Should -Be 5
            $script:afterKql | Should -BeLike "*`"$good`", datetime(2026-10-02T20:03:33Z)*"; $script:afterKql | Should -Not -BeLike '*nope*'
            (Get-AgentTokensAfterRisk -Flagged @()).Count | Should -Be 0
        }
        It 'names the policy behind each denial from the sign-in log, for chosen agents or for all of them' {
            Mock Get-GraphAll {
                $script:logUri = $Uri; $script:logPrefer = $Headers.Prefer
                @(@{ appId = 'A1'; appliedConditionalAccessPolicies = @(@{ displayName = 'Block'; result = 'failure' }, @{ displayName = 'Watch'; result = 'reportOnlyFailure' }, @{ displayName = 'Other'; result = 'notApplied' }) },
                  @{ appId = 'a1'; appliedConditionalAccessPolicies = @(@{ displayName = 'Block'; result = 'failure' }) }, @{ appId = 'a2'; appliedConditionalAccessPolicies = @() })
            }
            $good = '11111111-1111-1111-1111-111111111111'
            $l = Get-AgentSignInLog -AppIds @($good)
            $l.Rows | Should -Be 3; $l.ByApp['a1'].DeniedBy['Block'] | Should -Be 2; $l.ByApp['a1'].WouldBlock['Watch'] | Should -Be 1; $l.ByApp.ContainsKey('a2') | Should -BeFalse
            $script:logUri | Should -BeLike "*appId eq '$good'*"; $script:logPrefer | Should -Be 'include-unknown-enum-members'
            $null = Get-AgentSignInLog -AppIds @(1..16 | ForEach-Object { '11111111-1111-1111-1111-1111111111{0:d2}' -f $_ })
            $script:logUri | Should -BeLike "*agent/agentType eq 'agenticAppInstance'*"
            (Get-AgentSignInLog -AppIds @($good) -Max 3).Capped | Should -BeTrue
        }
        It 'reads who changed a policy and its state before and after, and keeps only Conditional Access entries' {
            $entry = @{ activityDateTime = '2026-10-05T13:57:46Z'; activityDisplayName = 'Update conditional access policy'; initiatedBy = @{ app = @{ displayName = 'Automation' }; user = $null }
                        targetResources = @(@{ displayName = 'Block'; modifiedProperties = @(@{ oldValue = '{"state":"enabled"}'; newValue = '{"state":"disabled"}' }, @{ oldValue = 'not json'; newValue = $null }) }) }
            $c = ConvertTo-CaPolicyChange $entry
            $c.Policy | Should -Be 'Block'; $c.By | Should -Be 'Automation'; $c.ByApp | Should -BeTrue; $c.Old | Should -Be 'enabled'; $c.New | Should -Be 'disabled'
            Mock Get-GraphAll { @(@{ activityDateTime = '2026-10-06T00:00:00Z'; activityDisplayName = 'Delete conditional access policy'; initiatedBy = @{ user = @{ userPrincipalName = 'a@b.c' } }; targetResources = @(@{ displayName = 'Later'; modifiedProperties = @() }) }, $entry, @{ activityDisplayName = 'Add named location' }) }
            $all = @(Get-CaPolicyChanges)
            @($all | ForEach-Object { $_.Policy }) | Should -Be @('Block', 'Later'); $all[1].By | Should -Be 'a@b.c'; $all[1].ByApp | Should -BeFalse
        }
    }
    Context 'an agent acting as itself' {
        BeforeAll {
            function Get-Flow { param($Seen, [hashtable]$Answers, $Log) Get-AppOnlyCaFlow -Coverage $script:Cov -Identity 'i1' -Seen $Seen -Answers $Answers -Log $Log }
        }
        It 'would block only when What If finds an enforced block on every resource it uses' {
            $seen = New-Seen -Issued 3 -Resources @('bot|Bot Framework')
            $f = Get-Flow $seen @{ "i1|$script:G|high" = (New-WhatIf @('Block')); 'i1|bot|high' = (New-WhatIf @('Block')) }
            $f.Grade | Should -Be 'Would block'; $f.Used | Should -BeTrue; $f.Text | Should -BeLike '*Microsoft Graph, Bot Framework*Block*3 token(s) issued*'
            $partly = Get-Flow $seen @{ "i1|$script:G|high" = (New-WhatIf @('Block')); 'i1|bot|high' = (New-WhatIf) }
            $partly.Grade | Should -Be 'Partly'; $partly.Text | Should -BeLike '*blocked for Microsoft Graph but not for Bot Framework*'
        }
        It 'says report-only or not covered when nothing enforced applies' {
            (Get-Flow (New-Seen) @{ "i1|$script:G|high" = (New-WhatIf @() @('Watch')) }).Grade | Should -Be 'Report-only'
            (Get-Flow (New-Seen) @{ "i1|$script:G|high" = (New-WhatIf) }).Grade | Should -Be 'Not covered'
            (Get-Flow (New-Seen) @{ "i1|$script:G|high" = (New-WhatIf) }).Used | Should -BeFalse
        }
        It 'trusts What If over the settings, but keeps the explanation of a policy that cannot work' {
            $settings = [pscustomobject]@{ Kind = 'Would block'; Verdict = 'x' }
            (Get-AppOnlyCaFlow -Coverage $settings -Identity 'i1' -Seen (New-Seen) -Answers @{ "i1|$script:G|high" = (New-WhatIf) }).Grade | Should -Be 'Not covered'
            $wrong = [pscustomobject]@{ Kind = 'Wrong resources'; Verdict = 'Only agents.' }
            (Get-AppOnlyCaFlow -Coverage $wrong -Identity 'i1' -Seen (New-Seen) -Answers @{ "i1|$script:G|high" = (New-WhatIf) }).Grade | Should -Be 'Wrong resources'
        }
        It 'falls back on the settings, and says so, when What If gives no answer' {
            $f = Get-Flow (New-Seen) @{}
            $f.Grade | Should -Be 'Not covered'; $f.Text | Should -BeLike '*gave no answer*'
        }
        It 'is proven only by a denial from a policy that is still enforced' {
            $what = @{ "i1|$script:G|high" = (New-WhatIf @('Block')) }
            (Get-Flow (New-Seen -Denied 2) $what ([pscustomobject]@{ ByApp = @{ i1 = [pscustomobject]@{ DeniedBy = @{ Block = 2 }; WouldBlock = @{} } } })).Grade | Should -Be 'Proven'
            (Get-Flow (New-Seen -Denied 2) $what ([pscustomobject]@{ ByApp = @{ i1 = [pscustomobject]@{ DeniedBy = @{ 'Since switched off' = 2 }; WouldBlock = @{} } } })).Grade | Should -Be 'Would block'
            (Get-Flow (New-Seen -Denied 2) $what).Grade | Should -Be 'Would block'
            (Get-Flow (New-Seen) @{ "i1|$script:G|high" = (New-WhatIf) } ([pscustomobject]@{ ByApp = @{ i1 = [pscustomobject]@{ DeniedBy = @{ Block = 2 }; WouldBlock = @{} } } })).Grade | Should -Be 'Not covered'
        }
        It 'reports what a report-only policy logged it would have blocked' {
            $f = Get-Flow (New-Seen) @{ "i1|$script:G|high" = (New-WhatIf @() @('Watch')) } ([pscustomobject]@{ ByApp = @{ i1 = [pscustomobject]@{ DeniedBy = @{}; WouldBlock = @{ Watch = 9 } } } })
            $f.Text | Should -BeLike '*logged they would have blocked it: Watch*'
        }
    }
    Context 'an agent with its own user account' {
        It 'has nothing to say without an account' {
            $f = Get-AgentUserCaFlow -UserIds @() -Policies @() -Seen @{} -SeenPolicies @{}
            $f.Used | Should -BeFalse; $f.Grade | Should -Be ''
        }
        It 'is not covered by policies on users or on its identity' {
            $pol = @((New-Pol -Name 'All users' -Users @('All') -Risk @()), (New-Pol -Name 'Named' -Users @('u1') -Risk @()), (New-Pol -Name 'Identities' -Include @('All')))
            $f = Get-AgentUserCaFlow -UserIds @('U1') -Policies $pol -Seen @{ u1 = [pscustomobject]@{ Events = 117; Denied = 0; Last = '2026-10-21T12:00:00Z' } } -SeenPolicies @{}
            $f.Grade | Should -Be 'Not covered'; $f.Used | Should -BeTrue; $f.Text | Should -BeLike '*even All users*117 sign-in(s)*'
        }
        It 'would block, partly block, report or prove, by what targets agent users' {
            $on = New-Pol -Name 'On' -Agents @{ includeAgentUsers = @('All') }
            (Get-AgentUserCaFlow -UserIds @('u1') -Policies @($on) -Seen @{} -SeenPolicies @{}).Grade | Should -Be 'Would block'
            (Get-AgentUserCaFlow -UserIds @('u1', 'u2') -Policies @((New-Pol -Name 'One' -Agents @{ includeAgentUsers = @('u1') })) -Seen @{} -SeenPolicies @{}).Grade | Should -Be 'Partly'
            (Get-AgentUserCaFlow -UserIds @('u1') -Policies @((New-Pol -Name 'R' -State 'enabledForReportingButNotEnforced' -Agents @{ includeAgentUsers = @('All') })) -Seen @{} -SeenPolicies @{}).Grade | Should -Be 'Report-only'
            (Get-AgentUserCaFlow -UserIds @('u1') -Policies @((New-Pol -Name 'Narrow' -Agents @{ includeAgentUsers = @('All') } -Resources @('AllAgentIdResources'))) -Seen @{} -SeenPolicies @{}).Grade | Should -Be 'Not covered'
            (Get-AgentUserCaFlow -UserIds @('u1') -Policies @($on) -Seen @{} -SeenPolicies @{ 'AgentUser|u1' = @([pscustomobject]@{ Policy = 'On'; Result = 'failure'; Events = 1 }) }).Grade | Should -Be 'Proven'
        }
    }
    Context 'an agent acting for a user' {
        BeforeAll {
            function Get-Obo { param([object[]]$Policies, [hashtable]$Obo = @{}, [hashtable]$Inbound = @{}, [hashtable]$Seen = @{}) Get-OboCaFlow -AgentApps @('A1', 'bp1') -Policies $Policies -Obo $Obo -Inbound $Inbound -SeenPolicies $Seen }
        }
        It 'never counts a policy on the agent identity, and says only user policies apply' {
            $pol = @((New-Pol -Name 'Identities' -Include @('All') -Risk @()), (New-Pol -Name 'Mfa' -Users @('All') -Grant @('mfa') -Risk @()))
            $f = Get-Obo $pol -Obo @{ a1 = [pscustomobject]@{ Events = 3; Denied = 0; People = 1; Last = '2026-10-16T13:00:00Z' } } -Seen @{ 'Obo|a1' = @([pscustomobject]@{ Policy = 'Mfa'; Result = 'success'; Events = 3 }) }
            $f.Grade | Should -Be 'User policies only'; $f.Used | Should -BeTrue; $f.Text | Should -BeLike '*(Mfa)*does not stop it*3 sign-in(s)*'
        }
        It 'is not covered when no enforced policy applies to users' {
            (Get-Obo @((New-Pol -Name 'Identities' -Include @('All')))).Grade | Should -Be 'Not covered'
        }
        It 'recognises a policy for agent-assisted flows, enforced or report-only' {
            $ctx = @{ includeAgentContexts = @('allAgentAssistedFlows') }
            $on = Get-Obo @((New-Pol -Name 'Assisted' -Users @('All') -Context $ctx -SessionRisk @('high') -Risk @()))
            $on.Grade | Should -Be 'Would block'; $on.Text | Should -BeLike '*Assisted*session risk*'
            (Get-Obo @((New-Pol -Name 'Assisted' -State 'enabledForReportingButNotEnforced' -Users @('All') -Context $ctx -Risk @()))).Grade | Should -Be 'Report-only'
        }
        It 'recognises a user policy that names the agent as the resource, and proves it by a real denial' {
            $named = New-Pol -Name 'Cannot reach it' -Users @('All') -Resources @('a1') -Risk @()
            (Get-Obo @($named)).Text | Should -BeLike '*blocked from reaching this agent by Cannot reach it*'
            (Get-Obo @((New-Pol -Name 'Other agent' -Users @('All') -Resources @('zz') -Risk @()), (New-Pol -Name 'Mfa' -Users @('All') -Grant @('mfa') -Risk @()))).Grade | Should -Be 'User policies only'
            (Get-Obo @($named) -Inbound @{ a1 = [pscustomobject]@{ Events = 2; Denied = 2; People = 1; Last = '2026-10-02T11:00:00Z' } } -Seen @{ 'Inbound|a1' = @([pscustomobject]@{ Policy = 'Cannot reach it'; Result = 'failure'; Events = 2 }) }).Grade | Should -Be 'Proven'
            (Get-Obo @($named) -Seen @{ 'Inbound|a1' = @([pscustomobject]@{ Policy = 'Deleted since'; Result = 'failure'; Events = 2 }) }).Grade | Should -Be 'Would block'
        }
    }
    It 'gives an agent the worst verdict of the flows it uses, or of acting as itself when it uses none' {
        $self = [pscustomobject]@{ Flow = 'As itself'; Used = $false; Grade = 'Would block'; Text = 'a' }
        $obo = [pscustomobject]@{ Flow = 'For a user'; Used = $true; Grade = 'User policies only'; Text = 'b' }
        $own = [pscustomobject]@{ Flow = 'Own user account'; Used = $true; Grade = 'Not covered'; Text = 'c' }
        (Get-AgentCaOverall @($self, $obo)).Grade | Should -Be 'User policies only'
        (Get-AgentCaOverall @($self, $obo, $own)).Grade | Should -Be 'Not covered'
        $idle = [pscustomobject]@{ Flow = 'For a user'; Used = $false; Grade = 'Not covered'; Text = 'd' }
        (Get-AgentCaOverall @($self, $idle)).Grade | Should -Be 'Would block'
        $quietAccount = [pscustomobject]@{ Flow = 'Own user account'; Used = $false; Grade = 'Not covered'; Text = 'e' }
        (Get-AgentCaOverall @($self, $quietAccount) -Fallback 'Own user account').Grade | Should -Be 'Not covered'
    }
    Context 'findings across the tenant' {
        BeforeAll {
            function Get-F { param([object[]]$Policies = @(), $Defaults = $false, [string[]]$Accounts = @(), [object[]]$Rows = @(), [object[]]$Changes = @(), [bool]$Audit = $true) @(Get-AgentCaFindings -Policies $Policies -SecurityDefaults $Defaults -AgentUserIds $Accounts -Rows $Rows -Changes $Changes -HasAuditLog $Audit) }
            function Find-F { param([object[]]$F, [string]$Like) @($F | Where-Object { $_.Finding -like $Like }) }
            $script:Good = New-Pol -Name 'Good' -Include @('All')
        }
        It 'says when security defaults switch Conditional Access off' {
            (Find-F (Get-F @($script:Good) $true) '*Security defaults are on*')[0].Level | Should -Be 'Problem'
            (Find-F (Get-F @($script:Good) $false) '*Security defaults*').Count | Should -Be 0
        }
        It 'says when nothing blocks agent identities on all resources, and which report-only policy is ready' {
            $f = Get-F @((New-Pol -Name 'Ready' -State 'enabledForReportingButNotEnforced' -Include @('All')), (New-Pol -Name 'Excluded scope' -Include @('All') -Resources @('AllAgentIdResources')))
            (Find-F $f '*No enforced policy blocks agent identities*ready to turn on: Ready*').Count | Should -Be 1
            (Find-F (Get-F @($script:Good)) '*No enforced policy blocks agent identities*').Count | Should -Be 0
        }
        It 'counts an identity listed twice in the catalog once' {
            $row = { param($a, $i) [pscustomobject]@{ Agent = $a; IdentityId = $i; Risk = 'high'; BlockedNow = $false; TokensAfterRisk = 3 } }
            $f = Get-F @($script:Good) -Rows @((& $row 'One' 'i1'), (& $row 'One again' 'i1'), (& $row 'Two' 'i2'))
            (Find-F $f '2 agent(s) at High risk are not blocked now*').Count | Should -Be 1
            (Find-F $f '2 flagged agent(s) received tokens*').Count | Should -Be 1
        }
        It 'names policies that can never do what they look like, and ignores a user-action policy with no resources' {
            $f = Get-F @($script:Good, (New-Pol -Name 'None set' -Include @('All') -Resources @('None')), (New-Pol -Name 'Agents only' -Include @('All') -Resources @('AllAgentIdResources')), (New-Pol -Name 'Register info' -Users @('All') -Resources @() -Risk @()))
            (Find-F $f '*never applies: None set.*').Count | Should -Be 1
            (Find-F $f '*All agent resources*Agents only*').Count | Should -Be 1
        }
        It 'finds a policy that names an agent user account under Users, and agent users nothing targets' {
            $f = Get-F @($script:Good, (New-Pol -Name 'Misnamed' -Users @('U1') -Risk @())) -Accounts @('u1')
            (Find-F $f '*under Users*Misnamed*').Count | Should -Be 1
            (Find-F $f '1 agent user account(s) exist*').Count | Should -Be 1
            (Find-F (Get-F @($script:Good, (New-Pol -Name 'Agent users' -Agents @{ includeAgentUsers = @('All') })) -Accounts @('u1')) '*agent user account(s) exist*').Count | Should -Be 0
        }
        It 'says when no policy covers agent-assisted flows' {
            (Find-F (Get-F @($script:Good)) '*agent-assisted*').Count | Should -Be 1
            (Find-F (Get-F @($script:Good, (New-Pol -Users @('All') -Context @{ includeAgentContexts = @('allAgentAssistedFlows') } -Risk @()))) '*agent-assisted*').Count | Should -Be 0
        }
        It 'warns when policies keep changing, and asks for the logs when it cannot tell' {
            $ch = @([pscustomobject]@{ Old = 'enabled'; New = 'disabled'; ByApp = $true; By = 'Bot' }, [pscustomobject]@{ Old = 'disabled'; New = 'enabled'; ByApp = $false; By = 'a@b.c' })
            (Find-F (Get-F @($script:Good) -Changes $ch) '*changed 2 time(s)*1 of them by applications (Bot), and 1 change(s) took a policy out of enforcement*').Count | Should -Be 1
            (Find-F (Get-F @($script:Good) -Audit $false) '*Add the AuditLog.Read.All permission*').Count | Should -Be 1
            (Find-F (Get-F @($script:Good)) '*Add the AuditLog.Read.All permission*').Count | Should -Be 0
        }
        It 'lists problems first' {
            $f = Get-F @() $true
            $f[0].Level | Should -Be 'Problem'; $f[-1].Level | Should -Be 'Note'
        }
    }
    Context 'the whole report' {
        BeforeAll {
            $script:Pk = @([pscustomobject]@{ id = 'T_1'; displayName = 'Alpha'; agentIdentityId = 'I1' })
            function Set-ReportMocks {
                Mock Get-AgentCaPolicies { @((New-Pol -Name 'Block' -Include @('All') -Risk @('medium', 'high'))) }
                Mock Get-AgentIdentityIds { @{ 'I1' = [pscustomobject]@{ Identity = 'I1'; AppId = 'A1'; Blueprint = 'BP1'; Principal = 'P1' } } }
                Mock Get-AgentRiskStates { @{ 'I1' = [pscustomobject]@{ Level = 'medium'; State = 'atRisk'; Detail = ''; Modified = $null } } }
                Mock Invoke-Graph { @{ isEnabled = $false } }
                Mock Get-AgentUserIdsByIdentity { @{ 'i1' = @('u1') } }
                Mock Get-AgentTokensAfterRisk { @{} }
                Mock Test-GraphScope { $false }
                Mock Get-AgentSignInLog { throw 'not expected' }
                Mock Get-CaPolicyChanges { throw 'not expected' }
            }
        }
        It 'decides blocked now from What If at the real risk level, on every resource' {
            Set-ReportMocks
            Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{ a1 = (New-Seen -Issued 1 -Resources @('bot|Bot')) }; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
            Mock Get-AgentCaWhatIf {
                $script:asks = $Asks
                @{ "i1|$script:G|high" = (New-WhatIf @('Block')); 'i1|bot|high' = (New-WhatIf @('Block')); "i1|$script:G|medium" = (New-WhatIf @('Block')); 'i1|bot|medium' = (New-WhatIf) }
            }
            $r = Get-AgentCaReport -Packages $script:Pk
            @($script:asks).Count | Should -Be 4
            $r.Rows[0].BlockedNow | Should -BeFalse; $r.Rows[0].BlockedNowText | Should -Be 'No'; $r.Rows[0].Overall | Should -Be 'Would block'; $r.Rows[0].FlowsUsed | Should -Be 'As itself'
            $r.Rows[0].OwnAccount | Should -Be 'Not covered'
            $r.HasAuditLog | Should -BeFalse
            Should -Invoke Get-AgentCaSeen -ParameterFilter { $AppIds -contains 'a1' -and $AppIds -contains 'BP1' -and $AgentUserIds -contains 'u1' }
        }
        It 'keeps going and names what it could not read' {
            Set-ReportMocks
            Mock Get-AgentCaSeen { throw 'no hunting' }
            Mock Get-AgentCaWhatIf { throw 'no what if' }
            $r = Get-AgentCaReport -Packages $script:Pk
            $r.Rows.Count | Should -Be 1; $r.Rows[0].Overall | Should -Be 'Would block'; $r.Rows[0].AsItself | Should -Be 'Would block'
            $r.Rows[0].Flows[0].Text | Should -BeLike '*gave no answer*'
            ($r.Gaps -join ' ') | Should -BeLike '*Agent sign-ins: no hunting*What If: no what if*'
        }
        It 'reads the sign-in and audit logs only when the permission is there' {
            Set-ReportMocks
            Mock Test-GraphScope { $Scope -eq 'AuditLog.Read.All' }
            Mock Get-AgentSignInLog { [pscustomobject]@{ Rows = 1; Capped = $true; ByApp = @{ a1 = [pscustomobject]@{ DeniedBy = @{ Block = 1 }; WouldBlock = @{} } } } }
            Mock Get-CaPolicyChanges { @([pscustomobject]@{ Old = 'enabled'; New = 'disabled'; ByApp = $false; By = 'x' }) }
            Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{ a1 = (New-Seen -Denied 1) }; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
            Mock Get-AgentCaWhatIf { @{ "i1|$script:G|high" = (New-WhatIf @('Block')); "i1|$script:G|medium" = (New-WhatIf @('Block')) } }
            $r = Get-AgentCaReport -Packages $script:Pk
            $r.HasAuditLog | Should -BeTrue; $r.Rows[0].AsItself | Should -Be 'Proven'; $r.Rows[0].BlockedNow | Should -BeTrue
            @($r.Changes).Count | Should -Be 1
            ($r.Gaps -join ' ') | Should -BeLike '*only the most recent rows*'
            Should -Invoke Get-AgentSignInLog -ParameterFilter { @($AppIds) -contains 'a1' }
        }
        It 'skips the slow sign-in log when no agent signed in as itself' {
            Set-ReportMocks
            Mock Test-GraphScope { $Scope -eq 'AuditLog.Read.All' }
            Mock Get-CaPolicyChanges { @() }
            Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
            Mock Get-AgentCaWhatIf { @{ "i1|$script:G|high" = (New-WhatIf @('Block')); "i1|$script:G|medium" = (New-WhatIf @('Block')) } }
            $r = Get-AgentCaReport -Packages $script:Pk
            Should -Invoke Get-AgentSignInLog -Times 0 -Exactly
            $r.Rows[0].AsItself | Should -Be 'Would block'
        }
        It 'lets idle agents that every policy treats alike share a What If answer, and gives every other agent its own' {
            Set-ReportMocks
            Mock Get-AgentRiskStates { @{ 'I1' = [pscustomobject]@{ Level = 'none'; State = 'none'; Detail = ''; Modified = $null }; 'I2' = [pscustomobject]@{ Level = 'none'; State = 'none'; Detail = ''; Modified = $null }; 'I3' = [pscustomobject]@{ Level = 'none'; State = 'none'; Detail = ''; Modified = $null } } }
            Mock Get-AgentIdentityIds { @{ 'I1' = [pscustomobject]@{ Identity = 'I1'; AppId = 'A1'; Blueprint = ''; Principal = '' }; 'I2' = [pscustomobject]@{ Identity = 'I2'; AppId = 'A2'; Blueprint = ''; Principal = '' }; 'I3' = [pscustomobject]@{ Identity = 'I3'; AppId = 'A3'; Blueprint = ''; Principal = '' } } }
            Mock Get-AgentCaPolicies { @((New-Pol -Name 'Block' -Include @('All')), (New-Pol -Name 'Named' -Include @('i3') -State 'enabledForReportingButNotEnforced')) }
            Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
            Mock Get-AgentCaWhatIf {
                $script:asked = @($Asks | ForEach-Object { $_.Identity })
                @{ "i1|$script:G|high" = (New-WhatIf @('Block')); "i3|$script:G|high" = (New-WhatIf @('Block') @('Named')) }
            }
            $pk = @('I1', 'I2', 'I3' | ForEach-Object { [pscustomobject]@{ id = "T_$_"; displayName = $_; agentIdentityId = $_ } })
            $r = Get-AgentCaReport -Packages $pk
            $script:asked | Should -Be @('i1', 'i3')
            @($r.Rows | ForEach-Object { $_.AsItself }) | Should -Be @('Would block', 'Would block', 'Would block')
            ($r.Rows | Where-Object Agent -eq 'I2').Flows[0].Text | Should -Not -BeLike '*gave no answer*'
        }
        It 'gives agents with their own user account a row when every agent is checked, and marks ways not seen' {
            Set-ReportMocks
            Mock Get-AgentUserIdsByIdentity { @{ 'i1' = @('u1'); 'i9' = @('u9') } }
            Mock Get-AgentIdentityIds { $script:idsAsked = $IdentityIds; @{ 'I1' = [pscustomobject]@{ Identity = 'I1'; AppId = 'A1'; Blueprint = 'BP1'; Principal = 'P1'; Name = 'Alpha' }; 'i9' = [pscustomobject]@{ Identity = 'i9'; AppId = 'A9'; Blueprint = 'BP9'; Principal = ''; Name = 'Teammate' } } }
            Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
            Mock Get-AgentCaWhatIf { @{} }
            $r = Get-AgentCaReport -Packages $script:Pk -WithUnlistedAgentUsers
            @($r.Rows).Count | Should -Be 2
            $mate = $r.Rows | Where-Object Agent -eq 'Teammate'
            $mate.AgentType | Should -Be 'Own user account'; $mate.Id | Should -Be ''
            $mate.OwnAccountCell | Should -Be 'Not covered, not seen'; $mate.Overall | Should -Be 'Not covered'
            $script:idsAsked | Should -Contain 'i9'
            ($r.Rows | Where-Object Agent -eq 'Alpha').AgentType | Should -Be 'Custom'
            @((Get-AgentCaReport -Packages $script:Pk).Rows).Count | Should -Be 1
        }
        It 'holds a Copilot Studio agent''s block to Teams' {
            Set-ReportMocks
            Mock Get-AgentRiskStates { @{ 'I1' = [pscustomobject]@{ Level = 'high'; State = 'confirmedCompromised'; Detail = ''; Modified = $null } } }
            Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
            Mock Get-AgentCaWhatIf { @{ "i1|$script:G|high" = (New-WhatIf @('Block')) } }
            $r = Get-AgentCaReport -Packages @([pscustomobject]@{ id = 'T_1'; displayName = 'Alpha'; agentIdentityId = 'I1'; platform = 'Copilot Studio' })
            $r.Rows[0].AgentType | Should -Be 'Copilot Studio'
            $r.Rows[0].AsItself | Should -Be 'Partly'; $r.Rows[0].AsItselfCell | Should -Be 'Partly, not seen'
            $r.Rows[0].BlockedNowText | Should -Be 'Yes, in Teams only'; $r.Rows[0].Overall | Should -Be 'Partly'
            (Get-AgentCaDetailRows $r.Rows[0] | Where-Object Item -eq 'Type').Info | Should -BeLike 'Copilot Studio.*only when it runs in Teams*'
        }
        It 'counts the catalog entries without an agent identity by kind' {
            Set-ReportMocks
            Mock Get-AgentCaSeen { [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
            Mock Get-AgentCaWhatIf { @{} }
            $pk = @($script:Pk) + @([pscustomobject]@{ id = 'T_2'; displayName = 'Helper'; platform = 'Microsoft 365 Copilot Agent Builder' }, [pscustomobject]@{ id = 'T_3'; displayName = 'Mate'; elementTypes = @('AgenticUserTemplates') })
            $r = Get-AgentCaReport -Packages $pk
            $r.NoIdentityKinds['Declarative'] | Should -Be 1; $r.NoIdentityKinds['Agent user template'] | Should -Be 1
            @($r.Findings | Where-Object { $_.Finding -like 'Catalog entries without an agent identity*1 declarative*1 agent user templates*' }).Count | Should -Be 1
        }
    }
    Context 'the kind of agent' {
        It 'reads the kind from the catalog entry' {
            Get-AgentKind ([pscustomobject]@{ platform = 'Copilot Studio'; agentIdentityId = 'i' }) | Should -Be 'Copilot Studio'
            Get-AgentKind ([pscustomobject]@{ platform = 'Foundry'; agentIdentityId = 'i' }) | Should -Be 'Foundry'
            Get-AgentKind ([pscustomobject]@{ platform = 'Not Available'; agentIdentityId = 'i' }) | Should -Be 'Custom'
            Get-AgentKind ([pscustomobject]@{ platform = 'Not Available'; elementTypes = @('AgenticUserTemplates', 'Bots') }) | Should -Be 'Agent user template'
            Get-AgentKind ([pscustomobject]@{ platform = 'Microsoft 365 Copilot Agent Builder' }) | Should -Be 'Declarative'
            Get-AgentKind ([pscustomobject]@{ platform = 'Not Available'; elementTypes = @('DeclarativeCopilots') }) | Should -Be 'Declarative'
            Get-AgentKind ([pscustomobject]@{ platform = 'Not Available'; elementTypes = @('Bots', 'ComposeExtensions') }) | Should -Be 'Other'
        }
        It 'holds a Copilot Studio block to Teams, and leaves other kinds as they are' {
            $flow = [pscustomobject]@{ Flow = 'As itself'; Used = $true; Grade = 'Would block'; Text = 'What If: blocked.' }
            $cs = Limit-AsItselfByKind -Flow $flow -Kind 'Copilot Studio'
            $cs.Grade | Should -Be 'Partly'; $cs.Text | Should -BeLike 'Teams only:*What If: blocked.'; $cs.Used | Should -BeTrue
            (Limit-AsItselfByKind -Flow ([pscustomobject]@{ Flow = 'As itself'; Used = $false; Grade = 'Report-only'; Text = 'x' }) -Kind 'Copilot Studio').Grade | Should -Be 'Report-only'
            (Limit-AsItselfByKind -Flow $flow -Kind 'Foundry').Grade | Should -Be 'Would block'
            (Limit-AsItselfByKind -Flow $flow -Kind 'Custom').Text | Should -Be 'What If: blocked.'
        }
        It 'counts an agent listed twice in the catalog once' {
            $row = { param($a, $i, $o) [pscustomobject]@{ Agent = $a; IdentityId = $i; Overall = $o } }
            $rows = @((& $row 'One' 'i1' 'Partly'), (& $row 'One again' 'I1' 'Partly'), (& $row 'Two' 'i2' 'Would block'))
            @(Get-CaDistinctRows $rows).Count | Should -Be 2
            Format-CaAgentCount $rows | Should -Be '2 agent(s) in 3 catalog entries'
            Format-CaAgentCount @($rows[0], $rows[2]) | Should -Be '2 agent(s)'
            Format-CaVerdictCounts $rows | Should -Be '1 partly, 1 would block'
        }
        It 'says a user-risk policy is what responds when an agent acts for a person, and promises nothing untested' {
            $risk = { param($name, $users) ConvertTo-AgentCaPolicy @{ id = $name; displayName = $name; state = 'enabled'; grantControls = @{ builtInControls = @('mfa') }
                        conditions = @{ users = @{ includeUsers = $users }; userRiskLevels = @('high'); applications = @{ includeApplications = @('All') } } } }
            $mfa = New-Pol -Name 'Mfa' -Users @('All') -Grant @('mfa') -Risk @()
            $all = Get-OboCaFlow -AgentApps @('a1') -Policies @($mfa, (& $risk 'Risky users' @('All'))) -Obo @{} -Inbound @{} -SeenPolicies @{}
            $all.Grade | Should -Be 'User policies only'
            $all.Text | Should -BeLike '*against the person, and a user-risk policy responds: Risky users.*'
            $all.Text | Should -BeLike '*should stop it too, but that has not been tested*'
            (Get-OboCaFlow -AgentApps @('a1') -Policies @($mfa, (& $risk 'Partners' @('u7'))) -Obo @{} -Inbound @{} -SeenPolicies @{}).Text | Should -BeLike '*covers only some users: Partners.*'
            (Get-OboCaFlow -AgentApps @('a1') -Policies @($mfa) -Obo @{} -Inbound @{} -SeenPolicies @{}).Text | Should -BeLike '*no user-risk policy is enforced*'
        }
        It 'finds what the kind of agent and user risk leave open' {
            $good = New-Pol -Name 'Good' -Include @('All')
            $rows = @([pscustomobject]@{ Agent = 'S1'; IdentityId = 's1'; AgentType = 'Copilot Studio' }, [pscustomobject]@{ Agent = 'S1 again'; IdentityId = 's1'; AgentType = 'Copilot Studio' }, [pscustomobject]@{ Agent = 'F1'; IdentityId = 'f1'; AgentType = 'Foundry' })
            $f = @(Get-AgentCaFindings -Policies @($good) -SecurityDefaults $false -AgentUserIds @() -Rows $rows -Changes @() -HasAuditLog $true -NoIdentityKinds @{ Declarative = 12; 'Agent user template' = 3 })
            @($f | Where-Object { $_.Finding -like 'No enforced user-risk policy covers all users.*' }).Count | Should -Be 1
            @($f | Where-Object { $_.Finding -like '1 Copilot Studio agent(s): *only when they run in Teams*' }).Count | Should -Be 1
            @($f | Where-Object { $_.Finding -like '1 Foundry agent(s): *API key*' }).Count | Should -Be 1
            @($f | Where-Object { $_.Finding -like 'Catalog entries without an agent identity*12 declarative*; 3 agent user templates*' }).Count | Should -Be 1
            $narrow = ConvertTo-AgentCaPolicy @{ id = 'n'; displayName = 'Partners'; state = 'enabled'; grantControls = @{ builtInControls = @('block') }; conditions = @{ users = @{ includeUsers = @('u7') }; userRiskLevels = @('high'); applications = @{ includeApplications = @('All') } } }
            @(Get-AgentCaFindings -Policies @($good, $narrow) -SecurityDefaults $false -AgentUserIds @() -Rows @() -Changes @() -HasAuditLog $true | Where-Object { $_.Finding -like '*(only some users: Partners)*' }).Count | Should -Be 1
            $risky = ConvertTo-AgentCaPolicy @{ id = 'r'; displayName = 'Risky users'; state = 'enabled'; grantControls = @{ builtInControls = @('block') }; conditions = @{ users = @{ includeUsers = @('All') }; userRiskLevels = @('high'); applications = @{ includeApplications = @('All') } } }
            @(Get-AgentCaFindings -Policies @($good, $risky) -SecurityDefaults $false -AgentUserIds @() -Rows @() -Changes @() -HasAuditLog $true | Where-Object { $_.Finding -like '*user-risk*' }).Count | Should -Be 0
        }
    }
    It 'sorts the worst verdict first, then the highest risk, then agents seen signing in' {
        $row = { param($a, $o, $r, $u = 'None seen') [pscustomobject]@{ Agent = $a; Overall = $o; Risk = $r; FlowsUsed = $u } }
        @(Get-CaRowsWorstFirst @((& $row 'Quiet' 'Report-only' 'none'), (& $row 'Busy' 'Report-only' 'none' 'As itself'), (& $row 'Risky' 'Report-only' 'high'), (& $row 'Bad' 'Not covered' 'none'), (& $row 'Fine' 'Proven' 'high')) | ForEach-Object { $_.Agent }) | Should -Be @('Bad', 'Risky', 'Busy', 'Quiet', 'Fine')
    }
    It 'counts verdicts worst first' {
        Format-CaVerdictCounts @([pscustomobject]@{ Overall = 'Proven' }, [pscustomobject]@{ Overall = 'Not covered' }, [pscustomobject]@{ Overall = 'Not covered' }) | Should -Be '2 not covered, 1 proven'
    }
    It 'follows pages up to a limit and passes headers on' {
        Mock Invoke-Graph { @{ value = @(1, 2); '@odata.nextLink' = 'https://next' } }
        @(Get-GraphAll -Uri 'https://first' -Max 3).Count | Should -Be 4
        Should -Invoke Invoke-Graph -Times 2 -Exactly
        Mock Invoke-Graph { $script:hdr = $Headers; @{ value = @(1) } }
        @(Get-GraphAll -Uri 'https://first' -Headers @{ Prefer = 'x' }).Count | Should -Be 1
        $script:hdr.Prefer | Should -Be 'x'
    }
}

Describe 'Agent users' {
    BeforeAll {
        function New-LicenseDetail {
            param([string]$Part, [string]$Plan = 'AGENT_365', [string]$Status = 'Success')
            [pscustomobject]@{ skuPartNumber = $Part; servicePlans = @([pscustomobject]@{ servicePlanName = $Plan; provisioningStatus = $Status }) }
        }
        function New-AuRow {
            param([string]$Agent = 'Alpha', [string]$AgentId = 'T_A', [string]$User = 'Ann', [string]$UserId = 'u1', [string]$Upn = 'ann@contoso.com', [string]$Kind = 'User',
                  [int]$N7 = 0, [int]$N14 = 0, [int]$N30 = 0, $Has = $true)
            [pscustomobject]@{ Agent = $Agent; AgentId = $AgentId; User = $User; Upn = $Upn; UserId = $UserId; Kind = $Kind; Interactions = $N30; N7 = $N7; N14 = $N14; N30 = $N30
                               Last = [datetime]'2026-10-06 10:00'; Licensed = $(if ($Has -eq $true) { 'Yes' } elseif ($Has -eq $false) { 'No' } else { 'n/a' }); HasLicense = $Has
                               License = $(if ($Has) { 'Agent 365' } else { 'None' }); LicenseDetail = '' }
        }
    }
    It 'recognises a standalone Agent 365 license, in either SKU' {
        $a = Get-AgentLicenseState @(New-LicenseDetail 'AGENT_365')
        $a.Has | Should -BeTrue; $a.Label | Should -Be 'Agent 365'; $a.Detail | Should -Be 'AGENT_365'
        $t = Get-AgentLicenseState @(New-LicenseDetail 'MICROSOFT_AGENT_365_TIER_3')
        $t.Has | Should -BeTrue; $t.Label | Should -Be 'Agent 365'
    }
    It 'recognises E7 by its name, and a bundle by the Agent 365 plan it holds' {
        $e7 = Get-AgentLicenseState @(New-LicenseDetail 'Microsoft_365_E7' -Plan 'EXCHANGE_S_ENTERPRISE')
        $e7.Has | Should -BeTrue; $e7.Label | Should -Be 'E7'
        (Get-AgentLicenseState @(New-LicenseDetail 'M365_E7')).Label | Should -Be 'E7'
        $b = Get-AgentLicenseState @(New-LicenseDetail 'SOME_SUITE')
        $b.Has | Should -BeTrue; $b.Label | Should -Be 'Agent 365 (in SOME_SUITE)'
    }
    It 'does not take E5 or an unrelated license for either' {
        $n = Get-AgentLicenseState @((New-LicenseDetail 'Microsoft_365_E5_(no_Teams)' -Plan 'EXCHANGE_S_ENTERPRISE'), (New-LicenseDetail 'FLOW_FREE' -Plan 'FLOW_FREE'))
        $n.Has | Should -BeFalse; $n.Label | Should -Be 'None'
        (Get-AgentLicenseState @()).Label | Should -Be 'None'
        (Get-AgentLicenseState $null).Has | Should -BeFalse
    }
    It 'joins several licenses and does not count one whose Agent 365 plan is turned off' {
        $both = Get-AgentLicenseState @((New-LicenseDetail 'Microsoft_365_E7' -Plan 'X'), (New-LicenseDetail 'AGENT_365'))
        $both.Label | Should -Be 'E7 + Agent 365'; $both.Detail | Should -Be 'Microsoft_365_E7, AGENT_365'
        $off = Get-AgentLicenseState @(New-LicenseDetail 'AGENT_365' -Status 'Disabled')
        $off.Has | Should -BeFalse; $off.Label | Should -Be 'Agent 365 plan turned off'; $off.Detail | Should -Be 'AGENT_365'
        (Get-AgentLicenseState @((New-LicenseDetail 'AGENT_365' -Status 'Disabled'), (New-LicenseDetail 'MICROSOFT_AGENT_365_TIER_3'))).Has | Should -BeTrue
    }
    It 'reads each account once, with its name, type and license, and copes with ids that are not users' {
        Mock Invoke-GraphBatch {
            $script:sent = @($Requests)
            @{
                'u:a' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ displayName = 'Ann'; userPrincipalName = 'ann@contoso.com'; userType = 'Member' } }
                'l:a' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ value = @(New-LicenseDetail 'AGENT_365') } }
                'u:b' = [pscustomobject]@{ Status = 404; Body = $null }
                'l:b' = [pscustomobject]@{ Status = 404; Body = $null }
                'u:c' = [pscustomobject]@{ Status = 200; Body = [pscustomobject]@{ displayName = 'Gus'; userPrincipalName = 'gus_x#EXT#@contoso.com'; userType = 'Guest' } }
                'l:c' = [pscustomobject]@{ Status = 403; Body = $null }
            }
        }
        $acc = Get-AgentUserAccounts -UserIds @('a', 'b', 'c', 'a', '')
        @($script:sent).Count | Should -Be 6
        @($script:sent | ForEach-Object { $_.id } | Get-Distinct).Count | Should -Be 6
        $acc['a'].Found | Should -BeTrue; $acc['a'].Name | Should -Be 'Ann'; $acc['a'].Kind | Should -Be 'User'; $acc['a'].Has | Should -BeTrue; $acc['a'].License | Should -Be 'Agent 365'
        $acc['b'].Found | Should -BeFalse; $acc['b'].Kind | Should -Be 'Not a directory user'; $acc['b'].Has | Should -BeNullOrEmpty; $acc['b'].License | Should -Be 'Not applicable'
        $acc['c'].Kind | Should -Be 'Guest'; $acc['c'].Has | Should -BeNullOrEmpty; $acc['c'].License | Should -BeLike 'Unknown*'
    }
    It 'asks Defender for user-attributed agent events and returns counts for 7, 14 and 30 days' {
        $script:AgentUserKql | Should -BeLike '*"InvokeAgent", "CopilotInteraction", "ConnectedAIAppInteraction"*'
        $script:AgentUserKql | Should -BeLike '*isnotempty(AccountObjectId)*'
        $script:AgentUserKql | Should -BeLike '*N7 = countif(Timestamp > ago(7d))*N14 = countif(Timestamp > ago(14d))*N30 = count()*'
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ CatalogId = 'T_ABC'; AccountObjectId = 'u1'; AccountName = 'Ann'; N7 = 2; N14 = 3; N30 = 5; Last = '2026-10-06T10:27:38.1234567Z' }) }
        $r = @(Get-AgentUserInteractions)
        $r.Count | Should -Be 1
        $r[0].CatalogId | Should -Be 't_abc'; $r[0].UserId | Should -Be 'u1'; $r[0].N7 | Should -Be 2; $r[0].N14 | Should -Be 3; $r[0].N30 | Should -Be 5
        $r[0].Last | Should -BeOfType ([datetime])
    }
    It 'names agents from the catalog, keeps unknown agents by id and limits to chosen agents' {
        Mock Get-AgentUserInteractions {
            @([pscustomobject]@{ CatalogId = 't_a'; UserId = 'u1'; Name = 'Ann (event)'; N7 = 1; N14 = 2; N30 = 3; Last = [datetime]'2026-10-06' },
              [pscustomobject]@{ CatalogId = 't_b'; UserId = 'u2'; Name = 'Agent Bot'; N7 = 0; N14 = 0; N30 = 4; Last = [datetime]'2026-10-01' },
              [pscustomobject]@{ CatalogId = 't_gone'; UserId = 'u1'; Name = 'Ann (event)'; N7 = 0; N14 = 1; N30 = 1; Last = [datetime]'2026-09-30' })
        }
        Mock Get-AgentUserAccounts {
            @{ 'u1' = [pscustomobject]@{ Found = $true; Name = 'Ann'; Upn = 'ann@contoso.com'; Kind = 'User'; Has = $true; License = 'Agent 365'; Detail = 'AGENT_365' }
               'u2' = [pscustomobject]@{ Found = $false; Name = ''; Upn = ''; Kind = 'Not a directory user'; Has = $null; License = 'Not applicable'; Detail = '' } }
        }
        $pk = @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta'))
        $all = Get-AgentUsersReport -Packages $pk
        $all.Rows.Count | Should -Be 3
        $a = $all.Rows | Where-Object AgentId -eq 'T_A'
        $a.Agent | Should -Be 'Alpha'; $a.User | Should -Be 'Ann'; $a.Upn | Should -Be 'ann@contoso.com'; $a.Licensed | Should -Be 'Yes'; $a.N7 | Should -Be 1; $a.N30 | Should -Be 3
        $b = $all.Rows | Where-Object AgentId -eq 'T_B'
        $b.User | Should -Be 'Agent Bot'; $b.Licensed | Should -Be 'n/a'; $b.Kind | Should -Be 'Not a directory user'
        ($all.Rows | Where-Object AgentId -eq 't_gone').Agent | Should -Be 't_gone'
        $some = Get-AgentUsersReport -Packages $pk -OnlyIds @('T_A')
        @($some.Rows).Count | Should -Be 1; $some.Rows[0].Agent | Should -Be 'Alpha'
    }
    It 'selects the rows of one period, only the unlicensed, or those matching a text' {
        $rows = @(
            (New-AuRow -Agent 'Alpha' -AgentId 'T_A' -User 'Ann' -UserId 'u1' -N7 2 -N14 3 -N30 5),
            (New-AuRow -Agent 'Alpha' -AgentId 'T_A' -User 'Bob' -UserId 'u2' -Upn 'bob@contoso.com' -N7 0 -N14 1 -N30 9 -Has $false),
            (New-AuRow -Agent 'Beta' -AgentId 'T_B' -User 'Cy' -UserId 'u3' -Upn 'cy@contoso.com' -N7 0 -N14 0 -N30 2 -Has $null -Kind 'Not a directory user'))
        $d7 = @(Select-AgentUserRows -Rows $rows -Days 7)
        $d7.Count | Should -Be 1; $d7[0].User | Should -Be 'Ann'; $d7[0].Interactions | Should -Be 2
        $d14 = @(Select-AgentUserRows -Rows $rows -Days 14)
        $d14.Count | Should -Be 2; ($d14 | Where-Object User -eq 'Bob').Interactions | Should -Be 1
        $d30 = @(Select-AgentUserRows -Rows $rows -Days 30)
        $d30.Count | Should -Be 3
        ($d30 | ForEach-Object { $_.User }) | Should -Be @('Bob', 'Ann', 'Cy')   # by agent, then the most interactions first
        @(Select-AgentUserRows -Rows $rows -Days 30 -UnlicensedOnly).User | Should -Be @('Bob')
        @(Select-AgentUserRows -Rows $rows -Days 30 -Text 'BOB').Count | Should -Be 1
        @(Select-AgentUserRows -Rows $rows -Days 30 -Text 'beta').User | Should -Be @('Cy')
        @(Select-AgentUserRows -Rows $rows -Days 30 -Text '[(*').Count | Should -Be 0
        $rows[0].Interactions | Should -Be 5   # the report's own rows are left as they were
    }
    It 'counts users, agents, interactions and the users without a license, apart from accounts that are not users' {
        $rows = @(
            (New-AuRow -Agent 'Alpha' -AgentId 'T_A' -User 'Ann' -UserId 'u1' -N30 5),
            (New-AuRow -Agent 'Beta' -AgentId 'T_B' -User 'Ann' -UserId 'u1' -N30 3),
            (New-AuRow -Agent 'Alpha' -AgentId 'T_A' -User 'Bob' -UserId 'u2' -Upn 'bob@contoso.com' -N30 9 -Has $false),
            (New-AuRow -Agent 'Alpha' -AgentId 'T_A' -User 'Bot' -UserId 'u3' -Upn '' -N30 2 -Has $null -Kind 'Not a directory user'))
        $s = Get-AgentUserSummary $rows
        $s.Users | Should -Be 2; $s.Agents | Should -Be 2; $s.Interactions | Should -Be 19; $s.OtherAccounts | Should -Be 1; $s.Unlicensed | Should -Be 1
        $s.UnlicensedNames | Should -Be @('bob@contoso.com')
        $by = @(Get-AgentUserByAgent $rows)
        $by.Count | Should -Be 2
        $by[0].Agent | Should -Be 'Alpha'; $by[0].Users | Should -Be 3; $by[0].Interactions | Should -Be 16; $by[0].Unlicensed | Should -Be 1
        $by[1].Agent | Should -Be 'Beta'; $by[1].Unlicensed | Should -Be 0
        (Get-AgentUserSummary @()).Interactions | Should -Be 0
    }
}

Describe 'Sign-in fallback' {
    BeforeAll {
        function Connect-MgGraph { param([string[]]$Scopes, [switch]$NoWelcome, [switch]$UseDeviceCode, [string]$TenantId) }
        $script:cn = @{ Scopes = @('CopilotPackages.Read.All'); NoWelcome = $true }
    }
    BeforeEach { Mock Write-Host {}; Mock Get-SignInMethod { '' }; Mock Set-SignInMethod {}; Mock Test-SavedSignIn { $false } }
    It 'signs in with a device code at once when asked' {
        Mock Connect-MgGraph {}
        Connect-GraphSession -Connect $script:cn -DeviceCode
        Should -Invoke Connect-MgGraph -Times 1 -Exactly
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $UseDeviceCode }
    }
    It 'notes how the session was made, so the next run can reuse it' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { '' }
        Mock Connect-MgGraph {}
        Connect-GraphSession -Connect $script:cn -DeviceCode
        Should -Invoke Set-SignInMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'devicecode' }
        Connect-GraphSession -Connect $script:cn
        Should -Invoke Set-SignInMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'window' }
    }
    It 'tries the window first at a terminal with a desktop, even when the saved session was made with a code' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { '' }; Mock Get-SignInMethod { 'devicecode' }; Mock Test-SavedSignIn { $true }
        Mock Connect-MgGraph {}
        Connect-GraphSession -Connect $script:cn
        Should -Invoke Connect-MgGraph -Times 1 -Exactly
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { -not $UseDeviceCode }
        Should -Invoke Set-SignInMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'window' }
    }
    It 'reuses a code session with a code, and no window attempt, when nobody can be shown a window' {
        Mock Get-SignInMethod { 'devicecode' }; Mock Test-SavedSignIn { $true }
        Mock Connect-MgGraph {}
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { 'an SSH session' }
        Connect-GraphSession -Connect $script:cn
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $UseDeviceCode }
        Should -Invoke Connect-MgGraph -Times 0 -Exactly -ParameterFilter { -not $UseDeviceCode }
        Mock Test-SignInPromptPossible { $false }; Mock Get-NoWindowReason { '' }
        Connect-GraphSession -Connect $script:cn
        Should -Invoke Connect-MgGraph -Times 2 -Exactly -ParameterFilter { $UseDeviceCode }
        Should -Invoke Connect-MgGraph -Times 0 -Exactly -ParameterFilter { -not $UseDeviceCode }
        Should -Invoke Write-Host -Times 0 -Exactly
    }
    It 'starts over with the window when -Fresh is used, whatever the saved session was' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { '' }; Mock Get-SignInMethod { 'devicecode' }
        Mock Connect-MgGraph {}
        Connect-GraphSession -Connect $script:cn -Fresh
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { -not $UseDeviceCode }
        Should -Invoke Set-SignInMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'window' }
    }
    It 'gives an unattended run one try at a code, not three' {
        Mock Test-SignInPromptPossible { $false }
        $script:codes = 0
        Mock Connect-MgGraph { $script:codes++; throw 'Authentication timed out after 120 seconds due to inactivity.' }
        { Connect-GraphSession -Connect $script:cn -DeviceCode } | Should -Throw '*No code was entered in time*'
        $script:codes | Should -Be 1
    }
    It 'uses the sign-in window when one can be shown' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { '' }; Mock Test-SavedSignIn { $false }
        Mock Connect-MgGraph {}
        Connect-GraphSession -Connect $script:cn
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { -not $UseDeviceCode }
        Should -Invoke Connect-MgGraph -Times 0 -Exactly -ParameterFilter { $UseDeviceCode }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*press Ctrl+C and run again with -DeviceCode*' }
    }
    It 'says nothing extra when a saved sign-in makes the window unnecessary' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { '' }; Mock Test-SavedSignIn { $true }
        Mock Connect-MgGraph {}
        Connect-GraphSession -Connect $script:cn
        Should -Invoke Write-Host -Times 0 -Exactly
    }
    It 'falls back to a device code when the window cannot be shown and a person is at the terminal' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { '' }; Mock Test-SavedSignIn { $false }
        Mock Connect-MgGraph { if (-not $UseDeviceCode) { throw 'A window handle must be configured. See https://aka.ms/msal-net-wam#parent-window-handles' } }
        { Connect-GraphSession -Connect $script:cn } | Should -Not -Throw
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { -not $UseDeviceCode }
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $UseDeviceCode }
    }
    It 'tells a session nobody can answer to run -SignIn, and offers no code' {
        Mock Test-SignInPromptPossible { $false }; Mock Get-NoWindowReason { '' }; Mock Test-SavedSignIn { $false }
        Mock Connect-MgGraph { if (-not $UseDeviceCode) { throw 'A window handle must be configured.' } }
        { Connect-GraphSession -Connect $script:cn } | Should -Throw '*-SignIn*'
        Should -Invoke Connect-MgGraph -Times 0 -Exactly -ParameterFilter { $UseDeviceCode }
    }
    It 'does not fall back when the person cancels or the service refuses' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { '' }; Mock Test-SavedSignIn { $false }
        Mock Connect-MgGraph { throw 'InteractiveBrowserCredential authentication failed: User canceled authentication.' }
        { Connect-GraphSession -Connect $script:cn } | Should -Throw '*cancelled before it finished*-DeviceCode*'
        $said = try { Connect-GraphSession -Connect $script:cn; '' } catch { $_.Exception.Message }
        $said | Should -Not -BeLike '*cannot show a sign-in window*'
        Mock Connect-MgGraph { throw 'AADSTS65001: The user or administrator has not consented to use the application.' }
        { Connect-GraphSession -Connect $script:cn } | Should -Throw '*AADSTS65001*'
        Should -Invoke Connect-MgGraph -Times 0 -Exactly -ParameterFilter { $UseDeviceCode }
    }
    It 'tries the window first even in a remote shell, and uses a code only if the window fails' {
        Mock Test-SignInPromptPossible { $true }; Mock Get-NoWindowReason { 'an SSH session' }; Mock Test-SavedSignIn { $false }
        Mock Connect-MgGraph { if (-not $UseDeviceCode) { throw 'A window handle must be configured.' } }
        Connect-GraphSession -Connect $script:cn
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { -not $UseDeviceCode }
        Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $UseDeviceCode }
        Should -Invoke Set-SignInMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'devicecode' }
    }
    It 'asks for a new code when one expires, up to three times' {
        Mock Test-SignInPromptPossible { $true }
        $script:codes = 0
        Mock Connect-MgGraph { $script:codes++; if ($script:codes -lt 3) { throw 'Authentication timed out. The device code expired.' } }
        { Connect-GraphSession -Connect $script:cn -DeviceCode } | Should -Not -Throw
        $script:codes | Should -Be 3
        $script:codes = 0
        Mock Connect-MgGraph { $script:codes++; throw 'Authentication timed out. The device code expired.' }
        { Connect-GraphSession -Connect $script:cn -DeviceCode } | Should -Throw '*No code was entered in time*'
        $script:codes | Should -Be 3
    }
    It 'sees a remote shell and a session nobody can answer' {
        $keep = @{ ACC = $env:ACC_CLOUD; SSH = $env:SSH_CONNECTION }
        try {
            $env:ACC_CLOUD = $null; $env:SSH_CONNECTION = '10.0.0.1 5000 10.0.0.2 22'; $env:SSH_CLIENT = $null; $env:SSH_TTY = $null
            Get-NoWindowReason | Should -Be 'an SSH session'
            $env:SSH_CONNECTION = $null; $env:ACC_CLOUD = '1'
            Get-NoWindowReason | Should -Be 'Azure Cloud Shell'
        } finally { $env:ACC_CLOUD = $keep.ACC; $env:SSH_CONNECTION = $keep.SSH }
        Test-SignInPromptPossible | Should -BeOfType ([bool])
    }
}

Describe 'Column filters' {
    BeforeAll {
        function New-CfRow { param([string]$Name, [string]$Kind, [string]$Platform = '', $Owner = $null) [pscustomobject]@{ Name = $Name; Kind = $Kind; Platform = $Platform; Owner = $Owner } }
        $script:cfRows = @(
            (New-CfRow 'Alpha Agent' 'Org-published' 'Copilot Studio' 'ann'),
            (New-CfRow 'Beta bot' 'Org-published' 'Foundry'),
            (New-CfRow 'Gamma Agent' 'Microsoft' 'Copilot Studio' 'bob'),
            (New-CfRow 'Delta' 'Shared by a creator' '  '),
            (New-CfRow 'Epsilon' 'Org-published' 'Copilot Studio' 'ann'))
    }
    It 'starts empty and is active once it holds text or values' {
        $f = New-ColumnFilter
        Test-ColumnFilterActive $f | Should -BeFalse
        $f.Text = 'x'; Test-ColumnFilterActive $f | Should -BeTrue
        $f.Text = ''; [void]$f.Values.Add('v'); Test-ColumnFilterActive $f | Should -BeTrue
        $f.Values.Clear(); Test-ColumnFilterActive $f | Should -BeFalse
        Test-ColumnFilterActive $null | Should -BeFalse
    }
    It 'reads an empty or missing cell as (blank)' {
        Get-CellText $script:cfRows[1] 'Owner' | Should -Be '(blank)'
        Get-CellText $script:cfRows[3] 'Platform' | Should -Be '(blank)'
        Get-CellText $script:cfRows[0] 'Owner' | Should -Be 'ann'
        Get-CellText $script:cfRows[0] 'NoSuchColumn' | Should -Be '(blank)'
    }
    It 'matches by part of the text, ignoring case' {
        $f = New-ColumnFilter; $f.Text = 'AGENT'
        Test-ColumnFilterMatch 'Alpha Agent' $f | Should -BeTrue
        Test-ColumnFilterMatch 'Beta bot' $f | Should -BeFalse
    }
    It 'matches by the exact values ticked, and by both together' {
        $f = New-ColumnFilter; [void]$f.Values.Add('Org-published'); [void]$f.Values.Add('Microsoft')
        Test-ColumnFilterMatch 'Org-published' $f | Should -BeTrue
        Test-ColumnFilterMatch 'Org' $f | Should -BeFalse
        Test-ColumnFilterMatch 'Shared by a creator' $f | Should -BeFalse
        $f.Text = 'micro'
        Test-ColumnFilterMatch 'Microsoft' $f | Should -BeTrue
        Test-ColumnFilterMatch 'Org-published' $f | Should -BeFalse
    }
    It 'lets a blank cell be picked' {
        $f = New-ColumnFilter; [void]$f.Values.Add('(blank)')
        @($script:cfRows | Where-Object { Test-ColumnFilterMatch (Get-CellText $_ 'Owner') $f }).Name | Should -Be @('Beta bot', 'Delta')
    }
    It 'lists the values of a column with counts, most common first' {
        $c = Get-ColumnChoices -Rows $script:cfRows -Prop 'Kind'
        $c.Total | Should -Be 3
        ($c.Items | ForEach-Object { '{0}={1}' -f $_.Value, $_.Count }) | Should -Be @('Org-published=3', 'Microsoft=1', 'Shared by a creator=1')
        $o = Get-ColumnChoices -Rows $script:cfRows -Prop 'Owner'
        ($o.Items | ForEach-Object { '{0}={1}' -f $_.Value, $_.Count }) | Should -Be @('(blank)=2', 'ann=2', 'bob=1')   # a tie is broken by name
    }
    It 'narrows the list by text and caps it, reporting the full number of values' {
        $n = Get-ColumnChoices -Rows $script:cfRows -Prop 'Platform' -Text 'copil'
        $n.Total | Should -Be 1; $n.Items[0].Value | Should -Be 'Copilot Studio'; $n.Items[0].Count | Should -Be 3
        (Get-ColumnChoices -Rows $script:cfRows -Prop 'Platform' -Text 'zzz').Total | Should -Be 0
        $many = 1..30 | ForEach-Object { New-CfRow "Agent $_" 'k' }
        $cap = Get-ColumnChoices -Rows $many -Prop 'Name' -Max 10
        $cap.Total | Should -Be 30; @($cap.Items).Count | Should -Be 10
    }
}

Describe 'Sign-in method note' {
    It 'keeps the method in a file next to the saved session and clears it for a window sign-in' {
        $f = Join-Path ([IO.Path]::GetTempPath()) ('a365-method-{0}.txt' -f [guid]::NewGuid())
        try {
            Mock Get-SignInMethodPath { $f }
            Get-SignInMethod | Should -Be ''
            Set-SignInMethod 'devicecode'; Get-SignInMethod | Should -Be 'devicecode'
            Set-SignInMethod 'window'; Get-SignInMethod | Should -Be ''
            Test-Path -LiteralPath $f | Should -BeFalse
        } finally { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }
    }
}

Describe 'Purview policy hits' {
    BeforeAll {
        function New-KeyMap {
            param([hashtable]$Pairs)
            $m = @{}
            foreach ($k in $Pairs.Keys) { $m[$k] = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($c in @($Pairs[$k])) { [void]$m[$k].Add($c) } }
            $m
        }
        function New-PhRow {
            param([string]$Agent = 'Alpha', [string]$AgentId = 'T_A', [string]$Source = 'DLP match', [string]$Policy = 'P1', [string]$Rule = 'R1', [int]$N7 = 0, [int]$N14 = 0, [int]$N30 = 0, [string]$App = '')
            New-PolicyHitRow -Agent $Agent -AgentId $AgentId -Via $(if ($AgentId) { 'application id' } else { '' }) -Source $Source -Policy $Policy -Rule $Rule -Severity 'low' -Actions '' -Workload 'W' -User 'u' -N7 $N7 -N14 $N14 -N30 $N30 -Last ([datetime]'2026-10-06 10:00') -App $App
        }
    }
    It 'maps every id an agent appears under to its catalog agent, and treats a shared id as ambiguous' {
        Mock Invoke-HuntingQuery {
            @([pscustomobject]@{ CatalogId = 'T_A'; Key = 'K1' }, [pscustomobject]@{ CatalogId = 'T_A'; Key = 'k2' },
              [pscustomobject]@{ CatalogId = 'T_B'; Key = 'BP' }, [pscustomobject]@{ CatalogId = 'T_C'; Key = 'bp' })
        }
        $m = Get-AgentKeyMap
        Get-KeyAgent $m 'K1' | Should -Be 't_a'
        Get-KeyAgent $m 'K2' | Should -Be 't_a'
        Get-KeyAgent $m 'BP' | Should -Be ''
        Get-KeyAgent $m 'unknown' | Should -Be ''
        Get-KeyAgent $m '' | Should -Be ''
    }
    It 'ties a hit to an agent by the application id it names, or by an agent user account, and leaves the rest alone' {
        $km = New-KeyMap @{ 'app-1' = 't_a'; 'bp-9' = 't_b'; 'shared' = @('t_a', 't_b') }
        $um = @{ 'u-agent' = [pscustomobject]@{ Name = 'Agent user'; Keys = @('parent-1', 'shared', 'bp-9') }; 'u-lost' = [pscustomobject]@{ Name = 'Lost'; Keys = @('nothing') } }
        $a = Resolve-HitAgent -KeyMap $km -UserMap $um -AppKey 'APP-1' -UserIds @('u-agent')
        $a.CatalogId | Should -Be 't_a'; $a.Via | Should -Be 'application id'
        $b = Resolve-HitAgent -KeyMap $km -UserMap $um -AppKey '' -UserIds @('someone', 'U-AGENT')
        $b.CatalogId | Should -Be 't_b'; $b.Via | Should -Be 'agent user'
        Resolve-HitAgent -KeyMap $km -UserMap $um -AppKey 'shared' -UserIds @() | Should -BeNullOrEmpty
        Resolve-HitAgent -KeyMap $km -UserMap $um -AppKey '' -UserIds @('u-lost', 'a-person') | Should -BeNullOrEmpty
    }
    It 'reads an alert: its source, the policy it names, and the accounts and applications it concerns' {
        $raw = @{ title = 'DLP-Copilot Studio agent sensitive'; alertPolicyId = 'pol-1'; severity = 'low'; status = 'new'; serviceSource = 'dataLossPrevention'; createdDateTime = '2026-10-06T10:27:38.1234567Z'
                  evidence = @(@{ '@odata.type' = '#microsoft.graph.security.userEvidence'; userAccount = @{ azureAdUserId = 'u-1'; userPrincipalName = 'ann@contoso.com'; accountName = 'ann' } },
                               @{ '@odata.type' = '#microsoft.graph.security.cloudApplicationEvidence'; appId = 'app-1' },
                               @{ '@odata.type' = '#microsoft.graph.security.fileEvidence' }) }
        $a = ConvertTo-PurviewAlert $raw
        $a.Source | Should -Be 'DLP alert'; $a.Title | Should -Be 'DLP-Copilot Studio agent sensitive'; $a.PolicyId | Should -Be 'pol-1'
        $a.UserIds | Should -Be @('u-1'); $a.User | Should -Be 'ann@contoso.com'; $a.AppIds | Should -Be @('app-1'); $a.Created | Should -BeOfType ([datetime])
        (ConvertTo-PurviewAlert @{ title = 'Risky agent'; serviceSource = 'microsoftInsiderRiskManagement'; evidence = @() }).Source | Should -Be 'Insider Risk alert'
        (ConvertTo-PurviewAlert @{ title = 'Risky agent'; serviceSource = 'unknownFutureValue'; detectionSource = 'microsoftInsiderRiskManagement'; evidence = @() }).Source | Should -Be 'Insider Risk alert'
    }
    It 'asks the alerts API for newer source values, so Insider Risk alerts are matched and named' {
        $script:alertCalls = @()
        Mock Get-GraphAll { $script:alertCalls += [pscustomobject]@{ Uri = $Uri; Headers = $Headers }; @() }
        @(Get-PurviewAlerts).Count | Should -Be 0
        $script:alertCalls.Count | Should -Be 2
        $script:alertCalls[1].Uri | Should -BeLike "*serviceSource eq 'microsoftInsiderRiskManagement'*"
        foreach ($c in $script:alertCalls) { $c.Headers.Prefer | Should -Be 'include-unknown-enum-members' }
    }
    It 'reads the agent user accounts with the ids that lead back to their agents' {
        Mock Invoke-Graph { @{ value = @(@{ id = 'U-1'; displayName = 'Agent one'; identityParentId = 'P-1' }, @{ id = 'u-2'; displayName = 'Agent two'; identityParentId = 'p-2' }) } }
        Mock Invoke-GraphBatch {
            @{ 'P-1' = [pscustomobject]@{ Status = 200; Body = @{ appId = 'APP-1'; agentIdentityBlueprintId = 'BP-1' } }; 'p-2' = [pscustomobject]@{ Status = 404; Body = $null } }
        }
        $m = Get-AgentUserMap
        $m['u-1'].Name | Should -Be 'Agent one'; $m['u-1'].Keys | Should -Be @('p-1', 'app-1', 'bp-1')
        $m['u-2'].Keys | Should -Be @('p-2')
    }
    It 'reads the DLP matches Defender holds and tidies the action list' {
        $script:DlpMatchKql | Should -BeLike '*DLPRuleMatch*N7 = countif(Timestamp > ago(7d))*N14 = countif(Timestamp > ago(14d))*N30 = count()*'
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Workload = 'ExtendedApplications'; App = 'app-1'; AccountObjectId = 'u-1'; User = 'Ann'; PolicyId = 'p'; Policy = 'Pol'; Rule = 'Rul'; Severity = 'Low'; Actions = '["GenerateAlert","RestrictAccess"]'; N7 = 1; N14 = 2; N30 = 3; Last = '2026-10-06T10:00:00Z' }) }
        $h = @(Get-DlpMatchHits)
        $h[0].Actions | Should -Be 'GenerateAlert, RestrictAccess'; $h[0].N30 | Should -Be 3; $h[0].Last | Should -BeOfType ([datetime]); $h[0].UserId | Should -Be 'u-1'
    }
    It 'builds the report: ties hits by application id and agent user, groups alerts, and keeps the rest unattributed' {
        Mock Get-AgentKeyMap { New-KeyMap @{ 'app-1' = 't_a'; 'bp-9' = 't_b' } }
        Mock Get-AgentUserMap { @{ 'u-agent' = [pscustomobject]@{ Name = 'Agent user'; Keys = @('p', 'bp-9') } } }
        Mock Get-DlpMatchHits {
            @([pscustomobject]@{ Workload = 'W'; App = 'app-1'; UserId = 'u-1'; User = 'Ann'; PolicyId = 'p1'; Policy = 'Alpha DLP'; Rule = 'Block cards'; Severity = 'Low'; Actions = 'RestrictAccess'; N7 = 1; N14 = 2; N30 = 3; Last = [datetime]'2026-10-06' },
              [pscustomobject]@{ Workload = 'W'; App = 'unknown-app'; UserId = 'u-2'; User = 'Bob'; PolicyId = 'p2'; Policy = 'Generic DLP'; Rule = 'Generic'; Severity = 'Low'; Actions = ''; N7 = 0; N14 = 0; N30 = 5; Last = [datetime]'2026-09-20' })
        }
        $now = Get-Date
        Mock Get-PurviewAlerts {
            @([pscustomobject]@{ Source = 'DLP alert'; Title = 'DLP-Agent rule'; PolicyId = 'p3'; Severity = 'low'; Status = 'new'; Created = $now.AddDays(-2); UserIds = @('u-agent'); User = 'agent@x'; AppIds = @() },
              [pscustomobject]@{ Source = 'DLP alert'; Title = 'DLP-Agent rule'; PolicyId = 'p3'; Severity = 'low'; Status = 'new'; Created = $now.AddDays(-20); UserIds = @('u-agent'); User = 'agent@x'; AppIds = @() },
              [pscustomobject]@{ Source = 'Insider Risk alert'; Title = 'Risky agents'; PolicyId = 'p4'; Severity = 'high'; Status = 'new'; Created = $now.AddDays(-10); UserIds = @('a-person'); User = 'bob@x'; AppIds = @() })
        }
        $r = Get-AgentPolicyHitsReport -Packages @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta'))
        $r.AlertCount | Should -Be 3; $r.Note | Should -Be ''
        $a = $r.Rows | Where-Object { $_.Policy -eq 'Alpha DLP' }
        $a.Agent | Should -Be 'Alpha'; $a.AgentId | Should -Be 'T_A'; $a.Via | Should -Be 'application id'; $a.App | Should -Be 'app-1'; $a.N30 | Should -Be 3
        $u = $r.Rows | Where-Object { $_.Policy -eq 'Generic DLP' }
        $u.AgentId | Should -Be ''; $u.Agent | Should -Be ''; $u.App | Should -Be 'unknown-app'
        $d = $r.Rows | Where-Object { $_.Policy -eq 'DLP-Agent rule' }
        @($d).Count | Should -Be 1
        $d.Agent | Should -Be 'Beta'; $d.Via | Should -Be 'agent user'; $d.Source | Should -Be 'DLP alert'; $d.N7 | Should -Be 1; $d.N14 | Should -Be 1; $d.N30 | Should -Be 2
        $i = $r.Rows | Where-Object { $_.Source -eq 'Insider Risk alert' }
        $i.AgentId | Should -Be ''; $i.N7 | Should -Be 0; $i.N14 | Should -Be 1; $i.N30 | Should -Be 1
        $only = Get-AgentPolicyHitsReport -Packages @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta')) -OnlyIds @('t_b')
        @($only.Rows).Count | Should -Be 1; $only.Rows[0].Agent | Should -Be 'Beta'
    }
    It 'carries on and says so when the agent user accounts cannot be read' {
        Mock Get-AgentKeyMap { New-KeyMap @{ 'app-1' = 't_a' } }
        Mock Get-AgentUserMap { throw 'Insufficient privileges' }
        Mock Get-DlpMatchHits { @([pscustomobject]@{ Workload = 'W'; App = 'app-1'; UserId = 'u'; User = 'U'; PolicyId = 'p'; Policy = 'P'; Rule = 'R'; Severity = 'Low'; Actions = ''; N7 = 1; N14 = 1; N30 = 1; Last = [datetime]'2026-10-06' }) }
        Mock Get-PurviewAlerts { @() }
        $r = Get-AgentPolicyHitsReport -Packages @((New-Pkg 'T_A' 'Alpha'))
        $r.Note | Should -BeLike '*could not be read*Insufficient privileges*'
        $r.Rows[0].Agent | Should -Be 'Alpha'
    }
    It 'selects one period, only the hits tied to an agent, or those matching a text' {
        $rows = @((New-PhRow -Agent 'Alpha' -AgentId 'T_A' -Policy 'Cards' -N7 2 -N14 3 -N30 5), (New-PhRow -Agent 'Alpha' -AgentId 'T_A' -Source 'DLP alert' -Policy 'Cards alert' -N14 1 -N30 4),
                  (New-PhRow -Agent '' -AgentId '' -Policy 'Generic' -N30 9), (New-PhRow -Agent 'Beta' -AgentId 'T_B' -Policy 'Other' -N30 1))
        @(Select-PolicyHitRows -Rows $rows -Days 7).Count | Should -Be 1
        (Select-PolicyHitRows -Rows $rows -Days 7)[0].Hits | Should -Be 2
        @(Select-PolicyHitRows -Rows $rows -Days 14).Count | Should -Be 2
        @(Select-PolicyHitRows -Rows $rows -Days 30).Count | Should -Be 4
        (Select-PolicyHitRows -Rows $rows -Days 30)[-1].Policy | Should -Be 'Generic'   # hits with no agent come last
        @(Select-PolicyHitRows -Rows $rows -Days 30 -AttributedOnly).Count | Should -Be 3
        @(Select-PolicyHitRows -Rows $rows -Days 30 -Text 'CARDS').Count | Should -Be 2
        @(Select-PolicyHitRows -Rows $rows -Days 30 -Text '[(*').Count | Should -Be 0
        $rows[0].Hits | Should -Be 5
    }
    It 'lists the hits that name only a person when none in the period is tied to an agent' {
        $loose = @((New-PhRow -Agent '' -AgentId '' -Policy 'Generic' -N30 9), (New-PhRow -Agent '' -AgentId '' -Policy 'Other' -N7 1 -N30 2))
        $v = Select-PolicyHitView -Rows $loose -Days 30
        $v.Fallback | Should -BeTrue; @($v.Rows).Count | Should -Be 2
        $mixed = @($loose) + @(New-PhRow -Agent 'Alpha' -AgentId 'T_A' -Policy 'Cards' -N30 1)
        $t = Select-PolicyHitView -Rows $mixed -Days 30
        $t.Fallback | Should -BeFalse; @($t.Rows).Count | Should -Be 1; $t.Rows[0].Agent | Should -Be 'Alpha'
        @((Select-PolicyHitView -Rows $mixed -Days 30 -All).Rows).Count | Should -Be 3
        (Select-PolicyHitView -Rows @() -Days 30).Fallback | Should -BeFalse
    }
    It 'totals hits by source and counts those that name only a person, then lists each agent' {
        $rows = @((New-PhRow -Agent 'Alpha' -AgentId 'T_A' -Policy 'Cards' -N30 5), (New-PhRow -Agent 'Alpha' -AgentId 'T_A' -Source 'DLP alert' -Policy 'Cards alert' -N30 4),
                  (New-PhRow -Agent '' -AgentId '' -Policy 'Generic' -N30 9), (New-PhRow -Agent 'Beta' -AgentId 'T_B' -Source 'Insider Risk alert' -Policy 'Risky' -N30 2))
        $s = Get-PolicyHitSummary $rows
        $s.DlpMatches | Should -Be 14; $s.DlpAlerts | Should -Be 4; $s.InsiderRisk | Should -Be 2; $s.Agents | Should -Be 2; $s.Unattributed | Should -Be 9; $s.Total | Should -Be 20
        $by = @(Get-PolicyHitsByAgent $rows)
        $by.Count | Should -Be 2
        $by[0].Agent | Should -Be 'Alpha'; $by[0].DlpMatches | Should -Be 5; $by[0].DlpAlerts | Should -Be 4; $by[0].Policies | Should -Be 2
        $by[1].Agent | Should -Be 'Beta'; $by[1].InsiderRisk | Should -Be 2
        (Get-PolicyHitSummary @()).Total | Should -Be 0
    }
}

Describe 'Policy hits: clarity and Defender alerts' {
    BeforeAll {
        function New-KeyMap2 { param([hashtable]$Pairs) $m = @{}; foreach ($k in $Pairs.Keys) { $m[$k] = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($c in @($Pairs[$k])) { [void]$m[$k].Add($c) } }; $m }
        function New-AlertRow {
            param([string]$Agent = 'Alpha', [string]$AgentId = 'T_A', [string]$Title = 'Alert', [string]$Severity = 'Low', [datetime]$Time = (Get-Date).AddDays(-1), [string]$Category = 'Exfiltration')
            [pscustomobject]@{ Time = $Time; AlertId = "id-$Title"; Agent = $Agent; AgentId = $AgentId; InInventory = [bool]$AgentId; Title = $Title; Severity = $Severity; Category = $Category; Source = 'Security for AI'; Via = 'Agent entity'; Link = "https://security.microsoft.com/alerts/id-$Title" }
        }
    }
    It 'says in words where a hit happened' {
        Get-PolicyWhereText -Location 'Copilot.M365' -Workload 'ExtendedApplications' | Should -Be 'Microsoft 365 Copilot'
        Get-PolicyWhereText -Location '' -Workload 'MicrosoftTeams' | Should -Be 'Microsoft Teams'
        Get-PolicyWhereText -Location '' -Workload 'ExtendedApplications' | Should -Be 'AI application'
        Get-PolicyWhereText -Location 'Something.New' -Workload 'X' | Should -Be 'Something.New'
        Get-PolicyWhereText -Location '' -Workload '' | Should -BeNullOrEmpty
    }
    It 'says in words what a rule did, and treats an alert as the action itself' {
        Get-PolicyActionText 'GenerateAlert, RestrictAccess' 'DLP match' | Should -Be 'Raised an alert, blocked access'
        Get-PolicyActionText 'NotifyUser' 'DLP match' | Should -Be 'Notified the user'
        Get-PolicyActionText 'SomethingNew' 'DLP match' | Should -Be 'SomethingNew'
        Get-PolicyActionText '' 'DLP match' | Should -Be 'Matched, no action recorded'
        Get-PolicyActionText '' 'DLP alert' | Should -Be 'Raised an alert'
        Get-PolicyActionText '' 'Insider Risk alert' | Should -Be 'Raised an alert'
    }
    It 'says in words how a hit was tied to an agent' {
        Get-PolicyHitTiedText 'application id' | Should -Be 'App id on the event'
        Get-PolicyHitTiedText 'agent user' | Should -BeLike '*own user account'
        Get-PolicyHitTiedText '' | Should -Be 'Not tied to an agent'
    }
    It 'carries the item, the place and the plain-language fields on a DLP match' {
        $script:DlpMatchKql | Should -BeLike '*Items = make_set(Item, 3)*'
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Workload = 'ExtendedApplications'; Loc = 'Copilot.M365'; App = 'app-1'; AccountObjectId = 'u-1'; User = 'Ann'; PolicyId = 'p'; Policy = 'Pol'; Rule = 'Rul'; Severity = ''
                                                          Actions = '["GenerateAlert","RestrictAccess"]'; Items = @('Roster.docx', '', 'Roster.docx', 'Other.docx'); ItemPath = 'https://x/sites/s/Roster.docx'; N7 = 1; N14 = 2; N30 = 3; Last = '2026-10-06T10:00:00Z' }) }
        $h = @(Get-DlpMatchHits)
        $h[0].Where | Should -Be 'Microsoft 365 Copilot'; $h[0].Item | Should -Be 'Roster.docx; Other.docx'; $h[0].ItemPath | Should -Be 'https://x/sites/s/Roster.docx'
        $row = New-PolicyHitRow -Agent 'A' -AgentId 'T_A' -Via 'application id' -Source 'DLP match' -Policy 'P' -Rule 'R' -Severity '' -Actions $h[0].Actions -Workload 'W' -User 'Ann' -N7 1 -N14 2 -N30 3 -Last (Get-Date) -Item $h[0].Item -Where $h[0].Where
        $row.Did | Should -Be 'Raised an alert, blocked access'; $row.Tied | Should -Be 'App id on the event'; $row.Where | Should -Be 'Microsoft 365 Copilot'
    }
    It 'keeps an alert''s category and portal link' {
        $a = ConvertTo-PurviewAlert @{ title = 'T'; serviceSource = 'dataLossPrevention'; category = 'Exfiltration'; alertWebUrl = 'https://security.microsoft.com/alerts/dl1?tid=t'; evidence = @() }
        $a.Category | Should -Be 'Exfiltration'; $a.Link | Should -Be 'https://security.microsoft.com/alerts/dl1?tid=t'
    }
    It 'lists everything known about a hit, tied or not, and where to look' {
        $tied = New-PolicyHitRow -Agent 'Alpha' -AgentId 'T_A' -Via 'application id' -Source 'DLP match' -Policy 'Alpha DLP' -Rule 'Block cards' -Severity '' -Actions 'RestrictAccess' -Workload 'W' -User 'Ann' -N7 1 -N14 2 -N30 3 -Last ([datetime]'2026-10-06 10:00') -App 'app-1' -Item 'Card.txt' -ItemPath 'https://x/Card.txt' -Where 'Microsoft Teams'
        $d = @(Get-PolicyHitDetailRows $tied)
        ($d | Where-Object Item -eq 'Catalog id').Info | Should -Be 'T_A'
        ($d | Where-Object Item -eq 'How it is tied').Info | Should -BeLike '*application id app-1*'
        ($d | Where-Object Item -eq 'What it did').Info | Should -Be 'Blocked access (RestrictAccess)'
        ($d | Where-Object Item -eq 'Severity').Info | Should -Be 'Not recorded on this match'
        ($d | Where-Object Item -eq 'Item').Info | Should -Be 'Card.txt  (https://x/Card.txt)'
        ($d | Where-Object Item -eq 'Hits').Info | Should -Be '1 in the last 7 days, 2 in 14, 3 in 30'
        ($d | Where-Object Section -eq 'Where to look').Info | Should -BeLike "*'Alpha DLP'*"
        $loose = New-PolicyHitRow -Agent '' -AgentId '' -Via '' -Source 'DLP alert' -Policy 'DLP-X' -Rule '' -Severity 'low' -Actions '' -Workload '' -User 'ann@x' -N7 1 -N14 1 -N30 1 -Last (Get-Date) -App 'unknown-app' -Link 'https://security.microsoft.com/alerts/a1'
        $l = @(Get-PolicyHitDetailRows $loose)
        ($l | Where-Object { $_.Section -eq 'Agent' -and $_.Item -eq 'Agent' }).Info | Should -Be '(not tied to an agent)'
        ($l | Where-Object Item -eq 'Why').Info | Should -BeLike '*names only a person (ann@x)*'
        ($l | Where-Object Item -eq 'Application id').Info | Should -BeLike 'unknown-app*inventory*'
        ($l | Where-Object Section -eq 'Where to look').Info | Should -Be 'Open the newest alert: https://security.microsoft.com/alerts/a1'
        @($l | Where-Object Item -eq 'Catalog id').Count | Should -Be 0
    }
    It 'keeps every hit in AllRows for the tenant-wide context while Rows holds only the chosen agents' {
        Mock Get-AgentKeyMap { New-KeyMap2 @{ 'app-1' = 't_a' } }
        Mock Get-AgentUserMap { @{} }
        Mock Get-DlpMatchHits {
            @([pscustomobject]@{ Workload = 'W'; Where = 'Microsoft Teams'; App = 'app-1'; UserId = 'u-1'; User = 'Ann'; Item = 'Card.txt'; ItemPath = ''; PolicyId = 'p1'; Policy = 'Alpha DLP'; Rule = 'R'; Severity = ''; Actions = 'RestrictAccess'; N7 = 1; N14 = 1; N30 = 1; Last = [datetime]'2026-10-06' },
              [pscustomobject]@{ Workload = 'W'; Where = 'Microsoft Teams'; App = ''; UserId = 'u-2'; User = 'Bob'; Item = ''; ItemPath = ''; PolicyId = 'p2'; Policy = 'Generic DLP'; Rule = 'G'; Severity = ''; Actions = ''; N7 = 0; N14 = 0; N30 = 4; Last = [datetime]'2026-09-20' })
        }
        Mock Get-PurviewAlerts { @() }
        $pk = @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta'))
        $all = Get-AgentPolicyHitsReport -Packages $pk
        @($all.Rows).Count | Should -Be 2; @($all.AllRows).Count | Should -Be 2
        $some = Get-AgentPolicyHitsReport -Packages $pk -OnlyIds @('T_B')
        @($some.Rows).Count | Should -Be 0
        @($some.AllRows).Count | Should -Be 2
        (Get-PolicyHitSummary $some.AllRows).Unattributed | Should -Be 4
        $mine = (Get-AgentPolicyHitsReport -Packages $pk -OnlyIds @('t_a')).Rows
        $mine[0].Item | Should -Be 'Card.txt'; $mine[0].Did | Should -Be 'Blocked access'
    }
    It 'reads the Defender alerts that concern agents, with the portal link, naming agents the inventory lacks' {
        $script:AgentAlertKql | Should -BeLike '*EntityType == "AIAgent"*EntityType == "CloudResource"*'
        Mock Get-MgContext { [pscustomobject]@{ Account = 'a@b'; TenantId = 'ten-1' } }
        Mock Invoke-HuntingQuery {
            @([pscustomobject]@{ Timestamp = '2026-10-06T10:00:00Z'; AlertId = 'al1'; CatalogId = 'T_A'; Label = ''; Title = 'Jailbreak attempt'; Severity = 'High'; Category = 'InitialAccess'; ServiceSource = 'Microsoft Defender for Cloud'; DetectionSource = 'Microsoft Defender for AI Services'; Via = 'Agent entity' },
              [pscustomobject]@{ Timestamp = '2026-10-05T10:00:00Z'; AlertId = 'al2'; CatalogId = ''; Label = 'Ghost agent'; Title = 'Odd tool call'; Severity = 'Low'; Category = 'Execution'; ServiceSource = 'Security for AI'; DetectionSource = 'Security for AI'; Via = 'Agent entity' })
        }
        $r = @(Get-AgentDefenderAlerts -Packages @((New-Pkg 'T_A' 'Alpha')))
        $r.Count | Should -Be 2
        $a = $r | Where-Object AlertId -eq 'al1'
        $a.Agent | Should -Be 'Alpha'; $a.AgentId | Should -Be 'T_A'; $a.InInventory | Should -BeTrue; $a.Source | Should -Be 'Microsoft Defender for Cloud / Microsoft Defender for AI Services'
        $a.Link | Should -Be 'https://security.microsoft.com/alerts/al1?tid=ten-1'; $a.Time | Should -BeOfType ([datetime])
        $g = $r | Where-Object AlertId -eq 'al2'
        $g.Agent | Should -Be 'Ghost agent'; $g.AgentId | Should -Be ''; $g.InInventory | Should -BeFalse; $g.Source | Should -Be 'Security for AI'
    }
    It 'ties an alert the inventory does not name to its agent by the agent id on the alert' {
        $script:AgentAlertKql | Should -Match 'AgentKey = K,'
        Mock Get-MgContext { [pscustomobject]@{ Account = 'a@b'; TenantId = 'ten-1' } }
        Mock Invoke-HuntingQuery {
            @([pscustomobject]@{ Timestamp = '2026-10-06T10:00:00Z'; AlertId = 'al3'; CatalogId = ''; AgentKey = 'default-00000000-0000-0000-0000-000000000001_11111111-2222-3333-4444-555555555555'; Label = 'Builder agent'; Title = 'Odd tool call'; Severity = 'Medium'; Category = 'Execution'; ServiceSource = 'Security for AI'; DetectionSource = ''; Via = 'Agent entity' },
              [pscustomobject]@{ Timestamp = '2026-10-06T09:00:00Z'; AlertId = 'al4'; CatalogId = ''; AgentKey = 'no-such-agent'; Label = 'Ghost agent'; Title = 'Odd tool call'; Severity = 'Low'; Category = 'Execution'; ServiceSource = 'Security for AI'; DetectionSource = ''; Via = 'Agent entity' })
        }
        $p = New-Pkg 'T_B' 'Beta'; $p.manifestId = '11111111-2222-3333-4444-555555555555'
        $r = @(Get-AgentDefenderAlerts -Packages @($p))
        $b = $r | Where-Object AlertId -eq 'al3'
        $b.Agent | Should -Be 'Beta'; $b.AgentId | Should -Be 'T_B'; $b.InInventory | Should -BeTrue
        $g = $r | Where-Object AlertId -eq 'al4'
        $g.Agent | Should -Be 'Ghost agent'; $g.InInventory | Should -BeFalse
    }
    It 'selects the alerts of a period, at or above a severity, for chosen agents or a text, worst and newest first' {
        $now = Get-Date
        $rows = @((New-AlertRow -Title 'Old high' -Severity 'High' -Time $now.AddDays(-20)), (New-AlertRow -Title 'New low' -Severity 'Low' -Time $now.AddDays(-1)),
                  (New-AlertRow -Title 'New high' -Severity 'High' -Time $now.AddDays(-2)), (New-AlertRow -Title 'Beta medium' -Agent 'Beta' -AgentId 'T_B' -Severity 'Medium' -Time $now.AddDays(-3)),
                  (New-AlertRow -Title 'Unknown' -Agent 'Ghost' -AgentId '' -Severity 'Medium' -Time $now.AddDays(-4)))
        (Select-AgentAlertRows -Rows $rows -Days 30 | ForEach-Object { $_.Title }) | Should -Be @('New high', 'Old high', 'Beta medium', 'Unknown', 'New low')
        (Select-AgentAlertRows -Rows $rows -Days 7 | ForEach-Object { $_.Title }) | Should -Be @('New high', 'Beta medium', 'Unknown', 'New low')
        (Select-AgentAlertRows -Rows $rows -Days 7 -MinSeverity 'Medium' | ForEach-Object { $_.Title }) | Should -Be @('New high', 'Beta medium', 'Unknown')
        (Select-AgentAlertRows -Rows $rows -Days 30 -OnlyIds @('t_b') | ForEach-Object { $_.Title }) | Should -Be @('Beta medium')
        (Select-AgentAlertRows -Rows $rows -Days 30 -Text 'GHOST' | ForEach-Object { $_.Title }) | Should -Be @('Unknown')
        @(Select-AgentAlertRows -Rows $rows -Days 30 -Text '[(*').Count | Should -Be 0
    }
    It 'lists everything known about a Defender alert' {
        $d = @(Get-AgentAlertDetailRows (New-AlertRow -Title 'Jailbreak' -Severity 'High'))
        ($d | Where-Object Item -eq 'Title').Info | Should -Be 'Jailbreak'
        ($d | Where-Object Item -eq 'How it is tied').Info | Should -BeLike '*carries this agent*'
        ($d | Where-Object Item -eq 'In the inventory').Info | Should -Be 'Yes'
        ($d | Where-Object Section -eq 'Where to look').Info | Should -BeLike 'https://security.microsoft.com/alerts/*'
        $g = @(Get-AgentAlertDetailRows (New-AlertRow -Title 'Odd' -Agent 'Ghost' -AgentId ''))
        ($g | Where-Object Item -eq 'In the inventory').Info | Should -BeLike 'No:*'
    }
}

Describe 'MCP access' {
    BeforeAll {
        $script:mail = 'app-mail'; $script:teams = 'app-teams'
        function New-McpScenario {
            param([switch]$IncludeOthers)
            $now = Get-Date
            $pk = @(
                [pscustomobject]@{ id = 'P_A'; displayName = 'Alpha'; agentIdentityId = 'id-a'; platform = 'Not Available'; manifestId = $null; elementTypes = @('AgentMetadatas') },
                [pscustomobject]@{ id = 'P_C'; displayName = 'Studio'; agentIdentityId = 'id-c'; platform = 'Copilot Studio'; manifestId = $null; elementTypes = @() },
                [pscustomobject]@{ id = 'T_B'; displayName = 'Beta Blueprint'; agentIdentityId = $null; platform = 'Not Available'; manifestId = 'bp-b'; elementTypes = @('AgenticUserTemplates') })
            $ids = @{ 'id-a' = [pscustomobject]@{ AppId = 'app-a'; Blueprint = 'bp-a'; Principal = 'bpsp-a' }; 'id-c' = [pscustomobject]@{ AppId = 'app-c'; Blueprint = ''; Principal = '' } }
            $bps = @{ 'T_B' = [pscustomobject]@{ AppId = 'bp-b'; Principal = 'bpsp-b'; Identities = @('id-b1') } }
            $users = @{ 'id-a' = @('u-a'); 'id-b1' = @('u-b1') }
            $clients = @{
                'bpsp-a' = [pscustomobject]@{ Id = 'bpsp-a'; Name = 'Alpha Blueprint'; AppId = 'bp-a'; Type = 'blueprint' }
                'bpsp-b' = [pscustomobject]@{ Id = 'bpsp-b'; Name = 'Beta Blueprint'; AppId = 'bp-b'; Type = 'blueprint' }
                'bpsp-x' = [pscustomobject]@{ Id = 'bpsp-x'; Name = 'Lonely Blueprint'; AppId = 'bp-x'; Type = 'blueprint' }
                'cli'    = [pscustomobject]@{ Id = 'cli'; Name = 'Some CLI'; AppId = 'app-cli'; Type = 'app' }
            }
            $g = { param($c, $app, $name, [string[]]$s, $consent = 'AllPrincipals') [pscustomobject]@{ ClientId = $c; ResourceAppId = $app; ResourceName = $name; Scopes = $s; Consent = $consent } }
            $grants = @(
                (& $g 'bpsp-a' $script:mail 'Work IQ Mail MCP' @('Tools.ListInvoke.All')),
                (& $g 'bpsp-a' $script:AgentToolsAppId 'Agent Tools' @('McpServers.Calendar.All')),
                (& $g 'bpsp-a' $script:teams 'Work IQ Teams MCP' @('Tools.ListInvoke.All')),
                (& $g 'bpsp-b' $script:mail 'Work IQ Mail MCP' @('Tools.ListInvoke.All')),
                (& $g 'cli' $script:AgentToolsAppId 'Agent Tools' @('McpServers.Mail.All') 'Principal'),
                (& $g 'bpsp-x' $script:AgentToolsAppId 'Agent Tools' @('McpServers.Excel.All')))
            $inherit = @{
                'bp-a' = @(@{ resourceAppId = $script:mail; inheritableScopes = @{ kind = 'allAllowed' } }, @{ resourceAppId = $script:AgentToolsAppId; inheritableScopes = @{ kind = 'enumerated'; scopes = @('McpServers.Calendar.All') } })
                'bp-b' = @(@{ resourceAppId = $script:mail; inheritableScopes = @{ kind = 'allAllowed' } })
            }
            $declared = @([pscustomobject]@{ CatalogId = 'p_c'; Agent = 'Studio'; Platform = 'Copilot Studio'; Server = 'Work IQ Mail (Preview)'; Endpoint = '' },
                          [pscustomobject]@{ CatalogId = 'p_a'; Agent = 'Alpha'; Platform = 'Other'; Server = 'Work IQ Word (Preview)'; Endpoint = '' })
            $u = { param($agent, $server, $calls, $c7, $c14, $connects, $daysAgo, [string[]]$tools, [string]$via, $bp = '')
                   [pscustomobject]@{ AgentId = $agent; PlatformAgentId = ''; BlueprintId = $bp; AgentName = ''; Server = $server; Calls = $calls; Calls7 = $c7; Calls14 = $c14; Connects = $connects; Errors = 0
                                      Last = $now.AddDays(-$daysAgo).ToString('o'); LastCall = $(if ($calls) { $now.AddDays(-$daysAgo).ToString('o') }); Tools = $tools; Via = @($via) } }
            $usage = @((& $u 'id-a' 'mcp_MailTools' 4 1 2 0 1 @('SendEmail') 'Agent 365 gateway'),
                       (& $u 'bot-c' 'a365outlookmailmcp' 0 0 0 2 2 @() 'Power Platform connector'),
                       (& $u 'id-b1' 'mcp_MailTools' 1 0 1 0 10 @('CreateDraft') 'Agent 365 gateway' 'bp-b'))
            $apps = @{ mail = [pscustomobject]@{ AppId = $script:mail; Name = 'Work IQ Mail MCP' }; teams = [pscustomobject]@{ AppId = $script:teams; Name = 'Work IQ Teams MCP' }
                       agenttools = [pscustomobject]@{ AppId = $script:AgentToolsAppId; Name = 'Agent Tools' } }
            New-McpAccessRows -Packages $pk -IdentityIds $ids -AgentUsers $users -Grants $grants -Clients $clients -Inherit $inherit -Declared $declared -Usage $usage `
                -KeyMap @{ 'bot-c' = @('p_c') } -ServerApps $apps -Blueprints $bps -IncludeOthers:$IncludeOthers
        }
        function Get-Row { param($Built, $Agent, $Key) @($Built.Rows | Where-Object { $_.Agent -eq $Agent -and $_.ServerKey -eq $Key })[0] }
        function New-RawMcpPolicy {
            param([string]$Name, [string]$State = 'enabled', [string]$App = 'app-mail', [string[]]$Identities = @(), [string[]]$Users = @('None'), [string[]]$AgentUsers = @(), [string[]]$Risk = @())
            @{ id = "id-$Name"; displayName = $Name; state = $State; grantControls = @{ builtInControls = @('block') }
               conditions = @{ agentIdRiskLevels = $Risk; users = @{ includeUsers = $Users; excludeUsers = @() }; agents = $(if ($AgentUsers.Count) { @{ includeAgentUsers = $AgentUsers; excludeAgentUsers = @() } } else { $null }); applications = @{ includeApplications = @($App); excludeApplications = @() }
                               clientApplications = $(if ($Identities.Count) { @{ includeAgentIdServicePrincipals = $Identities } } else { $null }) } }
        }
        function New-McpItem { param([string]$Target = 'On', [string[]]$Users = @('u-a')) [pscustomobject]@{ Agent = 'Alpha'; AgentId = 'P_A'; IdentityId = 'id-a'; AgentUserIds = $Users; Server = 'Work IQ Mail MCP'; ResourceAppId = 'app-mail'; ResourceName = 'Work IQ Mail MCP'; Target = $Target } }
    }

    It 'gives one key to every name a server goes by' {
        foreach ($n in 'Work IQ Mail MCP', 'McpServers.Mail.All', 'mcp_MailTools', 'a365outlookmailmcp', 'Work IQ Mail (Preview)', 'WorkIQMail', 'Microsoft Outlook Mail MCP') { ConvertTo-McpServerKey $n | Should -Be 'mail' -Because $n }
        foreach ($n in 'McpServers.CopilotMCP.All', 'a365copilotchatmcp', 'mcp_M365Copilot', 'Work IQ Copilot MCP') { ConvertTo-McpServerKey $n | Should -Be 'copilot' -Because $n }
        foreach ($n in 'a365memcp', 'Work IQ User (Preview)', 'McpServers.Me.All', 'mcp_MeServer') { ConvertTo-McpServerKey $n | Should -Be 'me' -Because $n }
        ConvertTo-McpServerKey 'Work IQ Calendar MCP Connector' | Should -Be 'calendar'
        ConvertTo-McpServerKey 'McpServers.M365Admin.All' | Should -Be 'admin'
        ConvertTo-McpServerKey 'mcp_ODSPRemoteServer' | Should -Be 'onedrivesharepoint'
        ConvertTo-McpServerKey 'McpServers.OneDriveSharepoint.All' | Should -Be 'onedrivesharepoint'
        ConvertTo-McpServerKey 'JokesMCPServer' | Should -Be 'jokes'
        ConvertTo-McpServerKey 'ext_Learn1 - BYO' | Should -Be 'extlearn1'
        ConvertTo-McpServerKey 'MCP' | Should -Be 'mcp'
    }
    It 'keeps only the MCP scopes of a grant, not the metadata scope' {
        Get-McpScopes 'openid McpServersMetadata.Read.All McpServers.Mail.All Tools.ListInvoke.All User.Read' | Should -Be @('McpServers.Mail.All', 'Tools.ListInvoke.All')
        @(Get-McpScopes 'User.Read McpServersMetadata.Read.All').Count | Should -Be 0
    }
    It 'knows whether a blueprint passes a scope on to its agent identities' {
        $inh = @(@{ resourceAppId = 'app-1'; inheritableScopes = @{ kind = 'allAllowed' } }, @{ resourceAppId = 'app-2'; inheritableScopes = @{ kind = 'enumerated'; scopes = @('A.All') } }, @{ resourceAppId = 'app-3'; inheritableScopes = @{ kind = 'none' } })
        Test-McpInherited -Inherit $inh -ResourceAppId 'APP-1' -Scope 'Any' | Should -BeTrue
        Test-McpInherited -Inherit $inh -ResourceAppId 'app-2' -Scope 'A.All' | Should -BeTrue
        Test-McpInherited -Inherit $inh -ResourceAppId 'app-2' -Scope 'B.All' | Should -BeFalse
        Test-McpInherited -Inherit $inh -ResourceAppId 'app-3' -Scope 'Any' | Should -BeFalse
        Test-McpInherited -Inherit $inh -ResourceAppId 'app-4' -Scope 'Any' | Should -BeFalse
        Test-McpInherited -Inherit $null -ResourceAppId 'app-1' -Scope 'Any' | Should -BeFalse
    }
    It 'joins permissions, set-up servers and calls into one row per agent and server' {
        $b = New-McpScenario
        $m = Get-Row $b 'Alpha' 'mail'
        $m.Permission | Should -Be 'Own'; $m.Granted | Should -BeTrue; $m.Calls30 | Should -Be 4; $m.Calls7 | Should -Be 1; $m.Tools | Should -Be 'SendEmail'; $m.Via | Should -Be 'Agent 365 gateway'
        $m.ResourceAppId | Should -Be 'app-mail'; $m.Server | Should -Be 'Work IQ Mail MCP'; $m.CanBlock | Should -Be ''
        $m.CaKeys | Should -Be @('id-a', 'bpsp-a'); $m.AgentUserIds | Should -Be @('u-a'); $m.PermParts[0] | Should -BeLike 'Blueprint: Tools.ListInvoke.All on Work IQ Mail MCP (inherited)'
        $c = Get-Row $b 'Alpha' 'calendar'
        $c.Permission | Should -Be 'Shared'; $c.Granted | Should -BeTrue; $c.Server | Should -Be 'Calendar'; $c.CanBlock | Should -BeLike '*only through the shared permission*'
        $t = Get-Row $b 'Alpha' 'teams'
        $t.Permission | Should -Be 'Blueprint only'; $t.Granted | Should -BeFalse; $t.PermParts[0] | Should -BeLike '*not inherited*'
        $s = Get-Row $b 'Alpha' 'agenttools'
        $s.Server | Should -Be 'Agent Tools (shared permission)'; $s.Covers | Should -Be 'Calendar'; $s.ResourceAppId | Should -Be $script:AgentToolsAppId; $s.CanBlock | Should -Be ''
        $w = Get-Row $b 'Alpha' 'word'
        $w.Declared | Should -BeTrue; $w.Permission | Should -Be 'None found'
    }
    It 'counts a blueprint package and the identities made from it, and targets the blueprint principal' {
        $r = Get-Row (New-McpScenario) 'Beta Blueprint' 'mail'
        $r.Kind | Should -Be 'Agent'; $r.Platform | Should -Be 'A365 SDK blueprint'; $r.IdentityKind | Should -Be 'Blueprint'
        $r.IdentityId | Should -Be 'bpsp-b'; $r.CaKeys | Should -Be @('bpsp-b'); $r.AgentUserIds | Should -Be @('u-b1')
        $r.Granted | Should -BeTrue; $r.Calls30 | Should -Be 1; $r.CanBlock | Should -Be ''
    }
    It 'refuses Copilot Studio connectors, apps and blueprints that are not catalog agents, with the reason' {
        $s = Get-Row (New-McpScenario) 'Studio' 'mail'
        $s.Declared | Should -BeTrue; $s.Connects | Should -Be 2; $s.Calls30 | Should -Be 0; $s.CanBlock | Should -BeLike '*Power Platform connector*'
        $o = New-McpScenario -IncludeOthers
        $cli = Get-Row $o 'Some CLI' 'mail'
        $cli.Kind | Should -Be 'App, not an agent'; $cli.CanBlock | Should -BeLike 'An application*'; $cli.PermParts[0] | Should -BeLike '*for one user*'
        (Get-Row $o 'Lonely Blueprint' 'excel').Kind | Should -Be 'Blueprint, not in the catalog'
        @((New-McpScenario).Rows | Where-Object { $_.Kind -ne 'Agent' }).Count | Should -Be 0
    }
    It 'filters a period: permissions not used, servers used, and blocked ones, with a note on each' {
        $rows = @((New-McpScenario).Rows)
        $unused = @(Select-McpAccessRows -Rows $rows -Days 30 -Show Unused | ForEach-Object { "$($_.Agent)|$($_.ServerKey)" })
        $unused | Should -Contain 'Alpha|calendar'; $unused | Should -Not -Contain 'Alpha|mail'; $unused | Should -Not -Contain 'Alpha|teams'
        $used7 = @(Select-McpAccessRows -Rows $rows -Days 7 -Show Used | ForEach-Object { "$($_.Agent)|$($_.ServerKey)" })
        $used7 | Should -Contain 'Alpha|mail'; $used7 | Should -Contain 'Studio|mail'; $used7 | Should -Not -Contain 'Beta Blueprint|mail'
        (Get-Row ([pscustomobject]@{ Rows = $rows }) 'Alpha' 'mail').Calls | Should -Be 1
        (Get-Row ([pscustomobject]@{ Rows = $rows }) 'Studio' 'mail').Note | Should -BeLike '*Connected but called no tool*Power Platform connector*'
        (Get-Row ([pscustomobject]@{ Rows = $rows }) 'Alpha' 'teams').Note | Should -BeLike '*does not pass it to the agent*'
        @(Select-McpAccessRows -Rows $rows -Show Blocked).Count | Should -Be 0
        @(Select-McpAccessRows -Rows $rows -Text 'TEAMS').Count | Should -Be 1
        $s = Get-McpAccessSummary -Rows @(Select-McpAccessRows -Rows $rows -Days 30) -Days 30
        $s.Agents | Should -Be 3; $s.Granted | Should -Be 3; $s.GrantedUsed | Should -Be 2; $s.Unused | Should -Be 1; $s.Connectors | Should -Be 1
    }
    It 'reads whether Conditional Access blocks an agent from a server, for its identity and its agent user accounts' {
        $idOn = New-RawMcpPolicy -Name 'ids on' -Identities @('BPSP-A')
        $usersReport = New-RawMcpPolicy -Name 'users report' -State 'enabledForReportingButNotEnforced' -AgentUsers @('u-a')
        $usersOn = New-RawMcpPolicy -Name 'users on' -AgentUsers @('All')
        $state = { param($p, [string[]]$users = @('u-a')) Get-McpBlockState -Policies $p -AppId 'app-mail' -IdentityKeys @('id-a', 'bpsp-a') -AgentUserIds $users }
        $s = & $state @($idOn, $usersReport)
        $s.Kind | Should -Be 'Partly blocked'; $s.Identity | Should -Be 'On'; $s.Users | Should -Be 'Report-only'; $s.Policies.Count | Should -Be 2
        (& $state @($idOn, $usersOn)).Kind | Should -Be 'Blocked'
        (& $state @($idOn) @()).Kind | Should -Be 'Blocked'
        (& $state @($usersReport)).Kind | Should -Be 'Report-only'
        (& $state @((New-RawMcpPolicy -Name 'risk' -Identities @('id-a') -Risk @('high')), (New-RawMcpPolicy -Name 'other app' -App 'app-x' -Identities @('id-a')), (New-RawMcpPolicy -Name 'off' -State 'disabled' -Identities @('id-a')))).Kind | Should -Be ''
        (& $state @($idOn) @('u-a', 'u-b')).Kind | Should -Be 'Partly blocked'
        (& $state @($idOn, (New-RawMcpPolicy -Name 'old token' -Users @('AllAgentIdUsers')))).Kind | Should -Be 'Blocked'
    }
    It 'does not treat a policy that names an agent user account under Users as a block: Entra does not apply those to agent users' {
        $s = Get-McpBlockState -Policies @(New-RawMcpPolicy -Name 'named under users' -Users @('u-a')) -AppId 'app-mail' -IdentityKeys @('id-a') -AgentUserIds @('u-a')
        $s.Kind | Should -Be ''; $s.Users | Should -Be ''
    }
    It 'builds the policy body for agent identities and for agent user accounts' {
        $i = New-McpBlockPolicyBody -AppId 'app-mail' -ResourceName 'Work IQ Mail MCP' -Subject Identities -Ids @('id-a') -Mode 'Report-only'
        $i.displayName | Should -Be 'Agent365 Bulk Actions: block MCP server Work IQ Mail MCP for agent identities (report-only)'
        $i.state | Should -Be 'enabledForReportingButNotEnforced'; $i.conditions.users.includeUsers | Should -Be @('None')
        $i.conditions.clientApplications.includeAgentIdServicePrincipals | Should -Be @('id-a'); $i.conditions.applications.includeApplications | Should -Be @('app-mail')
        $i.grantControls.builtInControls | Should -Be @('block')
        $u = New-McpBlockPolicyBody -AppId 'app-mail' -ResourceName 'Work IQ Mail MCP' -Subject Users -Ids @('u-a') -Mode On
        $u.displayName | Should -Be 'Agent365 Bulk Actions: block MCP server Work IQ Mail MCP for agent user accounts'; $u.state | Should -Be 'enabled'
        $u.conditions.Contains('clientApplications') | Should -BeFalse; $u.conditions.users.includeUsers | Should -Be @('None'); $u.conditions.agents.includeAgentUsers | Should -Be @('u-a')
        (Get-McpBlockSubjectIds -Policy $u -Subject Users) | Should -Be @('u-a')
        (Get-McpBlockSubjectIds -Policy (New-RawMcpPolicy -Name 'old' -Users @('u-old')) -Subject Users) | Should -Be @('u-old')
        (New-McpBlockPolicyBody -AppId 'a' -ResourceName 'n' -Subject Users -Ids @('u') -Mode On -ConditionsOnly).Keys | Should -Be @('conditions')
        $raw = @((New-RawMcpPolicy -Name ($script:McpBlockPrefix + 'x for agent identities') -Identities @('id-a')), (New-RawMcpPolicy -Name ($script:McpBlockPrefix + 'x for agent user accounts') -AgentUsers @('u-a')), (New-RawMcpPolicy -Name 'made by hand' -Identities @('id-a')))
        (Find-McpBlockPolicy -Policies $raw -AppId 'APP-MAIL' -Subject Identities -Mode On).displayName | Should -BeLike '*identities'
        (Find-McpBlockPolicy -Policies $raw -AppId 'app-mail' -Subject Users -Mode On).displayName | Should -BeLike '*user accounts'
        Find-McpBlockPolicy -Policies $raw -AppId 'app-mail' -Subject Identities -Mode 'Report-only' | Should -BeNullOrEmpty
    }
    Context 'writing the block policies' {
        BeforeEach {
            Mock Write-Host { }
            Mock Export-ActionLog { }
            Mock Test-Proceed { $true }
            $script:writes = @()
            Mock Invoke-Graph { $script:writes += , [pscustomobject]@{ Method = $Method; Uri = $Uri; Body = $(if ($Body) { $Body | ConvertFrom-Json }) }; if ($Method -eq 'POST') { @{ id = 'new'; displayName = ($Body | ConvertFrom-Json).displayName } } }
        }
        It 'creates one policy for the identity and one for its agent user accounts' {
            Mock Get-CaPoliciesRaw { @() }
            $r = @(Invoke-McpBlockChange -Items @(New-McpItem) -PassThru)
            $r[0].Result | Should -Be 'Done'; $r[0].Action | Should -Be 'blockmcp'; $r[0].Mode | Should -Be 'On'; $r[0].WasMode | Should -Be ''; $r[0].AgentUserIds | Should -Be 'u-a'
            $r[0].Policies | Should -BeLike '*for agent identities*for agent user accounts*'
            @($script:writes | Where-Object Method -eq 'POST').Count | Should -Be 2
            ($script:writes | Where-Object { $_.Body.displayName -like '*identities' }).Body.conditions.clientApplications.includeAgentIdServicePrincipals | Should -Be @('id-a')
            ($script:writes | Where-Object { $_.Body.displayName -like '*user accounts' }).Body.conditions.agents.includeAgentUsers | Should -Be @('u-a')
        }
        It 'moves an agent from report-only to on, keeping the other agents and deleting a policy left empty' {
            Mock Get-CaPoliciesRaw { @(
                (New-RawMcpPolicy -Name ($script:McpBlockPrefix + 'Work IQ Mail MCP for agent identities (report-only)') -State 'enabledForReportingButNotEnforced' -Identities @('id-a', 'id-z')),
                (New-RawMcpPolicy -Name ($script:McpBlockPrefix + 'Work IQ Mail MCP for agent user accounts (report-only)') -State 'enabledForReportingButNotEnforced' -Users @('u-a'))) }
            $r = @(Invoke-McpBlockChange -Items @(New-McpItem) -PassThru)
            $r[0].Result | Should -Be 'Done'; $r[0].WasMode | Should -Be 'Report-only'
            @($script:writes | Where-Object Method -eq 'POST').Count | Should -Be 2
            $patch = @($script:writes | Where-Object Method -eq 'PATCH')
            $patch.Count | Should -Be 1; $patch[0].Body.conditions.clientApplications.includeAgentIdServicePrincipals | Should -Be @('id-z')
            @($script:writes | Where-Object Method -eq 'DELETE').Count | Should -Be 1
        }
        It 'skips an agent already blocked in that mode and writes nothing' {
            Mock Get-CaPoliciesRaw { @((New-RawMcpPolicy -Name ($script:McpBlockPrefix + 'm for agent identities') -Identities @('ID-A')), (New-RawMcpPolicy -Name ($script:McpBlockPrefix + 'm for agent user accounts') -Users @('u-a'))) }
            $r = @(Invoke-McpBlockChange -Items @(New-McpItem) -PassThru)
            $r[0].Result | Should -Be 'Skipped'; $r[0].Error | Should -Be 'Already blocked.'
            $script:writes.Count | Should -Be 0
        }
        It 'removes a block by deleting a policy that no longer names anyone, and leaves policies made by hand alone' {
            Mock Get-CaPoliciesRaw { @((New-RawMcpPolicy -Name ($script:McpBlockPrefix + 'm for agent identities') -Identities @('id-a')), (New-RawMcpPolicy -Name 'made by hand' -Identities @('id-a'))) }
            $r = @(Invoke-McpBlockChange -Items @(New-McpItem -Target '' -Users @()) -PassThru)
            $r[0].Result | Should -Be 'Done'; $r[0].Action | Should -Be 'unblockmcp'; $r[0].Mode | Should -Be 'Removed'; $r[0].WasMode | Should -Be 'On'
            $script:writes.Count | Should -Be 1; $script:writes[0].Method | Should -Be 'DELETE'; $script:writes[0].Uri | Should -BeLike '*/id-Agent365 Bulk Actions*'
            Mock Get-CaPoliciesRaw { @((New-RawMcpPolicy -Name 'made by hand' -Identities @('id-a'))) }
            $script:writes = @()
            (@(Invoke-McpBlockChange -Items @(New-McpItem -Target '' -Users @()) -PassThru))[0].Error | Should -BeLike 'Not in a block policy made by this tool*'
            $script:writes.Count | Should -Be 0
        }
        It 'records a refusal with the permission and role it needs, and changes nothing under -WhatIf' {
            Mock Get-CaPoliciesRaw { @() }
            Mock Invoke-Graph { throw 'Forbidden' }
            $r = @(Invoke-McpBlockChange -Items @(New-McpItem) -PassThru)
            $r[0].Result | Should -Be 'Failed'; $r[0].Error | Should -BeLike '*Policy.ReadWrite.ConditionalAccess*Conditional Access Administrator*'
            Mock Test-Proceed { $false }
            (@(Invoke-McpBlockChange -Items @(New-McpItem) -PassThru))[0].Result | Should -Be 'WhatIf'
        }
        It 'skips an item with no identity or no application for the server' {
            Mock Get-CaPoliciesRaw { @() }
            $it = New-McpItem; $it.ResourceAppId = ''
            (@(Invoke-McpBlockChange -Items @($it) -PassThru))[0].Result | Should -Be 'Skipped'
            $script:writes.Count | Should -Be 0
        }
    }
    It 'turns a log back into the changes that undo it' {
        $log = @([pscustomobject]@{ Result = 'Done'; Action = 'blockmcp'; Agent = 'Alpha'; AgentId = 'P_A'; IdentityId = 'id-a'; AgentUserIds = 'u-a;u-b'; Server = 'Work IQ Mail MCP'; ResourceAppId = 'app-mail'; ResourceName = 'Work IQ Mail MCP'; Mode = 'On'; WasMode = 'Report-only' },
                 [pscustomobject]@{ Result = 'Done'; Action = 'unblockmcp'; Agent = 'Alpha'; AgentId = 'P_A'; IdentityId = 'id-a'; AgentUserIds = ''; Server = 'Agent Tools'; ResourceAppId = 'x'; ResourceName = 'Agent Tools'; Mode = 'Removed'; WasMode = 'On' },
                 [pscustomobject]@{ Result = 'Failed'; Action = 'blockmcp'; Agent = 'Beta' })
        $u = @(ConvertTo-McpUndoItems $log)
        $u.Count | Should -Be 2
        $u[0].Target | Should -Be 'Report-only'; $u[0].AgentUserIds | Should -Be @('u-a', 'u-b')
        $u[1].Target | Should -Be 'On'; @($u[1].AgentUserIds).Count | Should -Be 0
    }
    It 'prepares a block for a server the agent has not used yet' {
        $b = New-McpScenario
        $report = [pscustomobject]@{ Rows = $b.Rows; Agents = $b.Agents; Policies = @()
                                     ServerApps = @{ teams = [pscustomobject]@{ AppId = 'app-teams'; Name = 'Work IQ Teams MCP' }; agenttools = [pscustomobject]@{ AppId = $script:AgentToolsAppId; Name = 'Agent Tools' } } }
        $pk = @([pscustomobject]@{ id = 'P_C'; displayName = 'Studio' })
        $r = @(Resolve-McpBlockRows -Report $report -Packages $pk -Servers @('Teams', 'Agent Tools', 'Nowhere'))
        $r.Count | Should -Be 3
        $r[0].ResourceAppId | Should -Be 'app-teams'; $r[0].Server | Should -Be 'Work IQ Teams MCP'
        $r[1].ServerKey | Should -Be 'agenttools'
        $r[2].CanBlock | Should -Not -BeNullOrEmpty
        $r[0].CanBlock | Should -BeLike '*Power Platform*'
    }
    It 'explains a row in the detail pane' {
        $d = @(Get-McpAccessDetailRows (Get-Row (New-McpScenario) 'Beta Blueprint' 'mail'))
        ($d | Where-Object Item -eq 'Blueprint principal').Info | Should -BeLike 'bpsp-b (a block on it covers every agent identity*'
        ($d | Where-Object Item -eq 'Entra application').Info | Should -Be 'Work IQ Mail MCP (app-mail)'
        ($d | Where-Object Item -eq 'Can this tool block it').Info | Should -BeLike 'Yes:*'
    }
}

Describe 'MCP permissions' {
    BeforeAll {
        # Ids are GUIDs because the writer refuses anything else; the last block of digits names what each one is.
        $script:p = @{
            idA = '0000000a-0000-0000-0000-000000000001'; idB = '0000000b-0000-0000-0000-000000000001'; idC = '0000000c-0000-0000-0000-000000000001'
            idD1 = '0000000d-0000-0000-0000-000000000001'; idD2 = '0000000d-0000-0000-0000-000000000002'; idE1 = '0000000e-0000-0000-0000-000000000001'
            bpA = '0000000a-0000-0000-0000-0000000000b0'; bpS = '00000005-0000-0000-0000-0000000000b0'; bpD = '0000000d-0000-0000-0000-0000000000b0'
            spA = '0000000a-0000-0000-0000-0000000005b0'; spS = '00000005-0000-0000-0000-0000000005b0'; spD = '0000000d-0000-0000-0000-0000000005b0'
            mailApp = '16b1878d-62c7-4009-aa25-68989d63bbad'; teamsApp = 'ce5029ee-c1d3-45c0-bdcc-efb5a4245687'; calApp = '910333d2-47e9-43ca-981f-6df2f4531ef4'
            mailSp = '00000111-0000-0000-0000-000000000005'; teamsSp = '00000222-0000-0000-0000-000000000005'; toolsSp = '00000333-0000-0000-0000-000000000005'; calSp = '00000444-0000-0000-0000-000000000005'
            uD2 = '0000000d-0000-0000-0000-0000000000c2'
            objA = '0000000a-0000-0000-0000-0000000000a0'; objS = '00000005-0000-0000-0000-0000000000a0'; objD = '0000000d-0000-0000-0000-0000000000a0'
        }
        # Alpha: own identity (own grant on Mail) and a blueprint only it uses (shared scopes). Bravo and Charlie: two identities of
        # one blueprint, whose catalog entry Echo owns a third identity. Delta: a blueprint entry with two identities, its own.
        function New-PermReport {
            $p = $script:p
            $pk = @(
                [pscustomobject]@{ id = 'P_A'; displayName = 'Alpha'; agentIdentityId = $p.idA; platform = 'Not Available'; manifestId = $null; elementTypes = @() },
                [pscustomobject]@{ id = 'P_B'; displayName = 'Bravo'; agentIdentityId = $p.idB; platform = 'Not Available'; manifestId = $null; elementTypes = @() },
                [pscustomobject]@{ id = 'P_C'; displayName = 'Charlie'; agentIdentityId = $p.idC; platform = 'Not Available'; manifestId = $null; elementTypes = @() },
                [pscustomobject]@{ id = 'T_D'; displayName = 'Delta'; agentIdentityId = $null; platform = 'Not Available'; manifestId = $p.bpD; elementTypes = @('AgenticUserTemplates') },
                [pscustomobject]@{ id = 'T_E'; displayName = 'Echo'; agentIdentityId = $null; platform = 'Not Available'; manifestId = $p.bpS; elementTypes = @('AgenticUserTemplates') })
            $ids = @{ $p.idA = [pscustomobject]@{ AppId = 'x'; Blueprint = $p.bpA; Principal = $p.spA }; $p.idB = [pscustomobject]@{ AppId = 'x'; Blueprint = $p.bpS; Principal = $p.spS }
                      $p.idC = [pscustomobject]@{ AppId = 'x'; Blueprint = $p.bpS; Principal = $p.spS } }
            $bps = @{ 'T_D' = [pscustomobject]@{ AppId = $p.bpD; Principal = $p.spD; Identities = @($p.idD1, $p.idD2) }
                      'T_E' = [pscustomobject]@{ AppId = $p.bpS; Principal = $p.spS; Identities = @($p.idB, $p.idC, $p.idE1) } }
            $users = @{ $p.idA = @('u-a'); $p.idB = @('u-b'); $p.idD1 = @('u-d1'); $p.idD2 = @($p.uD2); $p.idE1 = @('u-e1') }
            $cl = { param($id, $name, $type) [pscustomobject]@{ Id = $id; Name = $name; AppId = ''; Type = $type } }
            $clients = @{ $p.spA = (& $cl $p.spA 'Alpha Blueprint' 'blueprint'); $p.spS = (& $cl $p.spS 'Shared Blueprint' 'blueprint'); $p.spD = (& $cl $p.spD 'Delta Blueprint' 'blueprint')
                          $p.idA = (& $cl $p.idA 'Alpha Identity' 'identity'); $p.idD1 = (& $cl $p.idD1 'Delta One' 'identity'); $p.idD2 = (& $cl $p.idD2 'Delta Two' 'identity') }
            $gr = { param($id, $client, $sp, $app, $name, $scope, $consent = 'AllPrincipals', $principal = '')
                    [pscustomobject]@{ Id = $id; ClientId = $client; ResourceId = $sp; ResourceAppId = $app; ResourceName = $name; PrincipalId = $principal; Scopes = @(Get-McpScopes $scope); Scope = $scope; Consent = $consent } }
            $grants = @(
                (& $gr 'grantA1' $p.idA $p.mailSp $p.mailApp 'Work IQ Mail MCP' 'Tools.ListInvoke.All'),
                (& $gr 'grantA2' $p.spA $p.toolsSp $script:AgentToolsAppId 'Agent Tools' ' openid McpServers.Calendar.All McpServers.Mail.All McpServersMetadata.Read.All'),
                (& $gr 'grantS1' $p.spS $p.teamsSp $p.teamsApp 'Work IQ Teams MCP' 'Tools.ListInvoke.All'),
                (& $gr 'grantS2' $p.spS $p.toolsSp $script:AgentToolsAppId 'Agent Tools' 'McpServers.Excel.All McpServers.Word.All'),
                (& $gr 'grantD1' $p.spD $p.mailSp $p.mailApp 'Work IQ Mail MCP' 'Tools.ListInvoke.All User.Read'),
                (& $gr 'grantD2' $p.idD1 $p.teamsSp $p.teamsApp 'Work IQ Teams MCP' 'Tools.ListInvoke.All'),
                (& $gr 'grantD3' $p.idD2 $p.mailSp $p.mailApp 'Work IQ Mail MCP' 'Tools.ListInvoke.All' 'Principal' $p.uD2))
            $inherit = @{
                $p.bpA = @(@{ resourceAppId = $script:AgentToolsAppId; inheritableScopes = @{ kind = 'allAllowed' } })
                $p.bpS = @(@{ resourceAppId = $p.teamsApp; inheritableScopes = @{ kind = 'allAllowed' } }, @{ resourceAppId = $script:AgentToolsAppId; inheritableScopes = @{ kind = 'enumerated'; scopes = @('McpServers.Excel.All') } })
                $p.bpD = @(@{ resourceAppId = $p.mailApp; inheritableScopes = @{ kind = 'allAllowed' } })
            }
            $apps = @{ mail = [pscustomobject]@{ AppId = $p.mailApp; Name = 'Work IQ Mail MCP' }; teams = [pscustomobject]@{ AppId = $p.teamsApp; Name = 'Work IQ Teams MCP' }
                       calendar = [pscustomobject]@{ AppId = $p.calApp; Name = 'Work IQ Calendar MCP' }; agenttools = [pscustomobject]@{ AppId = $script:AgentToolsAppId; Name = 'Agent Tools' } }
            $built = New-McpAccessRows -Packages $pk -IdentityIds $ids -AgentUsers $users -Grants $grants -Clients $clients -Inherit $inherit -ServerApps $apps -Blueprints $bps
            [pscustomobject]@{ Rows = $built.Rows; Agents = $built.Agents; ServerApps = $apps; Policies = @(); Grants = $grants; Clients = $clients; Inherit = $inherit
                               IdentityIds = $ids; AgentUsers = $users; Packages = $pk }
        }
        function New-PermContext {
            param([object]$Report, [string[]]$AgentIds = @('P_A', 'P_B', 'P_C', 'T_D', 'T_E'))
            Get-McpPermissionContext -Report $Report -Catalog $Report.Packages -AgentIds $AgentIds
        }
        function Get-PermRow {
            param($Report, $Agent, $Key)
            $r = @($Report.Rows | Where-Object { $_.Agent -eq $Agent -and $_.ServerKey -eq $Key })[0]
            if (-not $r) { $pkg = @($Report.Packages | Where-Object { $_.displayName -eq $Agent }); $r = @(Resolve-McpBlockRows -Report $Report -Packages $pkg -Servers @($Key))[0] }
            $r
        }
        function New-Sp { param($id, $app, $name, [string[]]$scopes = @('Tools.ListInvoke.All')) [pscustomobject]@{ id = $id; appId = $app; displayName = $name; oauth2PermissionScopes = @($scopes | ForEach-Object { [pscustomobject]@{ value = $_ } }) } }
    }
    BeforeEach {
        $p = $script:p
        $o = { param($id, $name) [pscustomobject]@{ Id = $id; Name = $name } }
        $script:made = @{ $p.bpA = @(& $o $p.idA 'Alpha Identity'); $p.bpS = @((& $o $p.idB 'Bravo Identity'), (& $o $p.idC 'Charlie Identity'), (& $o $p.idE1 'Echo One')); $p.bpD = @((& $o $p.idD1 'Delta One'), (& $o $p.idD2 'Delta Two')) }
        $script:sps = @{ $p.mailApp = (New-Sp $p.mailSp $p.mailApp 'Work IQ Mail MCP'); $p.teamsApp = (New-Sp $p.teamsSp $p.teamsApp 'Work IQ Teams MCP'); $p.calApp = (New-Sp $p.calSp $p.calApp 'Work IQ Calendar MCP') }
        $script:objs = @{ $p.bpA = $p.objA; $p.bpS = $p.objS; $p.bpD = $p.objD }
        Mock Get-BlueprintIdentities { $script:made }
        Mock Get-ServicePrincipalsByAppId { $script:sps }
        Mock Get-BlueprintObjectIds { $script:objs }
    }

    It 'takes out and adds MCP scopes only, keeping every other scope and its order' {
        Edit-McpScope -Scope ' openid McpServers.Mail.All User.Read McpServers.Calendar.All' -Remove 'mcpservers.mail.all', 'User.Read' | Should -Be 'openid User.Read McpServers.Calendar.All'
        Edit-McpScope -Scope 'User.Read' -Add 'Tools.ListInvoke.All', 'Directory.ReadWrite.All', 'tools.listinvoke.all' | Should -Be 'User.Read Tools.ListInvoke.All'
        Edit-McpScope -Scope 'Tools.ListInvoke.All' -Remove 'Tools.ListInvoke.All' | Should -Be ''
        Edit-McpScope -Add 'McpServers.Mail.All McpServers.Me.All', 'McpServersMetadata.Read.All' | Should -Be 'McpServers.Mail.All McpServers.Me.All'
        Test-OneMcpScope 'McpServers.Mail.All' | Should -BeTrue
        foreach ($s in 'Tools.ListInvoke.All Directory.ReadWrite.All', 'Directory.ReadWrite.All', 'McpServersMetadata.Read.All', '', ' Tools.ListInvoke.All') { Test-OneMcpScope $s | Should -BeFalse -Because "'$s'" }
        ConvertTo-McpRequestKey 'Agent Tools' | Should -Be 'agenttools'
        ConvertTo-McpRequestKey 'Work IQ Mail MCP' | Should -Be 'mail'
    }

    It 'reads what a blueprint passes on, by type or by kind, and treats a missing entry as nothing' {
        $inh = @(@{ resourceAppId = 'APP-1'; inheritableScopes = @{ '@odata.type' = '#microsoft.graph.allAllowedScopes'; kind = 'allAllowed' } },
                 @{ resourceAppId = 'app-2'; inheritableScopes = @{ kind = 'enumerated'; scopes = @('A.All', 'B.All') } },
                 @{ resourceAppId = 'app-3'; inheritableScopes = @{ '@odata.type' = '#microsoft.graph.noScopes' } })
        (Get-InheritPattern -Inherit $inh -ResourceAppId 'app-1').Kind | Should -Be 'allAllowed'
        $e = Get-InheritPattern -Inherit $inh -ResourceAppId 'app-2'
        $e.Kind | Should -Be 'enumerated'; $e.Scopes | Should -Be @('A.All', 'B.All'); $e.Present | Should -BeTrue
        (Get-InheritPattern -Inherit $inh -ResourceAppId 'app-3').Kind | Should -Be 'noScopes'
        $none = Get-InheritPattern -Inherit $inh -ResourceAppId 'app-4'
        $none.Kind | Should -Be 'noScopes'; $none.Present | Should -BeFalse
    }

    It 'takes scopes out of an inheritance and puts them back, MCP scopes only' {
        $all = [pscustomobject]@{ Kind = 'allAllowed'; Scopes = @() }
        $r = Edit-InheritPattern -Pattern $all -Remove 'McpServers.Mail.All', 'User.Read' -Held 'McpServers.Mail.All', 'McpServersMetadata.Read.All', 'User.Read'
        $r.Kind | Should -Be 'enumerated'; $r.Scopes | Should -Be @('McpServersMetadata.Read.All', 'User.Read')
        (Edit-InheritPattern -Pattern ([pscustomobject]@{ Kind = 'enumerated'; Scopes = @('Tools.ListInvoke.All') }) -Remove 'Tools.ListInvoke.All').Kind | Should -Be 'noScopes'
        $back = Edit-InheritPattern -Pattern ([pscustomobject]@{ Kind = 'noScopes'; Scopes = @() }) -Add 'Tools.ListInvoke.All', 'Directory.ReadWrite.All'
        $back.Kind | Should -Be 'enumerated'; $back.Scopes | Should -Be @('Tools.ListInvoke.All')
        (Edit-InheritPattern -Pattern $all -Add 'Tools.ListInvoke.All').Kind | Should -Be 'allAllowed'
    }

    It 'writes an inheritance to the log and reads back only what the tool writes' {
        ConvertTo-InheritPatternJson ([pscustomobject]@{ Kind = 'enumerated'; Scopes = @('McpServers.Mail.All') }) | Should -Be '{"kind":"enumerated","scopes":["McpServers.Mail.All"]}'
        ConvertTo-InheritPatternJson ([pscustomobject]@{ Kind = 'allAllowed'; Scopes = @() }) | Should -Be '{"kind":"allAllowed"}'
        (ConvertFrom-InheritPatternJson '{"kind":"enumerated","scopes":["McpServers.Mail.All"]}').Scopes | Should -Be @('McpServers.Mail.All')
        foreach ($bad in 'not json', '{"kind":"everything"}', '{"kind":"enumerated","scopes":[]}', '{"kind":"noScopes","scopes":["A"]}', '{"kind":"enumerated","scopes":["a b"]}', '') {
            ConvertFrom-InheritPatternJson $bad | Should -BeNullOrEmpty -Because $bad
        }
        (New-InheritPatternBody ([pscustomobject]@{ Kind = 'enumerated'; Scopes = @('A.All') })) | Should -Be '{"inheritableScopes":{"@odata.type":"microsoft.graph.enumeratedScopes","scopes":["A.All"]}}'
        (New-InheritPatternBody ([pscustomobject]@{ Kind = 'noScopes'; Scopes = @() })) | Should -Be '{"inheritableScopes":{"@odata.type":"microsoft.graph.noScopes"}}'
        (New-InheritPatternBody ([pscustomobject]@{ Kind = 'allAllowed'; Scopes = @() })) | Should -Be '{"inheritableScopes":{"@odata.type":"microsoft.graph.allAllowedScopes"}}'
    }

    It 'grants by passing a scope on again when the blueprint holds it and only this agent uses the blueprint' {
        $r = New-PermReport
        $r.Inherit[$p.bpD] = @(@{ resourceAppId = $p.mailApp; inheritableScopes = @{ '@odata.type' = '#microsoft.graph.enumeratedScopes'; kind = 'enumerated'; scopes = @('User.Read') } })
        $c = @(New-McpPermissionPlan -Context (New-PermContext $r) -GrantRows @(Get-PermRow $r 'Delta' 'mail'))
        $c.Count | Should -Be 1
        $c[0].Change | Should -Be 'Grant'; $c[0].Via | Should -Be 'inheritance'; $c[0].Lever | Should -Be 'Blueprint inheritance'; $c[0].ClientName | Should -Be 'Delta Blueprint'
        $c[0].PatternAfter | Should -Be '{"kind":"enumerated","scopes":["User.Read","Tools.ListInvoke.All"]}'; $c[0].Effect | Should -Be 'Passed on by the blueprint again'
        (Get-McpPlanScopes $c) | Should -Be @('AgentIdentityBlueprint.ReadWrite.All')
        $r.Inherit[$p.bpS] = @(@{ resourceAppId = $p.teamsApp; inheritableScopes = @{ '@odata.type' = '#microsoft.graph.noScopes' } })
        $b = @(New-McpPermissionPlan -Context (New-PermContext $r) -GrantRows @(Get-PermRow $r 'Bravo' 'teams'))
        $b[0].Via | Should -Be 'grant'; $b[0].ClientId | Should -Be $p.idB
    }

    It 'knows who holds each agent''s permissions and who else uses its blueprint' {
        $c = New-PermContext (New-PermReport)
        $c.Holders['P_A'].Identities | Should -Be @($p.idA); $c.Holders['P_A'].Principal | Should -Be $p.spA; @($c.Holders['P_A'].Others).Count | Should -Be 0
        $c.Holders['P_B'].Others | Should -Be @('Charlie', 'Echo')
        $c.Holders['T_D'].Identities | Should -Be @($p.idD1, $p.idD2); $c.Holders['T_D'].Principal | Should -Be $p.spD; @($c.Holders['T_D'].Others).Count | Should -Be 0
        $c.Holders['T_E'].Identities | Should -Be @($p.idE1); $c.Holders['T_E'].Others | Should -Be @('Bravo', 'Charlie')
        $c.ResourceSps[$p.teamsApp].id | Should -Be $p.teamsSp
        $script:made = @{ $p.bpA = $null }
        (New-PermContext (New-PermReport) -AgentIds 'P_A').Holders['P_A'].Others | Should -BeLike '*could not be read*'
    }

    It 'names an identity of the blueprint that no catalog agent owns as one more user of it' {
        $r = New-PermReport
        $r.Packages = @($r.Packages | Where-Object { $_.id -ne 'T_E' })
        (Get-McpPermissionContext -Report $r -Catalog $r.Packages -AgentIds 'P_B').Holders['P_B'].Others | Should -Be @('Charlie', 'Echo One (an agent identity not in the catalog)')
    }

    It 'removes the agent identity''s own grant, and stops a blueprint only this agent uses from passing the scope on' {
        $r = New-PermReport
        $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'mail'))
        $plan.Count | Should -Be 2
        $own = $plan | Where-Object { $_.GrantId -eq 'grantA1' }
        $own.Change | Should -Be 'Remove'; $own.Via | Should -Be 'grant'; $own.Lever | Should -Be 'Agent identity grant'; $own.ClientKind | Should -Be 'identity'; $own.Scope | Should -Be 'Tools.ListInvoke.All'
        $own.ScopeAfter | Should -Be ''; $own.Effect | Should -BeLike '*deleted*'
        $bp = $plan | Where-Object { $_.Via -eq 'inheritance' }
        $bp.Lever | Should -Be 'Blueprint inheritance'; $bp.Scope | Should -Be 'McpServers.Mail.All'; $bp.ClientName | Should -Be 'Alpha Blueprint'
        $bp.BlueprintAppId | Should -Be $p.bpA; $bp.BlueprintObjectId | Should -Be $p.objA; $bp.ResourceAppId | Should -Be $script:AgentToolsAppId; $bp.ClientId | Should -Be $p.spA
        $bp.PatternBefore | Should -Be '{"kind":"allAllowed"}'
        $bp.PatternAfter | Should -Be '{"kind":"enumerated","scopes":["openid","McpServers.Calendar.All","McpServersMetadata.Read.All"]}'
        $bp.Why | Should -BeLike '*keeps its own grant*only this agent*'
    }

    It 'takes the scope out of the blueprint''s own grant only when asked' {
        $r = New-PermReport
        $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'mail') -FromBlueprintGrant)
        $bp = $plan | Where-Object { $_.GrantId -eq 'grantA2' }
        $bp.Via | Should -Be 'grant'; $bp.Lever | Should -Be 'Blueprint grant'; $bp.ClientKind | Should -Be 'blueprint'; $bp.Scope | Should -Be 'McpServers.Mail.All'
        $bp.ScopeAfter | Should -Be 'openid McpServers.Calendar.All McpServersMetadata.Read.All'
        (Get-McpPlanScopes $plan) | Should -Be @('DelegatedPermissionGrant.ReadWrite.All')
        (Get-McpPlanNotes $plan) -join ' ' | Should -BeLike '*Cloud Application Administrator or Application Administrator*'
    }

    It 'stops passing on every shared scope for the Agent Tools row in one change of the inheritance' {
        $r = New-PermReport
        $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'agenttools'))
        @($plan | ForEach-Object { $_.Scope }) | Should -Be @('McpServers.Calendar.All', 'McpServers.Mail.All')
        @($plan.PatternAfter | Get-Distinct) | Should -Be @('{"kind":"enumerated","scopes":["openid","McpServersMetadata.Read.All"]}')
        (Get-McpPlanScopes $plan) | Should -Be @('AgentIdentityBlueprint.ReadWrite.All')
        (Get-McpPlanNotes $plan) -join ' ' | Should -BeLike '*Agent ID Administrator*'
        $plan[0].Effect | Should -Be 'No longer passed on; the blueprint still passes openid, McpServersMetadata.Read.All'
    }

    It 'says when the blueprint''s application cannot be read for its inheritance' {
        $script:objs = @{}
        $r = New-PermReport
        $c = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'calendar'))
        $c[0].Change | Should -Be 'None'; $c[0].Why | Should -BeLike '*could not be read*-FromBlueprintGrant*'
    }

    It 'blocks with Conditional Access instead of changing a blueprint other agents use, and says who they are' {
        $r = New-PermReport
        $c = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'teams'))
        $c.Count | Should -Be 1
        $c[0].Change | Should -Be 'Block'; $c[0].Lever | Should -Be 'Conditional Access'; $c[0].Shared | Should -BeTrue; $c[0].Others | Should -Be @('Charlie', 'Echo')
        $c[0].BlockItems.Count | Should -Be 1
        $c[0].BlockItems[0].IdentityId | Should -Be $p.idB; $c[0].BlockItems[0].AgentUserIds | Should -Be @('u-b'); $c[0].BlockItems[0].ResourceAppId | Should -Be $p.teamsApp; $c[0].BlockItems[0].Target | Should -Be 'On'
        $c[0].Why | Should -BeLike '*shared with Charlie, Echo*'
        (@(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'teams') -BlockMode 'Report-only'))[0].Effect | Should -Be 'Blocked in report-only mode'
    }

    It 'removes it from a shared blueprint only when asked, naming every agent that loses it' {
        $r = New-PermReport
        $c = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'teams') -IncludeSharedBlueprint)
        $c.Count | Should -Be 1
        $c[0].Change | Should -Be 'Remove'; $c[0].Lever | Should -Be 'Shared blueprint inheritance'; $c[0].Others | Should -Be @('Charlie', 'Echo')
        $c[0].PatternAfter | Should -Be '{"kind":"noScopes"}'; $c[0].Effect | Should -BeLike '*passes nothing for this server*'
        (Get-McpPlanNotes $c) -join ' ' | Should -BeLike '*Bravo*shared with Charlie, Echo*removed for them too*'
        $g = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'teams') -IncludeSharedBlueprint -FromBlueprintGrant)
        $g[0].Lever | Should -Be 'Shared blueprint grant'; $g[0].GrantId | Should -Be 'grantS1'
    }

    It 'blocks a blueprint entry that shares its blueprint through its own identities only' {
        $r = New-PermReport
        $c = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Echo' 'teams'))
        $c[0].Change | Should -Be 'Block'
        @($c[0].BlockItems | ForEach-Object { $_.IdentityId }) | Should -Be @($p.idE1)
        $c[0].BlockItems[0].AgentUserIds | Should -Be @('u-e1')
    }

    It 'cannot take a shared scope from a shared blueprint for one agent, and explains the ways out' {
        $r = New-PermReport
        $c = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'excel'))
        $c.Count | Should -Be 1
        $c[0].Change | Should -Be 'None'; $c[0].Shared | Should -BeTrue; $c[0].Why | Should -BeLike '*only through the shared permission*Agent Tools*'
        $t = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'agenttools'))
        $t[0].Change | Should -Be 'Block'; $t[0].BlockItems[0].ResourceAppId | Should -Be $script:AgentToolsAppId
        $x = (@(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'excel') -IncludeSharedBlueprint))[0]
        $x.PatternBefore | Should -Be '{"kind":"enumerated","scopes":["McpServers.Excel.All"]}'; $x.PatternAfter | Should -Be '{"kind":"noScopes"}'
    }

    It 'leaves a scope the blueprint does not pass on, and a server the agent does not hold' {
        $r = New-PermReport
        $w = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'word'))
        $w[0].Change | Should -Be 'None'; $w[0].Why | Should -BeLike '*does not pass it to the agent*'
        (@(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'teams')))[0].Why | Should -BeLike '*holds no Entra permission*'
    }

    It 'removes from a blueprint entry''s own blueprint and from its identities'' grants, one-user grants included' {
        $r = New-PermReport
        $m = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Delta' 'mail'))
        $m.Count | Should -Be 2
        $bp = $m | Where-Object { $_.Via -eq 'inheritance' }
        $bp.Lever | Should -Be 'Blueprint inheritance'; $bp.BlueprintObjectId | Should -Be $p.objD; $bp.PatternAfter | Should -Be '{"kind":"enumerated","scopes":["User.Read"]}'
        $g = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Delta' 'mail') -FromBlueprintGrant) | Where-Object { $_.GrantId -eq 'grantD1' }
        $g.Lever | Should -Be 'Blueprint grant'; $g.ScopeAfter | Should -Be 'User.Read'; $g.Effect | Should -Be 'Removed; the grant keeps User.Read'
        $one = $m | Where-Object { $_.GrantId -eq 'grantD3' }
        $one.Lever | Should -Be 'Agent identity grant'; $one.ConsentType | Should -Be 'Principal'; $one.PrincipalId | Should -Be $p.uD2
        (@(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Delta' 'teams')))[0].ClientId | Should -Be $p.idD1
    }

    It 'grants a server''s own scope to each agent identity, never to a blueprint and never a shared scope' {
        $r = New-PermReport
        $ctx = New-PermContext $r
        $a = @(New-McpPermissionPlan -Context $ctx -GrantRows @(Get-PermRow $r 'Alpha' 'teams'))
        $a.Count | Should -Be 1
        $a[0].Change | Should -Be 'Grant'; $a[0].ClientId | Should -Be $p.idA; $a[0].ResourceId | Should -Be $p.teamsSp; $a[0].Scope | Should -Be 'Tools.ListInvoke.All'
        $a[0].ConsentType | Should -Be 'AllPrincipals'; $a[0].GrantId | Should -Be ''; $a[0].Effect | Should -Be 'Granted in a new grant'
        $d = @(New-McpPermissionPlan -Context $ctx -GrantRows @(Get-PermRow $r 'Delta' 'calendar'))
        @($d | ForEach-Object { $_.ClientId }) | Should -Be @($p.idD1, $p.idD2)
        @($d | Where-Object { $_.ClientId -in $p.spD, $p.spS }).Count | Should -Be 0
        (@(New-McpPermissionPlan -Context $ctx -GrantRows @(Get-PermRow $r 'Alpha' 'mail')))[0].Why | Should -Be 'The agent already holds it.'
        (@(New-McpPermissionPlan -Context $ctx -GrantRows @(Get-PermRow $r 'Bravo' 'teams')))[0].Why | Should -BeLike '*through its blueprint*'
        (@(New-McpPermissionPlan -Context $ctx -GrantRows @(Get-PermRow $r 'Alpha' 'agenttools')))[0].Why | Should -BeLike '*shared permission*not granted*'
        $nowhere = Get-PermRow $r 'Alpha' 'Nowhere'
        (@(New-McpPermissionPlan -Context $ctx -GrantRows @($nowhere)))[0].Why | Should -BeLike "*No MCP server called 'Nowhere'*"
        Get-McpPlanNotes $a | Select-Object -First 1 | Should -BeLike '*code or manifest*declare the server*'
    }

    It 'adds to an identity''s existing grant on the server, and refuses a resource that is not an MCP server' {
        $r = New-PermReport
        $r.Grants += [pscustomobject]@{ Id = 'grantA3'; ClientId = $p.idA; ResourceId = $p.teamsSp; ResourceAppId = $p.teamsApp; ResourceName = 'Work IQ Teams MCP'; PrincipalId = ''; Scopes = @(); Scope = 'Other.Read'; Consent = 'AllPrincipals' }
        $a = @(New-McpPermissionPlan -Context (New-PermContext $r) -GrantRows @(Get-PermRow $r 'Alpha' 'teams'))
        $a[0].GrantId | Should -Be 'grantA3'; $a[0].ScopeAfter | Should -Be 'Other.Read Tools.ListInvoke.All'; $a[0].Effect | Should -Be 'Granted; added to its grant'
        $script:sps = @{ $p.teamsApp = (New-Sp $p.teamsSp $p.teamsApp 'Not MCP' -scopes @('User.Read')) }
        (@(New-McpPermissionPlan -Context (New-PermContext $r) -GrantRows @(Get-PermRow $r 'Alpha' 'teams')))[0].Why | Should -BeLike '*not an MCP server*'
    }

    It 'allows only the chosen servers: removes the rest and, when asked, grants what is missing' {
        $r = New-PermReport
        $pk = @($r.Packages | Where-Object { $_.id -eq 'P_A' })[0]
        $s = Select-McpAllowOnlyRows -Report $r -Package $pk -AllowKeys @('mail')
        @($s.Remove | ForEach-Object { $_.ServerKey }) | Should -Be @('calendar'); @($s.Grant).Count | Should -Be 0
        $g = Select-McpAllowOnlyRows -Report $r -Package $pk -AllowKeys @('mail', 'teams') -GrantMissing
        @($g.Grant | ForEach-Object { $_.ServerKey }) | Should -Be @('teams')
        $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows $g.Remove -GrantRows $g.Grant)
        @($plan | ForEach-Object { "$($_.Change):$($_.Scope)" }) | Should -Be @('Remove:McpServers.Calendar.All', 'Grant:Tools.ListInvoke.All')
        $k = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @((Select-McpAllowOnlyRows -Report $r -Package $pk -AllowKeys @('agenttools')).Remove) -KeepShared)
        @($k | Where-Object { $_.Change -eq 'Remove' } | ForEach-Object { $_.GrantId }) | Should -Be @('grantA1')
        ($k | Where-Object { $_.ServerKey -eq 'calendar' }).Why | Should -BeLike '*shared permission, which stays allowed*'
    }

    It 'refuses rows of something that is not a catalog agent' {
        $row = [pscustomobject]@{ Agent = 'Some CLI'; AgentId = ''; Server = 'Mail'; ServerKey = 'mail' }
        $c = New-PermContext (New-PermReport)
        (Get-McpRemovalChanges -Context $c -Row $row).Change | Should -Be 'None'
        (Get-McpGrantChanges -Context $c -Row $row).Change | Should -Be 'None'
    }

    Context 'writing the grants' {
        BeforeAll {
            function New-LiveGrant { param($id, $client, $resource, $scope, $consent = 'AllPrincipals', $principal = $null) @{ id = $id; clientId = $client; resourceId = $resource; scope = $scope; consentType = $consent; principalId = $principal } }
        }
        BeforeEach {
            Mock Write-Host { }
            Mock Export-ActionLog { }
            Mock Test-Proceed { $true }
            $script:writes = @()
            $script:live = @{}
            $script:entries = @{}
            Mock Get-GraphAll {
                if ($Uri -match '/applications/([^/]+)/microsoft\.graph\.agentIdentityBlueprint/inheritablePermissions$') { return @($script:entries[$Matches[1]]) | Where-Object { $_ } }
                $c = if ($Uri -match "clientId eq '([^']+)'") { $Matches[1] } else { '' }; @($script:live[$c]) | Where-Object { $_ }
            }
            # A PATCH of an inheritance is kept, so a later read sees it.
            Mock Invoke-Graph {
                $script:writes += , [pscustomobject]@{ Method = $Method; Uri = $Uri; Body = $(if ($Body) { $Body | ConvertFrom-Json }) }
                if ($Method -eq 'PATCH' -and $Uri -match '/applications/([^/]+)/microsoft\.graph\.agentIdentityBlueprint/inheritablePermissions/([^/]+)$') {
                    $script:entries[$Matches[1]] = @(@{ resourceAppId = $Matches[2]; inheritableScopes = ($Body | ConvertFrom-Json -AsHashtable).inheritableScopes })
                }
                if ($Method -eq 'POST') { @{ id = 'newGrant' } }
            }
        }
        It 'writes each grant once: a PATCH with what stays, never a scope that is not MCP' {
            $r = New-PermReport
            $script:live[$p.spA] = @(New-LiveGrant 'grantA2' $p.spA $p.toolsSp ' openid McpServers.Calendar.All McpServers.Mail.All McpServersMetadata.Read.All')
            $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'agenttools') -FromBlueprintGrant)
            $recs = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
            $script:writes.Count | Should -Be 1
            $script:writes[0].Method | Should -Be 'PATCH'; $script:writes[0].Uri | Should -Be "$($script:GrantBase)/grantA2"; $script:writes[0].Body.scope | Should -Be 'openid McpServersMetadata.Read.All'
            $recs.Count | Should -Be 2
            $recs[0].Action | Should -Be 'revokemcpscope'; $recs[0].Result | Should -Be 'Done'; $recs[0].Scope | Should -Be 'McpServers.Calendar.All'; $recs[0].ClientKind | Should -Be 'blueprint'
            $recs[0].ScopeBefore | Should -Be 'openid McpServers.Calendar.All McpServers.Mail.All McpServersMetadata.Read.All'; $recs[0].ScopeAfter | Should -Be 'openid McpServersMetadata.Read.All'
            $recs[0].Deleted | Should -BeFalse; $recs[0].Created | Should -BeFalse; $recs[0].GrantId | Should -Be 'grantA2'
        }
        It 'deletes a grant left with nothing, and skips a scope already gone' {
            $r = New-PermReport
            $script:live[$p.idA] = @(New-LiveGrant 'grantA1' $p.idA $p.mailSp 'Tools.ListInvoke.All')
            $script:live[$p.spA] = @(New-LiveGrant 'grantA2' $p.spA $p.toolsSp 'McpServers.Calendar.All')
            $recs = @(Invoke-McpPermissionChange -Changes @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'mail') -FromBlueprintGrant) -PassThru)
            @($script:writes | ForEach-Object { $_.Method }) | Should -Be @('DELETE')
            ($recs | Where-Object { $_.GrantId -eq 'grantA1' }).Deleted | Should -BeTrue
            $skip = $recs | Where-Object { $_.Scope -eq 'McpServers.Mail.All' }
            $skip.Result | Should -Be 'Skipped'; $skip.Error | Should -Be 'Already removed.'
        }
        It 'creates a grant for every user when the identity has none, and adds to one it has' {
            $r = New-PermReport
            $recs = @(Invoke-McpPermissionChange -Changes @(New-McpPermissionPlan -Context (New-PermContext $r) -GrantRows @(Get-PermRow $r 'Alpha' 'teams')) -PassThru)
            $script:writes[0].Method | Should -Be 'POST'; $script:writes[0].Uri | Should -Be $script:GrantBase
            $b = $script:writes[0].Body
            $b.clientId | Should -Be $p.idA; $b.resourceId | Should -Be $p.teamsSp; $b.consentType | Should -Be 'AllPrincipals'; $b.principalId | Should -BeNullOrEmpty; $b.scope | Should -Be 'Tools.ListInvoke.All'
            $recs[0].Action | Should -Be 'grantmcpscope'; $recs[0].Created | Should -BeTrue; $recs[0].GrantId | Should -Be 'newGrant'; $recs[0].ScopeAfter | Should -Be 'Tools.ListInvoke.All'
            $script:writes = @()
            $script:live[$p.idA] = @(New-LiveGrant 'grantA3' $p.idA $p.teamsSp 'Other.Read')
            $recs = @(Invoke-McpPermissionChange -Changes @(New-McpPermissionPlan -Context (New-PermContext $r) -GrantRows @(Get-PermRow $r 'Alpha' 'teams')) -PassThru)
            $script:writes[0].Method | Should -Be 'PATCH'; $script:writes[0].Body.scope | Should -Be 'Other.Read Tools.ListInvoke.All'; $recs[0].Created | Should -BeFalse
        }
        It 'changes nothing under -WhatIf or for a change it cannot trust, and explains a refusal' {
            $r = New-PermReport
            $script:live[$p.idA] = @(New-LiveGrant 'grantA1' $p.idA $p.mailSp 'Tools.ListInvoke.All')
            $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'mail') | Where-Object { $_.GrantId -eq 'grantA1' })
            Mock Test-Proceed { $false }
            (@(Invoke-McpPermissionChange -Changes $plan -PassThru))[0].Result | Should -Be 'WhatIf'
            $script:writes.Count | Should -Be 0
            Mock Test-Proceed { $true }
            $bad = $plan[0].PSObject.Copy(); $bad.Scope = 'Tools.ListInvoke.All Directory.ReadWrite.All'
            @(Invoke-McpPermissionChange -Changes @($bad) -PassThru).Count | Should -Be 0
            Mock Invoke-Graph { throw 'Response status code does not indicate success: Forbidden' }
            $f = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
            $f[0].Result | Should -Be 'Failed'; $f[0].Error | Should -BeLike '*DelegatedPermissionGrant.ReadWrite.All*Cloud Application Administrator*'
        }
        It 'stops a blueprint passing a scope on: allAllowed becomes the list it holds now without it, in one PATCH' {
            $r = New-PermReport
            $script:entries[$p.objA] = @(@{ resourceAppId = $script:AgentToolsAppId; inheritableScopes = @{ '@odata.type' = '#microsoft.graph.allAllowedScopes'; kind = 'allAllowed' }; inheritableRoles = @{ kind = 'allAllowed' } })
            $script:live[$p.spA] = @(New-LiveGrant 'grantA2' $p.spA $p.toolsSp 'McpServers.Calendar.All McpServers.Mail.All McpServers.Me.All')
            $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'mail') | Where-Object { $_.Via -eq 'inheritance' })
            $recs = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
            $script:writes.Count | Should -Be 1
            $w = $script:writes[0]
            $w.Method | Should -Be 'PATCH'
            $w.Uri | Should -Be "https://graph.microsoft.com/v1.0/applications/$($p.objA)/microsoft.graph.agentIdentityBlueprint/inheritablePermissions/$($script:AgentToolsAppId)"
            $w.Body.PSObject.Properties.Name | Should -Be @('inheritableScopes')
            $w.Body.inheritableScopes.'@odata.type' | Should -Be 'microsoft.graph.enumeratedScopes'; $w.Body.inheritableScopes.scopes | Should -Be @('McpServers.Calendar.All', 'McpServers.Me.All')
            $recs[0].Action | Should -Be 'revokemcpinherit'; $recs[0].Result | Should -Be 'Done'; $recs[0].Scope | Should -Be 'McpServers.Mail.All'
            $recs[0].Agent | Should -Be 'Alpha'; $recs[0].AgentId | Should -Be 'P_A'; $recs[0].Lever | Should -Be 'Blueprint inheritance'; $recs[0].BlueprintName | Should -Be 'Alpha Blueprint'
            $recs[0].BlueprintAppId | Should -Be $p.bpA; $recs[0].BlueprintObjectId | Should -Be $p.objA; $recs[0].ResourceAppId | Should -Be $script:AgentToolsAppId
            $recs[0].PatternBefore | Should -Be '{"kind":"allAllowed"}'; $recs[0].PatternAfter | Should -Be '{"kind":"enumerated","scopes":["McpServers.Calendar.All","McpServers.Me.All"]}'
        }
        It 'changes a grant and an inheritance of one agent in the same run, each logged with its agent and server' {
            $r = New-PermReport
            $script:live[$p.idA] = @(New-LiveGrant 'grantA1' $p.idA $p.mailSp 'Tools.ListInvoke.All')
            $script:live[$p.spA] = @(New-LiveGrant 'grantA2' $p.spA $p.toolsSp 'McpServers.Mail.All')
            $script:entries[$p.objA] = @(@{ resourceAppId = $script:AgentToolsAppId; inheritableScopes = @{ kind = 'allAllowed' } })
            $recs = @(Invoke-McpPermissionChange -Changes @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Alpha' 'mail')) -PassThru)
            @($recs | ForEach-Object { "$($_.Action):$($_.Agent):$($_.Server):$($_.Result)" }) | Should -Be @('revokemcpscope:Alpha:Work IQ Mail MCP:Done', 'revokemcpinherit:Alpha:Work IQ Mail MCP:Done')
            @($script:writes | ForEach-Object { $_.Method }) | Should -Be @('DELETE', 'PATCH')
            $script:writes[1].Body.inheritableScopes.'@odata.type' | Should -Be 'microsoft.graph.noScopes'
        }
        It 'passes nothing once the last scope goes, skips a scope not passed on, and changes nothing under -WhatIf' {
            $r = New-PermReport
            $script:entries[$p.objD] = @(@{ resourceAppId = $p.mailApp; inheritableScopes = @{ kind = 'enumerated'; scopes = @('Tools.ListInvoke.All') } })
            $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Delta' 'mail') | Where-Object { $_.Via -eq 'inheritance' })
            Mock Test-Proceed { $false }
            (@(Invoke-McpPermissionChange -Changes $plan -PassThru))[0].Result | Should -Be 'WhatIf'
            $script:writes.Count | Should -Be 0
            Mock Test-Proceed { $true }
            $recs = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
            $script:writes[0].Body.inheritableScopes.'@odata.type' | Should -Be 'microsoft.graph.noScopes'; $recs[0].PatternAfter | Should -Be '{"kind":"noScopes"}'
            $script:writes = @()
            $s = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
            $s[0].Result | Should -Be 'Skipped'; $s[0].Error | Should -Be 'Not passed on.'; $script:writes.Count | Should -Be 0
        }
        It 'passes a scope on again, and names the role when Entra refuses' {
            $r = New-PermReport
            $r.Inherit[$p.bpD] = @(@{ resourceAppId = $p.mailApp; inheritableScopes = @{ kind = 'enumerated'; scopes = @('User.Read') } })
            $script:entries[$p.objD] = $r.Inherit[$p.bpD]
            $plan = @(New-McpPermissionPlan -Context (New-PermContext $r) -GrantRows @(Get-PermRow $r 'Delta' 'mail'))
            $recs = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
            $script:writes[0].Body.inheritableScopes.scopes | Should -Be @('User.Read', 'Tools.ListInvoke.All'); $recs[0].Action | Should -Be 'grantmcpinherit'
            $script:entries[$p.objD] = $r.Inherit[$p.bpD]
            Mock Invoke-Graph { throw 'Response status code does not indicate success: Forbidden (Authorization_RequestDenied)' }
            $f = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
            $f[0].Result | Should -Be 'Failed'; $f[0].Error | Should -BeLike '*AgentIdentityBlueprint.ReadWrite.All*Agent ID Administrator*'
        }
        It 'undoes changes of an inheritance exactly, latest first, and only while it is still what the run left' {
            $row = { param($before, $after, $scope) [pscustomobject]@{ Action = 'revokemcpinherit'; Result = 'Done'; Agent = 'Alpha'; AgentId = 'P_A'; Server = 'x'; BlueprintAppId = $p.bpA; BlueprintObjectId = $p.objA
                                                                       BlueprintName = 'Alpha Blueprint'; ResourceAppId = $script:AgentToolsAppId; ResourceName = 'Agent Tools'; Scope = $scope; PatternBefore = $before; PatternAfter = $after } }
            $log = @((& $row '{"kind":"allAllowed"}' '{"kind":"enumerated","scopes":["McpServers.Calendar.All","McpServers.Me.All"]}' 'McpServers.Mail.All'),
                     (& $row '{"kind":"enumerated","scopes":["McpServers.Calendar.All","McpServers.Me.All"]}' '{"kind":"enumerated","scopes":["McpServers.Calendar.All"]}' 'McpServers.Me.All'))
            $u = @(ConvertTo-McpPermissionUndoChanges $log)
            @($u | ForEach-Object { $_.Scope }) | Should -Be @('McpServers.Me.All', 'McpServers.Mail.All')
            $u[0].Change | Should -Be 'Grant'; $u[0].Via | Should -Be 'inheritance'; $u[1].SetPattern | Should -Be '{"kind":"allAllowed"}'
            $script:entries[$p.objA] = @(@{ resourceAppId = $script:AgentToolsAppId; inheritableScopes = @{ kind = 'enumerated'; scopes = @('McpServers.Calendar.All') } })
            $recs = @(Invoke-McpPermissionChange -Changes $u -PassThru)
            @($recs | ForEach-Object { $_.Result }) | Should -Be @('Done', 'Done')
            $script:writes[1].Body.inheritableScopes.'@odata.type' | Should -Be 'microsoft.graph.allAllowedScopes'
            $recs[1].Action | Should -Be 'grantmcpinherit'; $recs[1].PatternAfter | Should -Be '{"kind":"allAllowed"}'
            $script:writes = @()
            (@(Invoke-McpPermissionChange -Changes @($u[1]) -PassThru))[0].Error | Should -Be 'Already as before the run.'
            $script:entries[$p.objA] = @(@{ resourceAppId = $script:AgentToolsAppId; inheritableScopes = @{ kind = 'enumerated'; scopes = @('McpServers.Teams.All') } })
            (@(Invoke-McpPermissionChange -Changes @($u[1]) -PassThru))[0].Error | Should -BeLike '*changed after the run*'
            $bad = $u[1].PSObject.Copy(); $bad.SetPattern = '{"kind":"everything"}'
            (@(Invoke-McpPermissionChange -Changes @($bad) -PassThru))[0].Error | Should -BeLike '*not an inheritance the tool writes*'
            $script:writes.Count | Should -Be 0
        }
        It 'sends the Conditional Access fallback to the block writer' {
            Mock Invoke-McpBlockChange { $script:blocked = @($Items); @([pscustomobject]@{ Action = 'blockmcp'; Result = 'Done' }) }
            $r = New-PermReport
            $recs = @(Invoke-McpPermissionChange -Changes @(New-McpPermissionPlan -Context (New-PermContext $r) -RemoveRows @(Get-PermRow $r 'Bravo' 'teams')) -PassThru)
            $script:blocked.Count | Should -Be 1; $script:blocked[0].IdentityId | Should -Be $p.idB
            $recs[0].Action | Should -Be 'blockmcp'; $script:writes.Count | Should -Be 0
        }
        It 'undoes a removal: adds the scope back, or creates a deleted grant again with the same user and only its MCP scopes' {
            $log = @(
                [pscustomobject]@{ Action = 'revokemcpscope'; Result = 'Done'; Agent = 'Alpha'; AgentId = 'P_A'; Server = 'Mail'; GrantId = 'grantA2'; ClientId = $p.spA; ClientKind = 'blueprint'; ClientName = 'Alpha Blueprint'
                                   ResourceId = $p.toolsSp; ResourceAppId = $script:AgentToolsAppId; ResourceName = 'Agent Tools'; ConsentType = 'AllPrincipals'; PrincipalId = ''; Scope = 'McpServers.Mail.All'
                                   ScopeBefore = 'openid McpServers.Mail.All'; ScopeAfter = 'openid'; Created = 'False'; Deleted = 'False' },
                [pscustomobject]@{ Action = 'revokemcpscope'; Result = 'Done'; Agent = 'Delta'; AgentId = 'T_D'; Server = 'Mail'; GrantId = 'grantD3'; ClientId = $p.idD2; ClientKind = 'identity'; ClientName = 'Delta Two'
                                   ResourceId = $p.mailSp; ResourceAppId = $p.mailApp; ResourceName = 'Work IQ Mail MCP'; ConsentType = 'Principal'; PrincipalId = $p.uD2; Scope = 'Tools.ListInvoke.All'
                                   ScopeBefore = 'Tools.ListInvoke.All'; ScopeAfter = ''; Created = 'False'; Deleted = 'True' },
                [pscustomobject]@{ Action = 'revokemcpscope'; Result = 'Failed'; Agent = 'Echo' })
            $u = @(ConvertTo-McpPermissionUndoChanges $log)
            $u.Count | Should -Be 2
            $a = $u | Where-Object Agent -eq 'Alpha'
            $a.Change | Should -Be 'Grant'; $a.CreateScope | Should -Be ''; $a.ScopeAfter | Should -Be 'openid McpServers.Mail.All'
            ($u | Where-Object Agent -eq 'Delta').CreateScope | Should -Be 'Tools.ListInvoke.All'
            $script:live[$p.spA] = @(New-LiveGrant 'grantA2' $p.spA $p.toolsSp 'openid')
            $recs = @(Invoke-McpPermissionChange -Changes $u -PassThru)
            $patch = $script:writes | Where-Object Method -eq 'PATCH'
            $patch.Uri | Should -Be "$($script:GrantBase)/grantA2"; $patch.Body.scope | Should -Be 'openid McpServers.Mail.All'
            $post = $script:writes | Where-Object Method -eq 'POST'
            $post.Body.consentType | Should -Be 'Principal'; $post.Body.principalId | Should -Be $p.uD2; $post.Body.clientId | Should -Be $p.idD2; $post.Body.scope | Should -Be 'Tools.ListInvoke.All'
            @($recs | Where-Object Result -eq 'Done').Count | Should -Be 2
        }
        It 'undoes a grant: removes what it added, and deletes the grant it created when nothing else is in it' {
            $log = @([pscustomobject]@{ Action = 'grantmcpscope'; Result = 'Done'; Agent = 'Alpha'; AgentId = 'P_A'; Server = 'Teams'; GrantId = 'newGrant'; ClientId = $p.idA; ClientKind = 'identity'; ClientName = 'Alpha Identity'
                                        ResourceId = $p.teamsSp; ResourceAppId = $p.teamsApp; ResourceName = 'Work IQ Teams MCP'; ConsentType = 'AllPrincipals'; PrincipalId = ''; Scope = 'Tools.ListInvoke.All'
                                        ScopeBefore = ''; ScopeAfter = 'Tools.ListInvoke.All'; Created = $true; Deleted = $false })
            $u = @(ConvertTo-McpPermissionUndoChanges $log)
            $u[0].Change | Should -Be 'Remove'
            $script:live[$p.idA] = @(New-LiveGrant 'newGrant' $p.idA $p.teamsSp 'Tools.ListInvoke.All')
            Invoke-McpPermissionChange -Changes $u | Out-Null
            $script:writes[0].Method | Should -Be 'DELETE'; $script:writes[0].Uri | Should -Be "$($script:GrantBase)/newGrant"
        }
    }

    Context 'undo logs' {
        BeforeAll {
            function New-PermLogRow {
                param([hashtable]$Change = @{})
                $row = @{ Action = 'revokemcpscope'; Result = 'Done'; Agent = 'Alpha'; AgentId = 'P_A'; GrantId = '4w2Z3x1ol0mKzkSvk9pp0D2o3qrGicxOhDVpxDR_Q5o'; ClientId = $script:p.spA; ClientKind = 'blueprint'
                          ResourceId = $script:p.toolsSp; ResourceAppId = $script:AgentToolsAppId; ConsentType = 'AllPrincipals'; PrincipalId = ''; Scope = 'McpServers.Mail.All'
                          ScopeBefore = 'McpServers.Mail.All McpServersMetadata.Read.All'; ScopeAfter = 'McpServersMetadata.Read.All'; Created = 'False'; Deleted = 'False' }
                foreach ($k in $Change.Keys) { $row[$k] = $Change[$k] }
                [pscustomobject]$row
            }
        }
        It 'accepts a row the tool wrote: <Name>' -ForEach @(
            @{ Name = 'a removed scope'; Change = @{} }
            @{ Name = 'a deleted one-user grant'; Change = @{ ConsentType = 'Principal'; PrincipalId = '33333333-3333-3333-3333-333333333333'; Deleted = 'True'; ScopeBefore = 'Tools.ListInvoke.All'; Scope = 'Tools.ListInvoke.All'; ScopeAfter = '' } }
            @{ Name = 'a new grant'; Change = @{ Action = 'grantmcpscope'; GrantId = ''; ClientKind = 'identity'; Created = 'True' } }
        ) {
            Get-UndoRowProblem -Row (New-PermLogRow $Change) -PackageById @{} | Should -BeNullOrEmpty
        }
        It 'refuses an edited row: <Why>' -ForEach @(
            @{ Why = 'another permission as the scope'; Change = @{ Scope = 'Directory.ReadWrite.All' }; Expect = 'Scope' }
            @{ Why = 'two scopes in one'; Change = @{ Scope = 'McpServers.Mail.All Directory.ReadWrite.All' }; Expect = 'Scope' }
            @{ Why = 'the metadata scope'; Change = @{ Scope = 'McpServersMetadata.Read.All' }; Expect = 'Scope' }
            @{ Why = 'a deleted grant to create with another permission'; Change = @{ Deleted = 'True'; ScopeBefore = 'McpServers.Mail.All Directory.ReadWrite.All'; ScopeAfter = '' }; Expect = 'ScopeBefore' }
            @{ Why = 'a path as the client'; Change = @{ ClientId = '../applications/x' }; Expect = 'ClientId' }
            @{ Why = 'a name as the resource'; Change = @{ ResourceId = 'Microsoft Graph' }; Expect = 'ResourceId' }
            @{ Why = 'a path as the grant id'; Change = @{ GrantId = 'abc/../../x' }; Expect = 'GrantId' }
            @{ Why = 'an unknown consent type'; Change = @{ ConsentType = 'Everyone' }; Expect = 'ConsentType' }
            @{ Why = 'a person in a grant for everyone'; Change = @{ PrincipalId = '33333333-3333-3333-3333-333333333333' }; Expect = 'names a principal' }
            @{ Why = 'a one-user grant with no Entra id'; Change = @{ ConsentType = 'Principal'; PrincipalId = 'alice@contoso.com' }; Expect = 'PrincipalId' }
            @{ Why = 'another kind of client'; Change = @{ ClientKind = 'application' }; Expect = 'ClientKind' }
            @{ Why = 'a flag that is not true or false'; Change = @{ Deleted = 'yes' }; Expect = 'Created or Deleted' }
        ) {
            Get-UndoRowProblem -Row (New-PermLogRow $Change) -PackageById @{} | Should -Match ([regex]::Escape($Expect))
        }
        It 'keeps undo changes only when Entra confirms the client, the MCP server, the scope, the user and the scopes logged' {
            Mock Write-Warning { $script:warned += , $Message }
            $script:warned = @()
            Mock Invoke-GraphBatch {
                $q = $script:p
                if ($Version -eq 'beta') { @{ $q.spA = @{ Status = 200; Body = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.agentIdentityBlueprintPrincipal'; displayName = 'Blueprint from Entra' } }; $q.idA = @{ Status = 200; Body = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.agentIdentity' } } } }
                else { @{ $q.toolsSp = @{ Status = 200; Body = [pscustomobject]@{ appId = $script:AgentToolsAppId; oauth2PermissionScopes = @([pscustomobject]@{ value = 'McpServers.Mail.All' }, [pscustomobject]@{ value = 'McpServers.Me.All' }) } }
                          $q.mailSp = @{ Status = 200; Body = [pscustomobject]@{ appId = 'graph-app'; oauth2PermissionScopes = @([pscustomobject]@{ value = 'Mail.Read' }) } } } }
            }
            Mock Get-GraphAll { @(@{ id = 'g'; clientId = $script:p.spA; resourceId = $script:p.toolsSp; consentType = 'AllPrincipals'; principalId = $null; scope = 'McpServersMetadata.Read.All openid' }) }
            Mock Get-AgentUserIdsByIdentity { @{ $script:p.idA = @('44444444-4444-4444-4444-444444444444') } }
            $mk = { param([hashtable]$c) $x = New-PermLogRow $c; @(ConvertTo-McpPermissionUndoChanges @($x))[0] }
            $ok = & $mk @{ ScopeAfter = 'McpServersMetadata.Read.All openid' }
            $wrongKind = & $mk @{ ClientId = $p.idA; Agent = 'kind' }
            $notMcp = & $mk @{ ResourceId = $p.mailSp; ResourceAppId = 'graph-app'; Agent = 'not mcp' }
            $unpublished = & $mk @{ Scope = 'McpServers.Excel.All'; Agent = 'unpublished' }
            $extra = & $mk @{ ScopeAfter = 'McpServersMetadata.Read.All Directory.ReadWrite.All'; Agent = 'extra' }
            $person = & $mk @{ ClientId = $p.idA; ClientKind = 'identity'; ConsentType = 'Principal'; PrincipalId = '55555555-5555-5555-5555-555555555555'; Agent = 'person' }
            $kept = @(Select-McpPermissionUndoChanges @($ok, $wrongKind, $notMcp, $unpublished, $extra, $person))
            $kept.Count | Should -Be 1
            $kept[0].Scope | Should -Be 'McpServers.Mail.All'
            $kept[0].ClientName | Should -Be 'Blueprint from Entra'
            Should -Invoke Invoke-GraphBatch -ParameterFilter { $Version -eq 'beta' -and @($Requests | Where-Object { $_.url -like '*select=id,displayName' }).Count -gt 0 }
            $script:warned.Count | Should -Be 5
            ($script:warned -join "`n") | Should -BeLike '*kind*client is not*not mcp*not an MCP server*unpublished*does not publish*extra*Directory.ReadWrite.All*person*not an agent user*'
        }
        It 'accepts and refuses inheritance rows: <Why>' -ForEach @(
            @{ Why = 'allAllowed narrowed to a list'; Ok = $true; Change = @{} }
            @{ Why = 'the last scope taken out of a list'; Ok = $true; Change = @{ Scope = 'Tools.ListInvoke.All'; PatternBefore = '{"kind":"enumerated","scopes":["Tools.ListInvoke.All"]}'; PatternAfter = '{"kind":"noScopes"}' } }
            @{ Why = 'a scope passed on again'; Ok = $true; Change = @{ Action = 'grantmcpinherit'; Scope = 'Tools.ListInvoke.All'; PatternBefore = '{"kind":"noScopes"}'; PatternAfter = '{"kind":"enumerated","scopes":["Tools.ListInvoke.All"]}' } }
            @{ Why = 'another permission as the scope'; Change = @{ Scope = 'Directory.ReadWrite.All' }; Expect = 'Scope' }
            @{ Why = 'a pattern that is not one'; Change = @{ PatternBefore = '{"kind":"everything"}' }; Expect = 'PatternBefore or PatternAfter' }
            @{ Why = 'lists that differ by another permission'; Change = @{ PatternBefore = '{"kind":"enumerated","scopes":["McpServers.Mail.All"]}'; PatternAfter = '{"kind":"enumerated","scopes":["Directory.ReadWrite.All"]}' }; Expect = 'differ by more' }
            @{ Why = 'a removal that ends in allAllowed'; Change = @{ PatternAfter = '{"kind":"allAllowed"}' }; Expect = 'differ by more' }
            @{ Why = 'a scope that was not passed on'; Change = @{ PatternBefore = '{"kind":"enumerated","scopes":["McpServers.Me.All"]}'; PatternAfter = '{"kind":"enumerated","scopes":["McpServers.Me.All"]}' }; Expect = 'differ by more' }
            @{ Why = 'a grant that starts from allAllowed'; Change = @{ Action = 'grantmcpinherit'; PatternBefore = '{"kind":"allAllowed"}'; PatternAfter = '{"kind":"enumerated","scopes":["McpServers.Mail.All"]}' }; Expect = 'differ by more' }
            @{ Why = 'a path as the blueprint'; Change = @{ BlueprintObjectId = '../servicePrincipals/x' }; Expect = 'BlueprintObjectId' }
        ) {
            $row = @{ Action = 'revokemcpinherit'; Result = 'Done'; BlueprintAppId = $script:p.bpA; BlueprintObjectId = $script:p.objA; ResourceAppId = $script:AgentToolsAppId; Scope = 'McpServers.Mail.All'
                      PatternBefore = '{"kind":"allAllowed"}'; PatternAfter = '{"kind":"enumerated","scopes":["McpServersMetadata.Read.All"]}' }
            foreach ($k in $Change.Keys) { $row[$k] = $Change[$k] }
            $problem = Get-UndoRowProblem -Row ([pscustomobject]$row) -PackageById @{}
            if ($Ok) { $problem | Should -BeNullOrEmpty } else { $problem | Should -Match ([regex]::Escape($Expect)) }
        }
        It 'keeps inheritance undo changes only when Entra confirms the blueprint and an MCP server that publishes every scope named' {
            Mock Write-Warning { $script:warned += , $Message }
            $script:warned = @()
            Mock Invoke-GraphBatch { @{ $script:p.objA = @{ Status = 200; Body = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.agentIdentityBlueprint'; appId = $script:p.bpA } }
                                         $script:p.objS = @{ Status = 200; Body = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.application'; appId = $script:p.bpS } } } }
            $script:sps = @{ $script:AgentToolsAppId = [pscustomobject]@{ appId = $script:AgentToolsAppId; oauth2PermissionScopes = @([pscustomobject]@{ value = 'McpServers.Mail.All' }, [pscustomobject]@{ value = 'McpServers.Calendar.All' }) }
                             '00000003-0000-0000-c000-000000000000' = [pscustomobject]@{ appId = '00000003-0000-0000-c000-000000000000'; oauth2PermissionScopes = @([pscustomobject]@{ value = 'McpServers.Mail.All' }) } }
            $mk = { param([hashtable]$c)
                $row = @{ Action = 'revokemcpinherit'; Result = 'Done'; Agent = 'ok'; BlueprintAppId = $script:p.bpA; BlueprintObjectId = $script:p.objA; ResourceAppId = $script:AgentToolsAppId; Scope = 'McpServers.Mail.All'
                          PatternBefore = '{"kind":"allAllowed"}'; PatternAfter = '{"kind":"enumerated","scopes":["McpServers.Calendar.All"]}' }
                foreach ($k in $c.Keys) { $row[$k] = $c[$k] }
                @(ConvertTo-McpPermissionUndoChanges @([pscustomobject]$row))[0] }
            $items = @((& $mk @{}), (& $mk @{ Agent = 'app'; BlueprintObjectId = $script:p.objS; BlueprintAppId = $script:p.bpS }), (& $mk @{ Agent = 'other blueprint'; BlueprintAppId = $script:p.bpD }),
                       (& $mk @{ Agent = 'not mcp'; ResourceAppId = '00000003-0000-0000-c000-000000000000' }), (& $mk @{ Agent = 'unpublished'; PatternAfter = '{"kind":"enumerated","scopes":["McpServers.Excel.All"]}' }))
            $kept = @(Select-McpPermissionUndoChanges $items)
            $kept.Count | Should -Be 1; $kept[0].Agent | Should -Be 'ok'
            ($script:warned -join "`n") | Should -BeLike '*app*not the agent identity blueprint*other blueprint*not the agent identity blueprint*not mcp*not an MCP server*unpublished*does not publish*'
        }
        It 'takes the agents whose permission was removed for revoking straight after, once each' {
            Mock Get-AgentSessionTargets { @($Packages | ForEach-Object { [pscustomobject]@{ Agent = $_.displayName; AgentId = $_.id; Identities = @(); AgentUsers = @('u') } }) }
            Mock Invoke-AgentSessionRevoke { $script:revoked = @($Targets) }
            $pk = @([pscustomobject]@{ id = 'P_A'; displayName = 'Alpha' }, [pscustomobject]@{ id = 'P_B'; displayName = 'Bravo' })
            $recs = @([pscustomobject]@{ Result = 'Done'; Action = 'revokemcpscope'; AgentId = 'P_A' }, [pscustomobject]@{ Result = 'Done'; Action = 'revokemcpscope'; AgentId = 'P_A' },
                      [pscustomobject]@{ Result = 'Done'; Action = 'blockmcp'; Mode = 'On'; Agent = 'Bravo'; AgentId = 'P_B'; IdentityId = 'id-b'; AgentUserIds = 'u-b' },
                      [pscustomobject]@{ Result = 'Done'; Action = 'revokemcpscope'; AgentId = 'P_B' })
            Invoke-SessionRevokeAfter -Records $recs -Packages $pk
            @($script:revoked | ForEach-Object { $_.AgentId }) | Should -Be @('P_B', 'P_A')
        }
        It 'reads nothing for a log with no MCP block rows' {
            Mock Invoke-GraphBatch { throw 'no call expected' }
            @(Select-McpUndoItems (ConvertTo-McpUndoItems @())).Count | Should -Be 0
            @(Select-McpPermissionUndoChanges (ConvertTo-McpPermissionUndoChanges @())).Count | Should -Be 0
        }
    }
}

Describe 'Agent identities of a blueprint' {
    It 'lists every identity of a blueprint, following the next page, and marks one it cannot read' {
        $bp1 = '11111111-0000-0000-0000-0000000000b0'; $bp2 = '22222222-0000-0000-0000-0000000000b0'
        $script:pages = @{ $bp1 = @{ Status = 200; Body = @{ value = @(@{ id = 'AAAA'; displayName = 'One' }); '@odata.nextLink' = 'https://graph.microsoft.com/beta/next' } }; $bp2 = @{ Status = 403; Body = @{} } }
        Mock Invoke-GraphBatch { $script:pages }
        Mock Get-GraphAll { @(@{ id = 'BBBB'; displayName = 'Two' }) }
        $m = Get-BlueprintIdentities @($bp1, $bp2.ToUpperInvariant(), 'not-a-guid')
        @($m[$bp1] | ForEach-Object { $_.Id }) | Should -Be @('aaaa', 'bbbb')
        $m.ContainsKey($bp2) | Should -BeTrue; $null -eq $m[$bp2] | Should -BeTrue
        $m.Count | Should -Be 2
    }
}

Describe 'Conditional Access check ignores MCP blocks' {
    It 'does not count a policy that names specific resources as protection at High' {
        $raw = @{ id = 'id-mcp'; displayName = 'Block Mail MCP'; state = 'enabled'; grantControls = @{ builtInControls = @('block') }
                  conditions = @{ clientApplications = @{ includeAgentIdServicePrincipals = @('agent-1') }; agentIdRiskLevels = @(); users = @{ includeUsers = @('None') }
                                  applications = @{ includeApplications = @('16b1878d-62c7-4009-aa25-68989d63bbad'); excludeApplications = @() } } }
        $c = Get-AgentCaCoverage -Agent 'A' -Ids @('agent-1') -Policies @(ConvertTo-AgentCaPolicy $raw) -RiskLevel 'high'
        $c.Kind | Should -Be 'Not covered'; $c.Policies[0].Partial | Should -BeTrue
        (@(Get-AgentCaDetailRows $c) | Where-Object Item -eq 'Block Mail MCP').Info | Should -BeLike '*specific resources*not counted as protection*'
    }
}

Describe 'Revoke sessions' {
    BeforeEach {
        Mock Write-Host { }
        Mock Export-ActionLog { }
        Mock Test-Proceed { $true }
        $script:calls = @()
    }
    It 'finds the agent user accounts of an agent identity and of every identity made from a blueprint entry' {
        Mock Get-AgentUserIdsByIdentity { @{ 'id-a' = @('u-a'); 'id-b1' = @('u-b1', 'u-b2'); 'id-b2' = @('u-b2') } }
        Mock Get-McpBlueprintPackages { @{ 'T_B' = [pscustomobject]@{ AppId = 'bp-b'; Principal = 'bpsp-b'; Identities = @('ID-B1', 'id-b2') } } }
        $pk = @([pscustomobject]@{ id = 'P_A'; displayName = 'Alpha'; agentIdentityId = 'id-a' }, [pscustomobject]@{ id = 'T_B'; displayName = 'Beta Blueprint'; agentIdentityId = $null },
                [pscustomobject]@{ id = 'P_N'; displayName = 'No identity'; agentIdentityId = $null })
        $t = @(Get-AgentSessionTargets -Packages $pk)
        $t.Count | Should -Be 3
        $t[0].AgentUsers | Should -Be @('u-a')
        $t[1].AgentUsers | Should -Be @('u-b1', 'u-b2'); $t[1].Identities.Count | Should -Be 2
        @($t[2].AgentUsers).Count | Should -Be 0
    }
    It 'revokes each account on v1.0, reads back when sessions are valid from, and skips an agent with no account' {
        Mock Invoke-Graph {
            $script:calls += , [pscustomobject]@{ Method = $Method; Uri = $Uri }
            if ($Method -eq 'POST') { @{ value = $true } } else { @{ userPrincipalName = 'agent@contoso.com'; signInSessionsValidFromDateTime = '2026-10-27T12:00:00Z' } }
        }
        $r = @(Invoke-AgentSessionRevoke -Targets @([pscustomobject]@{ Agent = 'Alpha'; AgentId = 'P_A'; AgentUsers = @('u-a') }, [pscustomobject]@{ Agent = 'Bare'; AgentId = 'P_N'; AgentUsers = @() }) -PassThru)
        $r.Count | Should -Be 2
        $r[0].Result | Should -Be 'Done'; $r[0].Action | Should -Be 'revokesessions'; $r[0].Account | Should -Be 'agent@contoso.com'; $r[0].ValidFrom | Should -Not -BeNullOrEmpty; $r[0].DisplayName | Should -Be 'Alpha'
        $r[1].Result | Should -Be 'Skipped'; $r[1].Error | Should -BeLike '*no agent user account*cannot be revoked*'
        ($script:calls | Where-Object Method -eq 'POST').Uri | Should -Be 'https://graph.microsoft.com/v1.0/users/u-a/revokeSignInSessions'
    }
    It 'records a refusal with the permission and role it needs, and changes nothing under -WhatIf' {
        Mock Invoke-Graph { throw 'Forbidden' }
        $r = @(Invoke-AgentSessionRevoke -Targets @([pscustomobject]@{ Agent = 'Alpha'; AgentId = 'P_A'; AgentUsers = @('u-a') }) -PassThru)
        $r[0].Result | Should -Be 'Failed'; $r[0].Error | Should -BeLike '*User.RevokeSessions.All*'
        Mock Test-Proceed { $false }
        Mock Invoke-Graph { $script:calls += 'x' }
        (@(Invoke-AgentSessionRevoke -Targets @([pscustomobject]@{ Agent = 'Alpha'; AgentId = 'P_A'; AgentUsers = @('u-a') }) -PassThru))[0].Result | Should -Be 'WhatIf'
        $script:calls.Count | Should -Be 0
    }
    It 'takes the agents of an enforced MCP block, not report-only or failed ones, for revoking straight after' {
        $recs = @([pscustomobject]@{ Result = 'Done'; Action = 'blockmcp'; Mode = 'On'; Agent = 'Alpha'; AgentId = 'P_A'; IdentityId = 'id-a'; AgentUserIds = 'u-a' },
                  [pscustomobject]@{ Result = 'Done'; Action = 'blockmcp'; Mode = 'On'; Agent = 'Alpha'; AgentId = 'P_A'; IdentityId = 'id-a'; AgentUserIds = 'u-a;u-c' },
                  [pscustomobject]@{ Result = 'Done'; Action = 'blockmcp'; Mode = 'Report-only'; Agent = 'Beta'; AgentId = 'P_B'; IdentityId = 'id-b'; AgentUserIds = 'u-b' },
                  [pscustomobject]@{ Result = 'Failed'; Action = 'blockmcp'; Mode = 'On'; Agent = 'Gamma'; AgentId = 'P_G'; IdentityId = 'id-g'; AgentUserIds = 'u-g' },
                  [pscustomobject]@{ Result = 'Done'; Action = 'unblockmcp'; Mode = 'Removed'; Agent = 'Delta'; AgentId = 'P_D'; IdentityId = 'id-d'; AgentUserIds = 'u-d' })
        $t = @(ConvertTo-McpRevokeTargets $recs)
        $t.Count | Should -Be 1
        $t[0].Agent | Should -Be 'Alpha'; $t[0].AgentUsers | Should -Be @('u-a', 'u-c')
    }
    It 'revokes after a block or a compromise confirmation for the agents changed, in a log of its own, and keeps the action''s log path' {
        Mock Get-AgentSessionTargets { @($Packages | ForEach-Object { [pscustomobject]@{ Agent = $_.displayName; AgentId = $_.id; Identities = @(); AgentUsers = @("u-$($_.id)") } }) }
        Mock Invoke-AgentSessionRevoke { $script:revoked = @($Targets); $script:revokeLog = $script:OutFile }
        $script:OutFile = 'C:\logs\block.csv'
        $pk = @([pscustomobject]@{ id = 'P_1'; displayName = 'One' }, [pscustomobject]@{ id = 'P_2'; displayName = 'Two' }, [pscustomobject]@{ id = 'P_3'; displayName = 'Three' })
        $recs = @([pscustomobject]@{ Result = 'Done'; Action = 'block'; Id = 'P_1' }, [pscustomobject]@{ Result = 'Skipped'; Action = 'block'; Id = 'P_2' },
                  [pscustomobject]@{ Result = 'Done'; Action = 'confirmcompromised'; Id = 'P_3' })
        Invoke-SessionRevokeAfter -Records $recs -Packages $pk
        @($script:revoked | ForEach-Object { $_.AgentId }) | Should -Be @('P_1', 'P_3')
        $script:revokeLog | Should -Be 'C:\logs\block-revoke.csv'
        $script:OutFile | Should -Be 'C:\logs\block.csv'
        $script:revoked = @()
        Invoke-SessionRevokeAfter -Records @([pscustomobject]@{ Result = 'Failed'; Action = 'block'; Id = 'P_1' }) -Packages $pk
        @($script:revoked).Count | Should -Be 0
        $script:OutFile = $null
    }
}

Describe 'Security pages' {
    It 'ships a curated set of hunting queries, each with a category, a name, a description and a query' {
        $q = @($script:HuntingQueries)
        $q.Count | Should -Be 20
        @($q | Where-Object { -not $_.Category -or -not $_.Name -or -not $_.Description -or -not $_.Query }).Count | Should -Be 0
        @($q | ForEach-Object { $_.Name } | Get-Distinct).Count | Should -Be 20
        @($q | ForEach-Object { $_.Category } | Get-Distinct) | Should -Be @('Inventory', 'Telemetry', 'Alerts', 'Runtime protection', 'Posture', 'Access', 'Tools and MCP', 'Data security', 'Network')
        @($q | Where-Object { $_.Query -match '[^\x00-\x7F]' }).Count | Should -Be 0
    }
    It 'does not use a reserved word of the query language as a property name' {
        # Defender rejects x.title and x.latest; x["title"] works.
        @($script:HuntingQueries | Where-Object { $_.Query -match '\w\.(title|latest)\b' } | ForEach-Object { $_.Name }) | Should -BeNullOrEmpty
    }
    It 'says how long a deep inventory of a large catalog can take' {
        Get-DeepReadNote -Count 40 | Should -Be ''
        Get-DeepReadNote -Count 858 | Should -BeLike 'Reading the details of 858 agents one by one.*up to about 18 minutes.*'
    }
    It 'turns hunting results into a table in the column order the service reports, with objects as JSON' {
        $rows = @(@{ Agent = 'Alpha'; Calls = 3; Tools = @('a', 'b'); Last = $null }, @{ Agent = 'Beta'; Calls = 0; Tools = @{ n = 1 }; Last = '2026-10-27T10:00:00Z' })
        $t = ConvertTo-HuntingTable -Columns @('Agent', 'Calls', 'Tools', 'Last') -Rows $rows
        $t.GetType().FullName | Should -Be 'System.Data.DataTable'
        @($t.Columns | ForEach-Object { $_.ColumnName }) | Should -Be @('Agent', 'Calls', 'Tools', 'Last')
        $t.Rows.Count | Should -Be 2
        $t.Rows[0]['Calls'] | Should -Be '3'; $t.Rows[0]['Tools'] | Should -Be '["a","b"]'; $t.Rows[0]['Last'] | Should -Be ''
        $t.Rows[1]['Tools'] | Should -Be '{"n":1}'
        $o = ConvertTo-HuntingTable -Columns @() -Rows @([pscustomobject]@{ A = 1; B = 'x' })
        @($o.Columns | ForEach-Object { $_.ColumnName }) | Should -Be @('A', 'B')
        (ConvertTo-HuntingTable -Columns @('A') -Rows @()).Rows.Count | Should -Be 0
    }
    It 'runs a query and keeps the columns the service reports' {
        Mock Invoke-Graph { @{ schema = @(@{ name = 'Server'; type = 'String' }, @{ name = 'Agents'; type = 'Int64' }); results = @(@{ Server = 'mail'; Agents = 2 }) } }
        $r = Invoke-HuntingRun -Query 'AgentsInfo | take 1'
        $r.Columns | Should -Be @('Server', 'Agents')
        $r.Rows.Count | Should -Be 1
        $r.Table.Rows[0]['Agents'] | Should -Be '2'
        Should -Invoke Invoke-Graph -Times 1 -ParameterFilter { $Uri -like '*/security/runHuntingQuery' -and ($Body | ConvertFrom-Json).Query -eq 'AgentsInfo | take 1' }
    }
    It 'picks the audit activity of a period, for chosen agents, risky only when asked' {
        $now = Get-Date
        $a = @([pscustomobject]@{ TitleId = 'T_A'; Time = $now.AddDays(-1); Risk = 'High' }, [pscustomobject]@{ TitleId = 'T_A'; Time = $now.AddDays(-10); Risk = 'None' },
               [pscustomobject]@{ TitleId = 'T_B'; Time = $now.AddDays(-2); Risk = 'None' }, [pscustomobject]@{ TitleId = ''; Time = $now; Risk = 'High' })
        @(Select-PurviewAuditActivities -Activities $a -Days 7).Count | Should -Be 2
        @(Select-PurviewAuditActivities -Activities $a -Days 30).Count | Should -Be 3
        @(Select-PurviewAuditActivities -Activities $a -Days 30 -OnlyIds @('t_a')).Count | Should -Be 2
        @(Select-PurviewAuditActivities -Activities $a -Days 30 -RiskyOnly).Count | Should -Be 1
    }
}

Describe 'Security hardening' {
    BeforeAll {
        $script:idA = '11111111-1111-1111-1111-111111111111'
        $script:idB = '22222222-2222-2222-2222-222222222222'
        $script:user = '33333333-3333-3333-3333-333333333333'
        $script:app = '44444444-4444-4444-4444-444444444444'
        $script:catalog = @{ 'T_1' = (New-Pkg 'T_1' 'Alpha' -IdentityId $script:idA); 'T_2' = (New-Pkg 'T_2' 'Beta' -IdentityId $script:idB) }
    }

    Context 'undo logs' {
        It 'accepts rows whose ids are well formed: <Action>' -ForEach @(
            @{ Action = 'block'; Row = @{ Id = 'T_1' } }
            @{ Action = 'reassign'; Row = @{ Id = 'T_1'; WasOwner = '55555555-5555-5555-5555-555555555555' } }
            @{ Action = 'addowner'; Row = @{ Id = 'T_1'; IdentityId = '11111111-1111-1111-1111-111111111111'; UserId = '33333333-3333-3333-3333-333333333333' } }
            @{ Action = 'confirmcompromised'; Row = @{ Id = 'T_2'; IdentityId = '22222222-2222-2222-2222-222222222222' } }
            @{ Action = 'restrict'; Row = @{ Id = 'T_1'; WasAvailableTo = 'allowedForSome'; WasDeployedTo = ''; WasAllowed = '[{"resourceType":"user","resourceId":"33333333-3333-3333-3333-333333333333"}]' } }
            @{ Action = 'blockmcp'; Row = @{ IdentityId = '11111111-1111-1111-1111-111111111111'; ResourceAppId = '44444444-4444-4444-4444-444444444444'; AgentUserIds = '33333333-3333-3333-3333-333333333333'; WasMode = 'Report-only' } }
            @{ Action = 'blocklocalagent'; Row = @{ RuleId = 'a365ba-block-ollama-abc' } }
        ) {
            $Row['Action'] = $Action
            Get-UndoRowProblem -Row ([pscustomobject]$Row) -PackageById $script:catalog | Should -BeNullOrEmpty
        }

        It 'refuses an edited row: <Why>' -ForEach @(
            @{ Why = 'a path in place of a user id'; Row = @{ Action = 'addowner'; Id = 'T_1'; IdentityId = '11111111-1111-1111-1111-111111111111'; UserId = '../../../identity/conditionalAccess/policies/x#' }; Expect = 'UserId' }
            @{ Why = 'the identity of another agent'; Row = @{ Action = 'confirmcompromised'; Id = 'T_1'; IdentityId = '22222222-2222-2222-2222-222222222222' }; Expect = "not this agent's" }
            @{ Why = 'an agent not in the catalog'; Row = @{ Action = 'reassign'; Id = 'T_9'; WasOwner = '55555555-5555-5555-5555-555555555555' }; Expect = 'catalog' }
            @{ Why = 'All as the users of an MCP block'; Row = @{ Action = 'blockmcp'; IdentityId = '11111111-1111-1111-1111-111111111111'; ResourceAppId = '44444444-4444-4444-4444-444444444444'; AgentUserIds = 'All'; WasMode = 'On' }; Expect = 'AgentUserIds' }
            @{ Why = 'All as the MCP resource'; Row = @{ Action = 'blockmcp'; IdentityId = '11111111-1111-1111-1111-111111111111'; ResourceAppId = 'All'; AgentUserIds = ''; WasMode = 'On' }; Expect = 'ResourceAppId' }
            @{ Why = 'an unknown block mode'; Row = @{ Action = 'unblockmcp'; IdentityId = '11111111-1111-1111-1111-111111111111'; ResourceAppId = '44444444-4444-4444-4444-444444444444'; AgentUserIds = ''; WasMode = 'Everything' }; Expect = 'WasMode' }
            @{ Why = 'an unknown access value'; Row = @{ Action = 'restrict'; Id = 'T_1'; WasAvailableTo = 'allowedForEveryoneAndMore'; WasDeployedTo = '' }; Expect = 'access' }
            @{ Why = 'a name in place of a group id'; Row = @{ Action = 'restrict'; Id = 'T_1'; WasAvailableTo = 'allowedForSome'; WasDeployedTo = ''; WasAllowed = '[{"resourceType":"group","resourceId":"All Staff"}]' }; Expect = 'Entra ids' }
            @{ Why = 'a rule the tool did not make'; Row = @{ Action = 'blocklocalagent'; RuleId = '1234' }; Expect = 'not made by this tool' }
        ) {
            Get-UndoRowProblem -Row ([pscustomobject]$Row) -PackageById $script:catalog | Should -Match ([regex]::Escape($Expect))
        }

        It 'keeps only undoable rows that pass, named from the catalog' {
            Mock Write-Warning { }
            $rows = @(
                [pscustomobject]@{ Action = 'block'; Result = 'Done'; Id = 'T_1'; DisplayName = '=HYPERLINK("x")' }
                [pscustomobject]@{ Action = 'block'; Result = 'Failed'; Id = 'T_2'; DisplayName = 'Beta' }
                [pscustomobject]@{ Action = 'addowner'; Result = 'Done'; Id = 'T_1'; DisplayName = 'Alpha'; IdentityId = $script:idA; UserId = 'nope' }
            )
            $kept = @(Select-UndoRows -Rows $rows -PackageById $script:catalog)
            $kept.Count | Should -Be 1
            $kept[0].DisplayName | Should -Be 'Alpha'
            Should -Invoke Write-Warning -Times 1
        }

        It 'keeps MCP undo items only when Entra confirms an agent subject, agent users and an MCP server' {
            Mock Write-Warning { }
            Mock Invoke-GraphBatch { @{ $script:idA = @{ Status = 200; Body = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.agentIdentity'; displayName = 'Identity from Entra' } }
                                         $script:idB = @{ Status = 200; Body = [pscustomobject]@{ '@odata.type' = '#microsoft.graph.servicePrincipal' } } } }
            Mock Get-AgentUserIdsByIdentity { @{ $script:idA = @($script:user) } }
            Mock Invoke-Graph { [pscustomobject]@{ value = @([pscustomobject]@{ appId = $script:app; oauth2PermissionScopes = @([pscustomobject]@{ value = 'Tools.ListInvoke.All' }) }) } }
            $ok = [pscustomobject]@{ Agent = 'Alpha'; Server = 'Mail'; IdentityId = $script:idA; AgentUserIds = @($script:user); ResourceAppId = $script:app; Target = '' }
            $person = [pscustomobject]@{ Agent = 'Alpha'; Server = 'Mail'; IdentityId = $script:idA; AgentUserIds = @('66666666-6666-6666-6666-666666666666'); ResourceAppId = $script:app; Target = 'On' }
            $notAgent = [pscustomobject]@{ Agent = 'Beta'; Server = 'Mail'; IdentityId = $script:idB; AgentUserIds = @(); ResourceAppId = $script:app; Target = 'On' }
            $kept = @(Select-McpUndoItems @($ok, $person, $notAgent))
            $kept.Count | Should -Be 1
            $kept[0].Agent | Should -Be 'Alpha'
            $kept[0].IdentityName | Should -Be 'Identity from Entra'
            Should -Invoke Write-Warning -Times 2
        }

        It 'logs removed sponsors and owners, and escapes the ids it puts in the path' {
            Mock Invoke-Graph { }
            Mock Test-Proceed { $true }
            Mock Write-Host { }
            $OutFile = Join-Path $TestDrive 'remove.csv'
            $script:LogsWritten.Clear()
            Invoke-AccountabilityRemove -Records @([pscustomobject]@{ Action = 'addsponsor'; Id = 'T_1'; DisplayName = 'Alpha'; IdentityId = $script:idA; UserId = $script:user; User = 'u@contoso.com' })
            Should -Invoke Invoke-Graph -Times 1 -ParameterFilter { $Method -eq 'DELETE' -and $Uri -like "*/$($script:idA)/microsoft.graph.agentIdentity/sponsors/$($script:user)/`$ref" }
            $log = @(Import-Csv $OutFile)
            $log[0].Action | Should -Be 'remove-sponsor'
            $log[0].Result | Should -Be 'Done'
            $script:LogsWritten.Clear()
        }
    }

    Context 'exports' {
        It 'neutralizes a cell Excel would run as a formula: <Value>' -ForEach @(
            @{ Value = '=HYPERLINK("https://x","open")' }
            @{ Value = '+cmd' }
            @{ Value = '@SUM(A1)' }
            @{ Value = "`t=1" }
            @{ Value = '-2+3' }
        ) {
            Protect-CsvCell $Value | Should -Be "'$Value"
        }
        It 'leaves an ordinary value alone: <Value>' -ForEach @(
            @{ Value = 'Contoso agent' }
            @{ Value = '-5' }
            @{ Value = '-' }
            @{ Value = '2026-10-28' }
        ) {
            Protect-CsvCell $Value | Should -Be $Value
        }
        It 'keeps every column when rows of different actions share a file' {
            $rows = @(ConvertTo-CsvRows @([pscustomobject]@{ Action = 'block'; Id = 'T_1' }, [pscustomobject]@{ Action = 'restore-access'; Id = 'T_2'; RestoredTo = 'allowedForAll' }))
            $rows[0].PSObject.Properties.Name | Should -Be @('Action', 'Id', 'RestoredTo')
        }
        It 'adds to a log the same run already wrote instead of replacing it' {
            Mock Write-Host { }
            $OutFile = Join-Path $TestDrive 'run.csv'
            $script:LogsWritten.Clear()
            Export-ActionLog -Records @([pscustomobject]@{ Action = 'block'; Result = 'Done'; Id = 'T_1' })
            Export-ActionLog -Records @([pscustomobject]@{ Action = 'restrict'; Result = 'Done'; Id = 'T_2'; WasAvailableTo = 'allowedForAll' })
            $log = @(Import-Csv $OutFile)
            $log.Count | Should -Be 2
            $log[1].WasAvailableTo | Should -Be 'allowedForAll'
            $script:LogsWritten.Clear()
        }
    }

    Context 'writes' {
        It 'leaves the identity of an agent the run did not change alone, so -WhatIf writes nothing' {
            Mock Start-Sleep { }
            Mock Set-AgentIdentityState { }
            Mock Get-AgentIdentityStateMap { @{ $script:idA = $true } }
            $records = @([pscustomobject]@{ Id = 'T_1'; Result = 'Skipped'; Identity = ''; Error = '' }, [pscustomobject]@{ Id = 'T_1'; Result = 'WhatIf'; Identity = ''; Error = '' })
            Confirm-AgentIdentityState -Records $records -PackageById $script:catalog -WantDisabled $true -WaitSeconds 0
            Should -Invoke Set-AgentIdentityState -Times 0
        }
        It 'keeps exclusions an administrator added to a block policy' {
            $existing = [pscustomobject]@{ conditions = [pscustomobject]@{ users = [pscustomobject]@{ excludeUsers = @($script:user) }; clientApplications = [pscustomobject]@{ excludeAgentIdServicePrincipals = @($script:idB) } } }
            $body = New-McpBlockPolicyBody -AppId $script:app -ResourceName 'Mail' -Subject Identities -Ids @($script:idA) -Mode 'Report-only' -ConditionsOnly -Existing $existing
            $body.conditions.users.excludeUsers | Should -Be @($script:user)
            $body.conditions.clientApplications.excludeAgentIdServicePrincipals | Should -Be @($script:idB)
            $body.conditions.clientApplications.includeAgentIdServicePrincipals | Should -Be @($script:idA)
        }
        It 'refuses a device id that could change the detection rule query' {
            $row = [pscustomobject]@{ ToolKey = 'ollama'; Tool = 'Ollama'; Device = 'lab'; DeviceId = 'abc" or 1==1 //'; Blocked = ''
                                      Evidence = [pscustomobject]@{ Processes = @([pscustomobject]@{ File = 'ollama.exe'; Path = 'C:\Users\alice\AppData\Local\Programs\Ollama\ollama.exe' }) } }
            { New-LocalAgentBlockQuery $row } | Should -Throw '*device id*'
        }
        It 'hides tokens in environment variables, headers and known formats' {
            $t = Protect-CommandLine 'GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123 node server.js -H "X-Api-Key: s3cr3t" xoxb-123456789012-abcdef'
            $t | Should -Not -Match 'ghp_|s3cr3t|xoxb-'
            $t | Should -Match 'node server\.js'
        }
    }
}

Describe 'Own app registration' {
    BeforeAll {
        $script:app = '55555555-5555-5555-5555-555555555555'
        $script:tenant = '66666666-6666-6666-6666-666666666666'
    }
    It 'asks for the mode''s scopes on the shared app' {
        $c = New-ConnectSettings -Scopes @('A.Read.All', 'A.Read.All', 'B.Read.All')
        $c.Scopes | Should -Be @('A.Read.All', 'B.Read.All')
        $c.ContainsKey('ClientId') | Should -BeFalse
    }
    It 'passes the app and its tenant, and asks only for what the app was granted at -SignIn' {
        $c = New-ConnectSettings -Scopes @('A.Read.All') -Tenant $script:tenant -Client $script:app
        $c.ClientId | Should -Be $script:app
        $c.TenantId | Should -Be $script:tenant
        $c.Scopes | Should -Be @('A.Read.All')
        $s = New-ConnectSettings -Scopes @('A.Read.All') -Tenant $script:tenant -Client $script:app -SignIn
        $s.ContainsKey('Scopes') | Should -BeFalse
    }
    It 'refuses an app without a tenant, or an id that is not a GUID' {
        { New-ConnectSettings -Scopes @('A.Read.All') -Client $script:app } | Should -Throw '*needs -TenantId*'
        { New-ConnectSettings -Scopes @('A.Read.All') -Tenant $script:tenant -Client 'my-app' } | Should -Throw '*GUID*'
    }
    It 'keeps the app and the tenant when the console asks for one more permission' {
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('A.Read.All'); TenantId = $script:tenant } }
        Mock Connect-GraphSession { $script:sent = $Connect }
        $script:ClientId = $script:app
        try { Request-GraphScope 'B.Read.All' } finally { $script:ClientId = '' }
        $script:sent.ClientId | Should -Be $script:app
        $script:sent.TenantId | Should -Be $script:tenant
        $script:sent.Scopes | Should -Be @('A.Read.All', 'B.Read.All')
    }
    It 'explains app registration errors: <Code>' -ForEach @(
        @{ Code = 'AADSTS700016'; Says = 'not found in that tenant' }
        @{ Code = 'AADSTS50011'; Says = 'redirect URI' }
        @{ Code = 'AADSTS7000218'; Says = 'public client flows' }
        @{ Code = 'AADSTS65001'; Says = 'admin consent' }
    ) {
        Get-SignInHelp "$($Code): something went wrong" | Should -Match ([regex]::Escape($Says))
    }
}

Describe 'Cached hunting results' {
    BeforeEach { $script:HuntingCache = @{} }
    It 'reads once per key for ten minutes, then again' {
        $script:reads = 0
        $read = { $script:reads++; @{ Read = $script:reads } }
        (Get-HuntingCached 'a' $read).Read | Should -Be 1
        (Get-HuntingCached 'a' $read).Read | Should -Be 1
        (Get-HuntingCached 'b' $read).Read | Should -Be 2
        $script:HuntingCache['a'].At = (Get-Date).AddMinutes(-11)
        (Get-HuntingCached 'a' $read).Read | Should -Be 3
        $script:reads | Should -Be 3
    }
    It 'keeps an empty result but not a failed read' {
        $script:reads = 0
        { Get-HuntingCached 'down' { $script:reads++; throw 'service down' } } | Should -Throw '*service down*'
        $script:HuntingCache.ContainsKey('down') | Should -BeFalse
        @(Get-HuntingCached 'none' { $script:reads++; @() }).Count | Should -Be 0
        @(Get-HuntingCached 'none' { $script:reads++; @() }).Count | Should -Be 0
        $script:reads | Should -Be 2
    }
    It 'serves every stale and risk threshold from one query, and reads again for another source or period' {
        Mock Get-ActivityIndex { @{ 't_a' = [datetimeoffset]::UtcNow.AddDays(-20); 't_b' = [datetimeoffset]::UtcNow.AddDays(-3) } }
        Mock Get-RiskyIndex { @{ 't_a' = [pscustomobject]@{ AlertCount = 1; DetectionCount = 0; Severity = 'High'; LastAlert = $null; Reasons = ''; Categories = '' } } }
        $pk = @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta'))
        @(Get-StalePackages -Days 14 -By activity -Packages $pk).id | Should -Be @('T_A')
        @(Get-StalePackages -Days 2 -By activity -Packages $pk).Count | Should -Be 2
        Should -Invoke Get-ActivityIndex -Times 1 -Exactly
        @(Get-RiskyPackages -Days 30 -MinAlerts 1 -MinSeverity High -Packages $pk).id | Should -Be @('T_A')
        @(Get-RiskyPackages -Days 30 -MinAlerts 2 -MinSeverity Low -Packages $pk).Count | Should -Be 0
        Should -Invoke Get-RiskyIndex -Times 1 -Exactly
        $null = Get-RiskyPackages -Days 30 -MinAlerts 1 -MinSeverity Low -Source Alerts -Packages $pk
        $null = Get-RiskyPackages -Days 7 -MinAlerts 1 -MinSeverity Low -Packages $pk
        Should -Invoke Get-RiskyIndex -Times 3 -Exactly
    }
    It 'reads the block audit once for every blocked-for threshold, and the kit logs each time' {
        Mock Write-Warning { }
        $logs = Join-Path $TestDrive 'logs'; New-Item -ItemType Directory -Force $logs | Out-Null
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Timestamp = [datetimeoffset]::UtcNow.AddDays(-40).ToString('o'); ActionType = 'BlockedAgent'; AgentId = 'T_A' }) }
        $pk = @((New-Pkg 'T_A' 'Alpha' -Blocked $true), (New-Pkg 'T_B' 'Beta' -Blocked $true))
        @(Get-DeleteCandidates -MinDays 30 -LogDir $logs -Packages $pk).Id | Should -Be @('T_A')
        [pscustomobject]@{ Timestamp = [datetimeoffset]::UtcNow.AddDays(-50).ToString('o'); Action = 'block'; Id = 'T_B'; Result = 'Done' } | Export-Csv (Join-Path $logs 'run.csv')
        @(Get-DeleteCandidates -MinDays 45 -LogDir $logs -Packages $pk).Id | Should -Be @('T_B')
        Should -Invoke Invoke-HuntingQuery -Times 1 -Exactly
    }
    It 'evaluates the stale, risky and blocked-for rules of a policy with one query each' {
        $pk = @((New-Pkg 'T_A' 'Alpha' -Blocked $true), (New-Pkg 'T_B' 'Beta'))
        Mock Get-Packages { $pk }
        Mock Get-ActivityIndex { @{ 't_b' = [datetimeoffset]::UtcNow.AddDays(-20) } }
        Mock Get-RiskyIndex { @{ 't_b' = [pscustomobject]@{ AlertCount = 2; DetectionCount = 0; Severity = 'Medium'; LastAlert = $null; Reasons = ''; Categories = '' } } }
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ Timestamp = [datetimeoffset]::UtcNow.AddDays(-40).ToString('o'); ActionType = 'BlockedAgent'; AgentId = 'T_A' }) }
        $doc = '{ "rules": [
            { "name": "s14", "when": { "stale": { "days": 14 } }, "then": { "action": "report" } },
            { "name": "s7", "when": { "stale": { "days": 7 } }, "then": { "action": "report" } },
            { "name": "r1", "when": { "risky": { "minSeverity": "Medium" } }, "then": { "action": "report" } },
            { "name": "r2", "when": { "risky": { "minSeverity": "Low", "minSignals": 2 } }, "then": { "action": "report" } },
            { "name": "b30", "when": { "blockedDays": 30 }, "then": { "action": "report" } },
            { "name": "b7", "when": { "blockedDays": 7 }, "then": { "action": "report" } } ] }' | ConvertFrom-Json
        $appData = $env:LOCALAPPDATA
        $env:LOCALAPPDATA = $TestDrive
        try { $plan = @(Get-PolicyPlan $doc) } finally { $env:LOCALAPPDATA = $appData }
        @($plan | ForEach-Object { @($_.Matched).id -join ',' }) | Should -Be @('T_B', 'T_B', 'T_B', 'T_B', 'T_A', 'T_A')
        Should -Invoke Get-ActivityIndex -Times 1 -Exactly
        Should -Invoke Get-RiskyIndex -Times 1 -Exactly
        Should -Invoke Invoke-HuntingQuery -Times 1 -Exactly
    }
    It 'forgets cached results and every page''s data when the catalog is read again' {
        $null = Get-HuntingCached 'activity' { @{ t_a = 1 } }
        $saved = $script:shell
        $script:shell = @{ Pages = [ordered]@{ users = @{ Load = { }; Always = $false; Loaded = $true }; plugins = @{ Load = { }; Always = $true; FilterOnly = $true; Loaded = $true }; home = @{ Load = { }; Always = $true; Loaded = $true } } }
        try { Reset-ShellPages; $pages = $script:shell.Pages } finally { $script:shell = $saved }
        $script:HuntingCache.Count | Should -Be 0
        $pages.users.Loaded | Should -BeFalse
        $pages.plugins.Loaded | Should -BeFalse
        $pages.home.Loaded | Should -BeTrue
    }
}

Describe 'Pages read once and filter by the ticked agents' {
    BeforeAll {
        function ConvertTo-RowText { param([object[]]$Rows) @($Rows | Sort-Object AgentId, ServerKey, UserId, Source, Policy | ForEach-Object { $_ | ConvertTo-Json -Depth 4 -Compress }) -join "`n" }
    }
    It 'keeps every row when nothing is ticked, and only rows of ticked agents otherwise, in any case' {
        $rows = @([pscustomobject]@{ AgentId = 'T_A' }, [pscustomobject]@{ AgentId = 'T_B' }, [pscustomobject]@{ AgentId = '' })
        @(Select-ChosenAgentRows -Rows $rows).Count | Should -Be 3
        @(Select-ChosenAgentRows -Rows $rows -OnlyIds @()).Count | Should -Be 3
        @(Select-ChosenAgentRows -Rows $rows -OnlyIds @('t_a', '')).AgentId | Should -Be @('T_A')
        @(Select-ChosenAgentRows -Rows $rows -OnlyIds @('T_C')).Count | Should -Be 0
        @(Select-ChosenAgentRows -Rows @() -OnlyIds @('T_A')).Count | Should -Be 0
        [object]::ReferenceEquals(@(Select-ChosenAgentRows -Rows $rows -OnlyIds @('T_B'))[0], $rows[1]) | Should -BeTrue
    }
    It 'gives the users of the ticked agents that a read for those agents gives' {
        Mock Get-AgentUserInteractions {
            @([pscustomobject]@{ CatalogId = 't_a'; UserId = 'u1'; Name = 'Ann'; N7 = 1; N14 = 2; N30 = 3; Last = [datetime]'2026-10-06' },
              [pscustomobject]@{ CatalogId = 't_b'; UserId = 'u2'; Name = 'Agent Bot'; N7 = 0; N14 = 0; N30 = 4; Last = [datetime]'2026-10-01' },
              [pscustomobject]@{ CatalogId = 't_b'; UserId = 'u1'; Name = 'Ann'; N7 = 2; N14 = 2; N30 = 2; Last = [datetime]'2026-10-05' },
              [pscustomobject]@{ CatalogId = 't_gone'; UserId = 'u3'; Name = 'Cy'; N7 = 0; N14 = 1; N30 = 1; Last = [datetime]'2026-09-30' })
        }
        Mock Get-AgentUserAccounts {
            $known = @{ 'u1' = [pscustomobject]@{ Found = $true; Name = 'Ann'; Upn = 'ann@contoso.com'; Kind = 'User'; Has = $false; License = 'None'; Detail = '' }
                        'u2' = [pscustomobject]@{ Found = $false; Name = ''; Upn = ''; Kind = 'Not a directory user'; Has = $null; License = 'Not applicable'; Detail = '' }
                        'u3' = [pscustomobject]@{ Found = $true; Name = 'Cy'; Upn = 'cy@contoso.com'; Kind = 'User'; Has = $true; License = 'Agent 365'; Detail = 'AGENT_365' } }
            $m = @{}; foreach ($id in $UserIds) { $m[$id] = $known[$id] }; $m
        }
        $pk = @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta'), (New-Pkg 'T_C' 'Gamma'))
        $all = Get-AgentUsersReport -Packages $pk
        foreach ($ticked in @(@('T_A'), @('t_b'), @('T_A', 'T_B'), @('T_C'))) {
            ConvertTo-RowText (Select-ChosenAgentRows -Rows $all.Rows -OnlyIds $ticked) | Should -Be (ConvertTo-RowText (Get-AgentUsersReport -Packages $pk -OnlyIds $ticked).Rows) -Because ($ticked -join ',')
        }
        @(Select-ChosenAgentRows -Rows $all.Rows).Count | Should -Be 4
    }
    It 'gives the policy hits of the ticked agents that a read for those agents gives, and keeps the tenant-wide rows' {
        Mock Get-AgentKeyMap { @{ 'app-1' = @('t_a'); 'app-2' = @('t_b') } }
        Mock Get-AgentUserMap { @{} }
        Mock Get-DlpMatchHits {
            @([pscustomobject]@{ Workload = 'W'; Where = 'Microsoft Teams'; App = 'app-1'; UserId = 'u-1'; User = 'Ann'; Item = 'Card.txt'; ItemPath = ''; PolicyId = 'p1'; Policy = 'Alpha DLP'; Rule = 'R'; Severity = ''; Actions = 'RestrictAccess'; N7 = 1; N14 = 1; N30 = 1; Last = [datetime]'2026-10-06' },
              [pscustomobject]@{ Workload = 'W'; Where = 'Microsoft Teams'; App = 'app-2'; UserId = 'u-2'; User = 'Bob'; Item = ''; ItemPath = ''; PolicyId = 'p1'; Policy = 'Alpha DLP'; Rule = 'R'; Severity = ''; Actions = ''; N7 = 0; N14 = 2; N30 = 2; Last = [datetime]'2026-10-01' },
              [pscustomobject]@{ Workload = 'W'; Where = 'Microsoft Teams'; App = ''; UserId = 'u-3'; User = 'Cy'; Item = ''; ItemPath = ''; PolicyId = 'p2'; Policy = 'Generic DLP'; Rule = 'G'; Severity = ''; Actions = ''; N7 = 0; N14 = 0; N30 = 4; Last = [datetime]'2026-09-20' })
        }
        Mock Get-PurviewAlerts { @() }
        $pk = @((New-Pkg 'T_A' 'Alpha'), (New-Pkg 'T_B' 'Beta'))
        $all = Get-AgentPolicyHitsReport -Packages $pk
        foreach ($ticked in @(@('T_A'), @('t_b'), @('T_A', 'T_B'))) {
            $fresh = Get-AgentPolicyHitsReport -Packages $pk -OnlyIds $ticked
            ConvertTo-RowText (Select-ChosenAgentRows -Rows $all.AllRows -OnlyIds $ticked) | Should -Be (ConvertTo-RowText $fresh.Rows) -Because ($ticked -join ',')
            ConvertTo-RowText $all.AllRows | Should -Be (ConvertTo-RowText $fresh.AllRows)
        }
        @(Select-ChosenAgentRows -Rows $all.AllRows -OnlyIds @('T_A', 'T_B') | Where-Object { -not $_.AgentId }).Count | Should -Be 0
        @(Select-ChosenAgentRows -Rows $all.AllRows).Count | Should -Be 3
    }
    It 'gives the MCP rows of the ticked agents that a read for those agents gives, other holders only with nothing ticked, and block state on the rows it holds' {
        $mail = 'app-mail'
        $pk = @(
            [pscustomobject]@{ id = 'P_A'; displayName = 'Alpha'; agentIdentityId = 'id-a'; platform = 'Not Available'; manifestId = $null; elementTypes = @('AgentMetadatas') },
            [pscustomobject]@{ id = 'P_C'; displayName = 'Studio'; agentIdentityId = 'id-c'; platform = 'Copilot Studio'; manifestId = $null; elementTypes = @() },
            [pscustomobject]@{ id = 'T_B'; displayName = 'Beta Blueprint'; agentIdentityId = $null; platform = 'Not Available'; manifestId = 'bp-b'; elementTypes = @('AgenticUserTemplates') })
        $g = { param($c, $app, $name, [string[]]$s, $consent = 'AllPrincipals') [pscustomobject]@{ ClientId = $c; ResourceAppId = $app; ResourceName = $name; Scopes = $s; Consent = $consent } }
        $script:mcpData = @{
            Grants = @((& $g 'bpsp-a' $mail 'Work IQ Mail MCP' @('Tools.ListInvoke.All')), (& $g 'bpsp-a' $script:AgentToolsAppId 'Agent Tools' @('McpServers.Calendar.All')),
                       (& $g 'id-c' $mail 'Work IQ Mail MCP' @('Tools.ListInvoke.All')), (& $g 'bpsp-b' $mail 'Work IQ Mail MCP' @('Tools.ListInvoke.All')),
                       (& $g 'cli' $script:AgentToolsAppId 'Agent Tools' @('McpServers.Mail.All') 'Principal'), (& $g 'bpsp-x' $script:AgentToolsAppId 'Agent Tools' @('McpServers.Excel.All')))
            Clients = @{ 'bpsp-a' = [pscustomobject]@{ Id = 'bpsp-a'; Name = 'Alpha Blueprint'; AppId = 'bp-a'; Type = 'blueprint' }; 'id-c' = [pscustomobject]@{ Id = 'id-c'; Name = 'Studio'; AppId = 'app-c'; Type = 'identity' }
                         'bpsp-b' = [pscustomobject]@{ Id = 'bpsp-b'; Name = 'Beta Blueprint'; AppId = 'bp-b'; Type = 'blueprint' }; 'bpsp-x' = [pscustomobject]@{ Id = 'bpsp-x'; Name = 'Lonely Blueprint'; AppId = 'bp-x'; Type = 'blueprint' }
                         'cli' = [pscustomobject]@{ Id = 'cli'; Name = 'Some CLI'; AppId = 'app-cli'; Type = 'app' } }
            Declared = @([pscustomobject]@{ CatalogId = 'p_c'; Agent = 'Studio'; Server = 'Work IQ Mail (Preview)'; Endpoint = '' }, [pscustomobject]@{ CatalogId = ''; Agent = 'Stranger'; Server = 'Work IQ Word (Preview)'; Endpoint = '' })
            Usage = @([pscustomobject]@{ AgentId = 'id-a'; PlatformAgentId = ''; BlueprintId = ''; AgentName = ''; Server = 'mcp_MailTools'; Calls = 4; Calls7 = 1; Calls14 = 2; Connects = 0; Errors = 0; Last = (Get-Date).AddDays(-1).ToString('o'); LastCall = (Get-Date).AddDays(-1).ToString('o'); Tools = @('SendEmail'); Via = @('Agent 365 gateway') },
                      [pscustomobject]@{ AgentId = 'id-b1'; PlatformAgentId = ''; BlueprintId = 'bp-b'; AgentName = ''; Server = 'mcp_MailTools'; Calls = 1; Calls7 = 0; Calls14 = 1; Connects = 0; Errors = 0; Last = (Get-Date).AddDays(-10).ToString('o'); LastCall = (Get-Date).AddDays(-10).ToString('o'); Tools = @('CreateDraft'); Via = @('Agent 365 gateway') },
                      [pscustomobject]@{ AgentId = 'other-1'; PlatformAgentId = ''; BlueprintId = ''; AgentName = 'Outside agent'; Server = 'mcp_MailTools'; Calls = 2; Calls7 = 2; Calls14 = 2; Connects = 0; Errors = 0; Last = (Get-Date).AddDays(-2).ToString('o'); LastCall = (Get-Date).AddDays(-2).ToString('o'); Tools = @('Read'); Via = @('Agent 365 gateway') })
        }
        Mock Get-McpGrantData { [pscustomobject]@{ Grants = $script:mcpData.Grants; Clients = $script:mcpData.Clients } }
        Mock Get-McpServerApps { @{ mail = [pscustomobject]@{ AppId = 'app-mail'; Name = 'Work IQ Mail MCP' }; agenttools = [pscustomobject]@{ AppId = $script:AgentToolsAppId; Name = 'Agent Tools' } } }
        Mock Get-AgentIdentityIds { @{ 'id-a' = [pscustomobject]@{ AppId = 'app-a'; Blueprint = 'bp-a'; Principal = 'bpsp-a' }; 'id-c' = [pscustomobject]@{ AppId = 'app-c'; Blueprint = ''; Principal = '' } } }
        Mock Get-McpBlueprintPackages { $m = @{}; if (@($Packages | Where-Object { $_.id -eq 'T_B' }).Count) { $m['T_B'] = [pscustomobject]@{ AppId = 'bp-b'; Principal = 'bpsp-b'; Identities = @('id-b1') } }; $m }
        Mock Get-McpInheritance { @{ 'bp-a' = @(@{ resourceAppId = 'app-mail'; inheritableScopes = @{ kind = 'allAllowed' } }); 'bp-b' = @(@{ resourceAppId = 'app-mail'; inheritableScopes = @{ kind = 'allAllowed' } }) } }
        Mock Get-AgentUserIdsByIdentity { @{ 'id-a' = @('u-a'); 'id-b1' = @('u-b1') } }
        Mock Get-AgentKeyMap { @{} }
        Mock Invoke-HuntingQuery { if ($Query -eq $script:McpDeclaredKql) { $script:mcpData.Declared } else { $script:mcpData.Usage } }
        Mock Get-CaPoliciesRaw { @() }
        $all = Get-McpAccessReport -Packages $pk
        foreach ($ticked in @(@('P_A'), @('p_c'), @('T_B'), @('P_A', 't_b', 'P_C'))) {
            ConvertTo-RowText (Select-ChosenAgentRows -Rows $all.Rows -OnlyIds $ticked) | Should -Be (ConvertTo-RowText (Get-McpAccessReport -Packages $pk -OnlyIds $ticked).Rows) -Because ($ticked -join ',')
        }
        $others = @($all.Rows | Where-Object { $_.Kind -ne 'Agent' })
        @($others | ForEach-Object { $_.Agent } | Sort-Object -Unique) | Should -Be @('Lonely Blueprint', 'Outside agent', 'Some CLI', 'Stranger')
        @(Select-ChosenAgentRows -Rows $all.Rows).Count | Should -Be @($all.Rows).Count
        @(Select-ChosenAgentRows -Rows $all.Rows -OnlyIds @('P_A', 'P_C', 'T_B') | Where-Object { $_.Kind -ne 'Agent' }).Count | Should -Be 0
        $block = @{ id = 'p1'; displayName = 'Block mail'; state = 'enabled'; grantControls = @{ builtInControls = @('block') }
                    conditions = @{ agentIdRiskLevels = @(); users = @{ includeUsers = @('None'); excludeUsers = @() }; agents = @{ includeAgentUsers = @('u-a'); excludeAgentUsers = @() }; applications = @{ includeApplications = @('app-mail'); excludeApplications = @() }
                                    clientApplications = @{ includeAgentIdServicePrincipals = @('id-a') } } }
        $shown = @(Select-ChosenAgentRows -Rows $all.Rows -OnlyIds @('P_A'))
        foreach ($r in $all.Rows) { Set-McpBlockState -Row $r -Policies @($block) }
        @($shown | Where-Object { $_.ServerKey -eq 'mail' })[0].Block | Should -Be 'Blocked'
    }
}

Describe 'Light and dark mode' {
    BeforeAll {
        $script:ThemedXaml = @(Get-Variable -Name '*Xaml' | Where-Object { $_.Value -is [string] -and $_.Value -match '<(Window|Style)\b' })
        # Run a script in a thread that can open windows, with the theme functions and every window's layout.
        function Invoke-InWindowThread {
            param([string]$Body)
            $rs = [runspacefactory]::CreateRunspace(); $rs.ApartmentState = 'STA'; $rs.Open()
            $ps = [powershell]::Create(); $ps.Runspace = $rs
            try {
                foreach ($v in $script:ThemedXaml) { $rs.SessionStateProxy.SetVariable($v.Name, $v.Value) }
                $rs.SessionStateProxy.SetVariable('ThemePalette', $script:ThemePalette)
                $define = foreach ($f in 'New-XamlWindow', 'Set-ConsoleTheme', 'Set-TitleBarTheme', 'New-ThemeMenu', 'Select-ConsoleTheme', 'Sync-SystemTheme') { "function $f {$((Get-Item "function:$f").ScriptBlock)}" }
                $out = $ps.AddScript("Add-Type -AssemblyName PresentationFramework`n" + ($define -join "`n") + "`n" + $Body).Invoke()
                if ($ps.HadErrors) { throw ($ps.Streams.Error | Select-Object -First 1) }
                $out
            } finally { $ps.Dispose(); $rs.Dispose() }
        }
        function Get-Contrast {
            param([string]$One, [string]$Other)
            $light = foreach ($hex in $One, $Other) {
                $c = foreach ($i in 1, 3, 5) { $v = [Convert]::ToInt32($hex.Substring($i, 2), 16) / 255; if ($v -le 0.03928) { $v / 12.92 } else { [math]::Pow(($v + 0.055) / 1.055, 2.4) } }
                0.2126 * $c[0] + 0.7152 * $c[1] + 0.0722 * $c[2]
            }
            (($light | Measure-Object -Maximum).Maximum + 0.05) / (($light | Measure-Object -Minimum).Minimum + 0.05)
        }
    }
    It 'names the same colours in both themes' {
        @($script:ThemePalette.Dark.Keys) | Should -Be @($script:ThemePalette.Light.Keys)
        foreach ($t in 'Light', 'Dark') { foreach ($v in $script:ThemePalette[$t].Values) { $v | Should -Match '^#[0-9A-F]{6}$' } }
    }
    It 'leaves no window with a fixed colour, or with a colour the themes do not have' {
        $script:ThemedXaml.Count | Should -BeGreaterOrEqual 16
        $styles = [regex]::Matches(($script:ThemedXaml.Value -join "`n"), 'x:Key="(\w+)"').ForEach({ $_.Groups[1].Value })
        foreach ($v in $script:ThemedXaml) {
            $text = $v.Value -replace '<DropShadowEffect [^>]*>', ''
            [regex]::Matches($text, '(?:Background|Foreground|Brush|Fill|Stroke|Value|Color)="(?:#[0-9A-Fa-f]{3,8}|White|Black|\w*Gr[ae]y)"').Value | Should -BeNullOrEmpty -Because "$($v.Name) must follow the theme"
            @([regex]::Matches($text, '\{(?:Dynamic|Static)Resource (\w+)\}').ForEach({ $_.Groups[1].Value }) | Where-Object { $_ -notin $styles -and -not $script:ThemePalette.Light.Contains($_) }) | Should -BeNullOrEmpty -Because "$($v.Name) uses them"
            $text | Should -Not -Match ('\{StaticResource (' + (@($script:ThemePalette.Light.Keys) -join '|') + ')\}') -Because 'a static reference keeps the colour it had when the window opened'
        }
    }
    It 'keeps text readable in dark mode' {
        $c = $script:ThemePalette.Dark
        $pairs = @(foreach ($t in 'Ink', 'Muted', 'Accent', 'DangerText', 'Warning', 'SuccessText') { foreach ($b in 'Card', 'Canvas', 'SurfaceAlt', 'RowHover', 'AccentSoft') { , @($t, $b) } })
        $pairs += , @('AccentDark', 'AccentSoft'); $pairs += , @('DangerText', 'DangerSoft'); $pairs += , @('Warning', 'WarningSoft'); $pairs += , @('SuccessText', 'SuccessSoft'); $pairs += , @('Accent', 'SegOn')
        foreach ($f in 'AccentFill', 'DangerFill', 'SuccessFill') { $pairs += , @('OnFill', $f) }
        @(foreach ($p in $pairs) { $r = Get-Contrast $c[$p[0]] $c[$p[1]]; if ($r -lt 4.5) { '{0} on {1}: {2:N2}' -f $p[0], $p[1], $r } }) | Should -BeNullOrEmpty
    }
    It 'recolours an open window at once, both ways, plain table text included' -Skip:(-not $IsWindows) {
        $seen = Invoke-InWindowThread @'
Set-ConsoleTheme 'Light'
$win = New-XamlWindow $GuiXaml
$look = { '{0} {1} {2}' -f $win.Background.Color, $win.FindName('Account').Foreground.Color, $win.FindName('Grid').Foreground.Color }
& $look; Set-ConsoleTheme 'Dark'; & $look; Set-ConsoleTheme 'Light'; & $look
$win.Close()
[Windows.SystemColors]::ControlTextBrush.Color.ToString()
'@
        $of = { param($Theme, $Name) '#FF' + $script:ThemePalette[$Theme][$Name].Substring(1) }
        $light = '{0} {1} {2}' -f (& $of 'Light' 'Canvas'), (& $of 'Light' 'Ink'), $seen[3]
        $seen[0..2] | Should -Be @($light, ('{0} {1} {1}' -f (& $of 'Dark' 'Canvas'), (& $of 'Dark' 'Ink')), $light)
    }
    It 'offers light, dark and the Windows setting, and applies and keeps the choice' -Skip:(-not $IsWindows) {
        $seen = Invoke-InWindowThread @'
function Resolve-ConsoleTheme { param($Preference) if ($Preference -eq 'System') { $script:Windows } else { $Preference } }
function Set-ConsoleSetting { param($Name, $Value) $script:Saved = "$Name=$Value" }
function Update-ThemeButton { }
$script:Windows = 'Dark'; $script:ThemeChoice = 'System'; Set-ConsoleTheme 'Dark'
$win = New-XamlWindow $GuiXaml
$menu = New-ThemeMenu -Button $win.FindName('BtnTheme')
$name = { param($i) [Windows.Automation.AutomationProperties]::GetName($i) }
@($menu.Items | ForEach-Object { & $name $_ }) -join ', '
'ticked: ' + (@($menu.Items | Where-Object { $_.Header.Children[0].Text } | ForEach-Object { & $name $_ }) -join ', ')
foreach ($i in 0, 1, 2) { $menu.Items[$i].RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.MenuItem]::ClickEvent)); "$script:Theme $script:Saved" }
$script:Windows = 'Light'; Sync-SystemTheme; "Windows turned light: $script:Theme"
Select-ConsoleTheme 'Dark'; Sync-SystemTheme; "chosen dark: $script:Theme"
$win.Close()
'@
        $seen | Should -Be @('Light, Dark, Use Windows setting', 'ticked: Use Windows setting', 'Light Theme=Light', 'Dark Theme=Dark', 'Dark Theme=System', 'Windows turned light: Light', 'chosen dark: Dark')
    }
    It 'opens every window in both themes' -Skip:(-not $IsWindows) {
        Invoke-InWindowThread @'
foreach ($theme in 'Light', 'Dark') {
    Set-ConsoleTheme $theme
    foreach ($v in Get-Variable -Name '*Xaml' | Where-Object { $_.Value -match '^\s*<Window' }) {
        $win = New-XamlWindow $v.Value
        if ($win.Background.Color.ToString().Substring(3) -notin $ThemePalette[$theme].Canvas.Substring(1), $ThemePalette[$theme].Card.Substring(1)) { "$($v.Name) in ${theme}: $($win.Background)" }
        $win.Close()
    }
}
'@ | Should -BeNullOrEmpty
    }
    It 'opens in the theme chosen last, otherwise in the one Windows uses' {
        foreach ($case in @('Dark', 'Dark'), @('light', 'Light'), @('System', 'System'), @('', 'System'), @('nonsense', 'System')) {
            Mock Get-ConsoleSetting { @{ Theme = $case[0] } }
            Get-ThemeChoice | Should -BeExactly $case[1]
        }
        Mock Get-ItemPropertyValue { 0 }
        Resolve-ConsoleTheme -Preference 'Light' | Should -Be 'Light'
        Resolve-ConsoleTheme -Preference '' | Should -Be 'Dark'
        Resolve-ConsoleTheme -Preference 'nonsense' | Should -Be 'Dark'
        Mock Get-ItemPropertyValue { 1 }
        Resolve-ConsoleTheme -Preference 'dark' | Should -BeExactly 'Dark'
        Resolve-ConsoleTheme -Preference '' | Should -Be 'Light'
        Mock Get-ItemPropertyValue { throw 'no such value' }
        Resolve-ConsoleTheme -Preference '' | Should -Be 'Light'
    }
    It 'keeps the choice in a settings file, and starts afresh from one it cannot read' {
        $file = Join-Path $TestDrive 'new folder/settings.json'
        (Get-ConsoleSetting -Path $file).Count | Should -Be 0
        Set-ConsoleSetting -Name 'Other' -Value 'kept' -Path $file
        Set-ConsoleSetting -Name 'Theme' -Value 'Dark' -Path $file
        $saved = Get-ConsoleSetting -Path $file
        $saved['Theme'] | Should -Be 'Dark'
        $saved['Other'] | Should -Be 'kept'
        foreach ($bad in '{ not json', '[1, 2]', '"text"', '') {
            Set-Content -LiteralPath $file -Value $bad
            (Get-ConsoleSetting -Path $file).Count | Should -Be 0
        }
        Set-ConsoleSetting -Name 'Theme' -Value 'Light' -Path $file
        (Get-ConsoleSetting -Path $file)['Theme'] | Should -Be 'Light'
    }
}

Describe 'Script hygiene' {
    It 'passes no -replace, -split, -join or -f expression as a method argument other than the last: <Name>' -ForEach @(
        @{ Name = 'Agent365-Bulk-Actions.ps1'; Path = (Join-Path $PSScriptRoot '..\Agent365-Bulk-Actions.ps1') }
        @{ Name = 'tools/Watch-GraphApi.ps1'; Path = (Join-Path $PSScriptRoot '..\tools\Watch-GraphApi.ps1') }
    ) {
        # Inside a method call a comma separates arguments, so $x.M($a -replace 'p', 'r') passes two arguments, not one.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $ops = 'Ireplace', 'Creplace', 'Isplit', 'Csplit', 'Join', 'Format'
        $found = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Arguments.Count -gt 1 }, $true) | Where-Object {
            $list = @($_.Arguments)
            @($list[0..($list.Count - 2)] | Where-Object { $_ -is [System.Management.Automation.Language.BinaryExpressionAst] -and [string]$_.Operator -in $ops }).Count
        } | ForEach-Object { '{0}: {1}' -f $_.Extent.StartLineNumber, $_.Extent.Text })
        $found | Should -BeNullOrEmpty
    }
}

Describe 'Starting from a download' -Skip:(-not $IsWindows) {
    BeforeAll {
        $script:LauncherFile = Join-Path $PSScriptRoot '..\Start-Console.cmd'
        $script:LauncherText = [IO.File]::ReadAllText($script:LauncherFile)
        function Set-FromInternet { param([string]$Path) Set-Content -LiteralPath $Path -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3" }
        function Test-FromInternet { param([string]$Path) [bool](Get-Item -LiteralPath $Path -Stream * | Where-Object Stream -EQ 'Zone.Identifier') }
        # A folder as a browser and Explorer leave it, with a stand-in for the tool that notes what it was started with.
        function New-Download {
            param([string]$Name, [switch]$NoTool)
            $folder = Join-Path $TestDrive $Name
            New-Item -ItemType Directory -Path (Join-Path $folder 'tools') -Force | Out-Null
            Copy-Item -LiteralPath $script:LauncherFile -Destination (Join-Path $folder 'Start-Console.cmd')
            Set-Content -LiteralPath (Join-Path $folder 'tools\other.ps1') -Value '# other'
            if (-not $NoTool) { Set-Content -LiteralPath (Join-Path $folder 'Agent365-Bulk-Actions.ps1') -Value 'Set-Content -LiteralPath (Join-Path $PSScriptRoot ''ran.txt'') -Value ($args -join '' '')' }
            Get-ChildItem -LiteralPath $folder -Recurse -File | ForEach-Object { Set-FromInternet $_.FullName }
            $folder
        }
        function Invoke-Launcher {
            param([string]$Folder, [string]$SearchPath)
            $start = [Diagnostics.ProcessStartInfo]::new($env:ComSpec, '/d /c ""' + (Join-Path $Folder 'Start-Console.cmd') + '""')
            $start.UseShellExecute = $false; $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true
            # A double-click starts it in its own folder, where cmd.exe looks for a program before the system path unless told not to.
            $start.WorkingDirectory = $Folder
            [void]$start.Environment.Remove('PSExecutionPolicyPreference')
            [void]$start.Environment.Remove('NoDefaultCurrentDirectoryInExePath')
            if ($SearchPath) { $start.Environment['PATH'] = $SearchPath }
            $run = [Diagnostics.Process]::Start($start)
            $run.StandardInput.Close()
            $output = $run.StandardOutput.ReadToEnd()
            $run.WaitForExit()
            [pscustomobject]@{ Output = $output; Exit = $run.ExitCode }
        }
    }
    It 'unblocks the script only and starts the console, in a folder with spaces, brackets, an ampersand and a percent sign' {
        $folder = New-Download 'Agent365 Bulk (1) & main 100%'
        $null = Invoke-Launcher -Folder $folder
        Get-Content -LiteralPath (Join-Path $folder 'ran.txt') | Should -Be '-Gui'
        Test-FromInternet (Join-Path $folder 'Agent365-Bulk-Actions.ps1') | Should -BeFalse
        Test-FromInternet (Join-Path $folder 'tools\other.ps1') | Should -BeTrue
        Test-FromInternet (Join-Path $folder 'Start-Console.cmd') | Should -BeTrue
    }
    It 'runs PowerShell from the system path, never a program of the same name placed in its folder' {
        $folder = New-Download 'planted'
        foreach ($name in 'pwsh.bat', 'pwsh.cmd', 'where.bat', 'where.cmd') {
            Set-Content -LiteralPath (Join-Path $folder $name) -Value "@echo $name> `"%~dp0planted.txt`"" -Encoding ascii
        }
        $null = Invoke-Launcher -Folder $folder
        Test-Path -LiteralPath (Join-Path $folder 'planted.txt') | Should -BeFalse
        Get-Content -LiteralPath (Join-Path $folder 'ran.txt') | Should -Be '-Gui'
    }
    It 'touches nothing when it was started without the rest of the tool, as from inside the ZIP or moved to Downloads' {
        $folder = New-Download 'alone' -NoTool
        $result = Invoke-Launcher -Folder $folder
        $result.Exit | Should -Be 1
        $result.Output | Should -Match 'Extract the whole ZIP'
        Test-FromInternet (Join-Path $folder 'tools\other.ps1') | Should -BeTrue
    }
    It 'says what to do when PowerShell 7 is missing' {
        $folder = New-Download 'no pwsh'
        $result = Invoke-Launcher -Folder $folder -SearchPath (Join-Path $env:SystemRoot 'System32')
        $result.Exit | Should -Be 1
        $result.Output | Should -Match 'winget install Microsoft\.PowerShell'
        Test-Path -LiteralPath (Join-Path $folder 'ran.txt') | Should -BeFalse
    }
    It 'leaves the execution policy alone' {
        $script:LauncherText | Should -Not -Match '(?i)-ExecutionPolicy|Bypass'
    }
    It 'keeps the line endings a batch file needs, also in the ZIP' {
        $script:LauncherText -replace "`r`n", '' | Should -Not -Match "`n"
        [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\.gitattributes')) | Should -Match '\*\.cmd -text'
    }
    It 'is ASCII, like everything else in the tool' {
        $script:LauncherText | Should -Not -Match '[^\x00-\x7F]'
    }
}

Describe 'Telling people their copy is not the latest' {
    BeforeEach {
        $script:keepCheckFile = $script:UpdateCheckFile
        $script:UpdateCheckFile = Join-Path $TestDrive 'update-check.json'
        if (Test-Path -LiteralPath $script:UpdateCheckFile) { Remove-Item -LiteralPath $script:UpdateCheckFile }
        $script:latestId = '1111111111111111111111111111111111111111'
        Mock Invoke-RestMethod { @{ tree = @(@{ path = 'README.md'; sha = 'ffffffffffffffffffffffffffffffffffffffff' }, @{ path = 'Agent365-Bulk-Actions.ps1'; sha = $script:latestId }) } }
        Mock Test-SignInPromptPossible { $true }
    }
    AfterEach { $script:UpdateCheckFile = $script:keepCheckFile; $env:A365_BULK_ACTIONS_NO_UPDATE_CHECK = $null }
    BeforeAll {
        function Set-LastCheck { param([double]$HoursAgo, [string]$Latest, [string]$Copy = '') @{ At = (Get-Date).ToUniversalTime().AddHours(-$HoursAgo).ToString('o'); Copy = $Copy; Latest = $Latest } | ConvertTo-Json | Set-Content -LiteralPath $script:UpdateCheckFile }
        function New-Copy { param([string]$Folder = 'copy') $d = Join-Path $TestDrive $Folder; $null = New-Item -ItemType Directory -Force -Path $d; $f = Join-Path $d 'Agent365-Bulk-Actions.ps1'; [IO.File]::WriteAllText($f, "hello`n"); $f }
        $script:HelloId = 'ce013625030ba8dba906f756967f9e9ca394464a'
    }
    It 'names a file the way git does, whatever its line endings' {
        Get-GitBlobId -Path (New-Copy) | Should -Be $script:HelloId
        $crlf = Join-Path $TestDrive 'crlf.ps1'; [IO.File]::WriteAllText($crlf, "hello`r`n")
        Get-GitBlobId -Path $crlf | Should -Be $script:HelloId
        $bytes = Join-Path $TestDrive 'bytes.ps1'; [IO.File]::WriteAllBytes($bytes, [byte[]](0xE9, 0x0A))
        Get-GitBlobId -Path $bytes | Should -Be (git hash-object --no-filters $bytes)
    }
    It 'asks GitHub only for this script, and at most once a day' {
        Get-LatestBlobId | Should -Be $script:latestId
        Get-LatestBlobId | Should -Be $script:latestId
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Uri -eq $script:LatestTree -and $TimeoutSec -le 3 }
        Set-LastCheck -HoursAgo 25 -Latest $script:latestId
        $script:latestId = '2222222222222222222222222222222222222222'
        Get-LatestBlobId | Should -Be '2222222222222222222222222222222222222222'
    }
    It 'tries again within the hour when GitHub gave no answer, and stays quiet meanwhile' {
        Mock Invoke-RestMethod { throw 'no network' }
        Get-LatestBlobId | Should -Be ''
        Get-LatestBlobId | Should -Be ''
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        Set-LastCheck -HoursAgo 2 -Latest ''
        Get-LatestBlobId | Should -Be ''
        Should -Invoke Invoke-RestMethod -Times 2 -Exactly
    }
    It 'keeps what it last heard when GitHub cannot be reached' {
        Mock Invoke-RestMethod { throw 'no network' }
        Set-LastCheck -HoursAgo 30 -Latest $script:latestId
        Get-LatestBlobId | Should -Be $script:latestId
    }
    It 'accepts nothing that is not a git id, from GitHub or from its own file' {
        $script:latestId = 'not an id'
        Get-LatestBlobId | Should -Be ''
        Set-Content -LiteralPath $script:UpdateCheckFile -Value 'not json'
        $script:latestId = '3333333333333333333333333333333333333333'
        Get-LatestBlobId | Should -Be '3333333333333333333333333333333333333333'
        Set-LastCheck -HoursAgo 0.5 -Latest '../../evil'
        Get-LatestBlobId | Should -Be ''
    }
    It 'says so only when this copy differs from the latest' {
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeTrue
        Set-LastCheck -HoursAgo 1 -Latest $script:HelloId -Copy $script:HelloId
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeFalse
    }
    It 'does not tell a fresh download it is out of date because of an answer from before it existed' {
        Set-LastCheck -HoursAgo 1 -Latest '4444444444444444444444444444444444444444' -Copy '4444444444444444444444444444444444444444'
        $script:latestId = $script:HelloId
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeFalse
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly
        Set-LastCheck -HoursAgo 1 -Latest '4444444444444444444444444444444444444444' -Copy '4444444444444444444444444444444444444444'
        Mock Invoke-RestMethod { throw 'no network' }
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeFalse
    }
    It 'keeps telling an old copy from its saved answer, without asking again' {
        Set-LastCheck -HoursAgo 1 -Latest '4444444444444444444444444444444444444444' -Copy $script:HelloId
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeTrue
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }
    It 'stays quiet when GitHub gave no answer' {
        Mock Invoke-RestMethod { throw 'no network' }
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeFalse
    }
    It 'does not ask at all when turned off, in a git checkout, or with nobody watching' {
        $env:A365_BULK_ACTIONS_NO_UPDATE_CHECK = '1'
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeFalse
        $env:A365_BULK_ACTIONS_NO_UPDATE_CHECK = $null
        $checkout = New-Copy -Folder 'checkout'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path (Split-Path -Parent $checkout) '.git')
        Test-UpdateAvailable -ScriptPath $checkout | Should -BeFalse
        Mock Test-SignInPromptPossible { $false }
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeFalse
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }
    It 'never stops the tool, even if something unexpected goes wrong' {
        Mock Get-LatestBlobId { throw 'unexpected' }
        Test-UpdateAvailable -ScriptPath (New-Copy) | Should -BeFalse
        Test-UpdateAvailable -ScriptPath (Join-Path $TestDrive 'missing\Agent365-Bulk-Actions.ps1') | Should -BeFalse
    }
    It 'hides the console button until there is something to say' {
        $GuiXaml | Should -Match 'x:Name="BtnNewVersion"[^>]*Visibility="Collapsed"'
    }
}

Describe 'Saved sign-in kept through a failed sign-in' {
    BeforeEach {
        $script:keepPath = $script:SavedSignInPath
        $script:SavedSignInPath = Join-Path $TestDrive 'mg.authrecord.json'
        Set-Content -LiteralPath $script:SavedSignInPath -Value '{"username":"admin@contoso.com"}' -NoNewline
    }
    AfterEach { $script:SavedSignInPath = $script:keepPath }

    It 'puts the record back when a failed attempt deleted it, and still reports the failure' {
        { Invoke-KeepingSavedSignIn { Remove-Item -LiteralPath $script:SavedSignInPath; throw 'User canceled authentication.' } } | Should -Throw '*canceled*'
        Get-Content -LiteralPath $script:SavedSignInPath -Raw | Should -Be '{"username":"admin@contoso.com"}'
    }
    It 'leaves a record a successful sign-in wrote alone' {
        Invoke-KeepingSavedSignIn { Set-Content -LiteralPath $script:SavedSignInPath -Value '{"username":"new@contoso.com"}' -NoNewline }
        Get-Content -LiteralPath $script:SavedSignInPath -Raw | Should -Be '{"username":"new@contoso.com"}'
    }
    Context 'where a sign-in goes' {
        BeforeEach {
            Mock Set-SignInMethod {}
            Mock Connect-MgGraph { $script:signInTenant = $TenantId }
            Set-Content -LiteralPath $script:SavedSignInPath -Value '{"tenantId":"66666666-6666-6666-6666-666666666666"}' -NoNewline
        }
        It 'goes to the tenant of the saved session, not to the common address Entra refuses directory permissions at' {
            Connect-GraphSession -Connect @{ Scopes = @('Policy.Read.All') } -DeviceCode
            $script:signInTenant | Should -Be '66666666-6666-6666-6666-666666666666'
        }
        It 'goes to any work account with no saved session, with an unreadable one, or when starting over' {
            Connect-GraphSession -Connect @{ Scopes = @('Policy.Read.All') } -DeviceCode -Fresh
            $script:signInTenant | Should -Be 'organizations'
            Set-Content -LiteralPath $script:SavedSignInPath -Value 'not json'
            Connect-GraphSession -Connect @{ Scopes = @('Policy.Read.All') } -DeviceCode
            $script:signInTenant | Should -Be 'organizations'
            Remove-Item -LiteralPath $script:SavedSignInPath
            Connect-GraphSession -Connect @{ Scopes = @('Policy.Read.All') } -DeviceCode
            $script:signInTenant | Should -Be 'organizations'
        }
        It 'keeps a tenant the caller chose, and leaves the settings it was given alone' {
            $given = @{ Scopes = @('Policy.Read.All'); TenantId = '77777777-7777-7777-7777-777777777777' }
            Connect-GraphSession -Connect $given -DeviceCode
            $script:signInTenant | Should -Be '77777777-7777-7777-7777-777777777777'
            $bare = @{ Scopes = @('Policy.Read.All') }
            Connect-GraphSession -Connect $bare -DeviceCode
            $bare.ContainsKey('TenantId') | Should -BeFalse
        }
    }
    It 'says an administrator must consent when a permission request fails' {
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('User.Read'); TenantId = '66666666-6666-6666-6666-666666666666' } }
        Mock Connect-GraphSession { throw 'Sign-in was cancelled before it finished.' }
        { Request-GraphScope 'AgentIdentityBlueprint.ReadWrite.All' } | Should -Throw "*AgentIdentityBlueprint.ReadWrite.All needs an administrator's consent*"
    }
}
