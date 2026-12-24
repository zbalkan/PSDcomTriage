#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    Get-Module -Name 'PSDcomTriage' -All | Remove-Module -Force -ErrorAction SilentlyContinue
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath 'PSDcomTriage.psd1') -Force

    function ConvertTo-SdBytes {
        param([string]$Sddl)
        $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
        $bytes = [byte[]]::new($sd.BinaryLength)
        $sd.GetBinaryForm($bytes, 0)
        , $bytes
    }

    $script:UserSid = 'S-1-5-21-1000-2000-3000-1001'
    $script:OtherSid = 'S-1-5-21-1000-2000-3000-1002'
    $script:AppId = '{22222222-2222-2222-2222-222222222222}'
    # Administrators: all rights; SYSTEM: local launch and activation (0xB).
    $script:Baseline = ConvertTo-SdBytes 'O:BAG:BAD:(A;;0x1F;;;BA)(A;;0xB;;;SY)'
    $script:Params = @{ UserSid = $script:UserSid; OtherSid = $script:OtherSid; AppId = $script:AppId; Baseline = $script:Baseline }
}

Describe 'PSDcomTriage remediation (pure functions)' {

    Context 'Eligibility policy' {
        BeforeAll {
            $script:NewCase = {
                param([hashtable]$Override = @{})
                $c = [ordered]@{
                    Classification = 'ThirdPartyDenied'; RegistrationType = 'ClassicCOM'; AppIdRegistered = $true
                    Locality = 'Local'; Right = 'Activation'; Scope = 'Application'; RequesterKind = 'User'
                    Clsid = '{11111111-1111-1111-1111-111111111111}'; AppId = '{22222222-2222-2222-2222-222222222222}'; DisplayName = 'Example App'
                }
                foreach ($k in $Override.Keys) { $c[$k] = $Override[$k] }
                [pscustomobject]$c
            }
        }

        It 'UT-01 refuses WindowsByDesign cases and points to suppression' {
            $case = & $script:NewCase @{ Classification = 'WindowsByDesign' }
            InModuleScope PSDcomTriage -Parameters @{ Case = $case; Sid = $script:UserSid } {
                param($Case, $Sid)
                $r = Get-RepairEligibility -Case $Case -Sid $Sid -IncludeVendorReview
                $r.Eligible | Should -BeFalse
                $r.Reason | Should -Match 'KB4022522'
            }
        }

        It 'UT-03 accepts a local third-party denial' {
            $case = & $script:NewCase
            InModuleScope PSDcomTriage -Parameters @{ Case = $case; Sid = $script:UserSid } {
                param($Case, $Sid)
                (Get-RepairEligibility -Case $Case -Sid $Sid).Eligible | Should -BeTrue
            }
        }

        It 'UT-04 refuses remote denials' {
            $case = & $script:NewCase @{ Locality = 'Remote' }
            InModuleScope PSDcomTriage -Parameters @{ Case = $case; Sid = $script:UserSid } {
                param($Case, $Sid)
                (Get-RepairEligibility -Case $Case -Sid $Sid).Eligible | Should -BeFalse
            }
        }

        It 'UT-05 refuses an unknown permission type' {
            $case = & $script:NewCase @{ Right = 'Unknown' }
            InModuleScope PSDcomTriage -Parameters @{ Case = $case; Sid = $script:UserSid } {
                param($Case, $Sid)
                (Get-RepairEligibility -Case $Case -Sid $Sid).Eligible | Should -BeFalse
            }
        }

        It 'UT-06 refuses an invalid requester SID' {
            $case = & $script:NewCase
            InModuleScope PSDcomTriage -Parameters @{ Case = $case } {
                param($Case)
                (Get-RepairEligibility -Case $Case -Sid 'not-a-sid').Eligible | Should -BeFalse
            }
        }

        It 'Requires -IncludeVendorReview for MicrosoftProduct cases' {
            $case = & $script:NewCase @{ Classification = 'MicrosoftProduct' }
            InModuleScope PSDcomTriage -Parameters @{ Case = $case; Sid = $script:UserSid } {
                param($Case, $Sid)
                (Get-RepairEligibility -Case $Case -Sid $Sid).Eligible | Should -BeFalse
                (Get-RepairEligibility -Case $Case -Sid $Sid -IncludeVendorReview).Eligible | Should -BeTrue
            }
        }

        It 'Refuses AppContainer requesters and non-classic registrations' {
            $container = & $script:NewCase @{ RequesterKind = 'AppContainer' }
            $winrt = & $script:NewCase @{ RegistrationType = 'WinRT' }
            InModuleScope PSDcomTriage -Parameters @{ A = $container; B = $winrt; Sid = $script:UserSid } {
                param($A, $B, $Sid)
                (Get-RepairEligibility -Case $A -Sid $Sid).Eligible | Should -BeFalse
                (Get-RepairEligibility -Case $B -Sid $Sid).Eligible | Should -BeFalse
            }
        }

        It 'Reports AlreadyRemediated cases as AlreadyGranted' {
            $case = & $script:NewCase @{ Classification = 'AlreadyRemediated' }
            InModuleScope PSDcomTriage -Parameters @{ Case = $case; Sid = $script:UserSid } {
                param($Case, $Sid)
                (Get-RepairEligibility -Case $Case -Sid $Sid).Status | Should -Be 'AlreadyGranted'
            }
        }
    }

    Context 'Case snapshot' {
        It 'UT-02 drops the caller''s classification and recomputes requester kind and locality' {
            $tampered = [pscustomobject]@{
                Clsid = '{11111111-1111-1111-1111-111111111111}'; AppId = '{22222222-2222-2222-2222-222222222222}'
                Sid = $script:UserSid; SidList = @($script:UserSid); Right = 'Activation'
                Locality = 'Local'; LocalityRaw = 'Remote'; Address = '10.0.0.5'
                ContainerSid = 'S-1-15-2-1-2-3'; RequesterKind = 'SYSTEM'
                Classification = 'ThirdPartyDenied'; RemediationType = 'GrantRight'; LastSeen = [datetime]::UtcNow
            }
            InModuleScope PSDcomTriage -Parameters @{ Case = $tampered } {
                param($Case)
                $s = New-RepairCaseSnapshot -Case $Case
                $s.PSObject.Properties['Classification'] | Should -BeNullOrEmpty
                $s.RequesterKind | Should -Be 'AppContainer'
                $s.Locality | Should -Be 'Remote'
            }
        }

        It 'Rejects objects that are not cases' {
            InModuleScope PSDcomTriage {
                { New-RepairCaseSnapshot -Case ([pscustomobject]@{ Name = 'x' }) } | Should -Throw '*not a PSDcomTriage case*'
            }
        }

        It 'UT-16 expands collapsed user cases into one requester per SID' {
            $collapsed = [pscustomobject]@{ SidList = @($script:UserSid, $script:OtherSid); Account = '2 users' }
            InModuleScope PSDcomTriage -Parameters @{ Snapshot = $collapsed; A = $script:UserSid; B = $script:OtherSid } {
                param($Snapshot, $A, $B)
                $r = @(Get-RepairRequester -Snapshot $Snapshot)
                $r.Count | Should -Be 2
                $r.Sid | Should -Be @($A, $B)
                $r.Account | Should -Not -Contain '2 users'
            }
        }
    }

    Context 'Descriptor transformation' {
        It 'Adds an allow entry with COM_RIGHTS_EXECUTE and the local right' {
            InModuleScope PSDcomTriage -Parameters $script:Params {
                param($UserSid, $OtherSid, $AppId, $Baseline)
                $r = Add-ComAclGrant -Bytes $Baseline -Sid $UserSid -RequiredMask 0x8
                $r.Status | Should -Be 'Changed'
                $r.NewMask | Should -Be 0x9
                $aces = ConvertFrom-ComSecurityDescriptor $r.Bytes
                (Test-ComAclGrant -Ace $aces -RequesterSid $UserSid -RequiredMask 0x8).Result | Should -Be 'GrantedToRequester'
            }
        }

        It 'UT-07 reports an existing grant as AlreadyGranted' {
            $bytes = ConvertTo-SdBytes "O:BAG:BAD:(A;;0x1F;;;BA)(A;;0x9;;;$($script:UserSid))"
            InModuleScope PSDcomTriage -Parameters @{ Bytes = $bytes; Sid = $script:UserSid } {
                param($Bytes, $Sid)
                (Add-ComAclGrant -Bytes $Bytes -Sid $Sid -RequiredMask 0x8).Status | Should -Be 'AlreadyGranted'
            }
        }

        It 'UT-08 refuses when an explicit deny applies to the requester' {
            $bytes = ConvertTo-SdBytes 'O:BAG:BAD:(D;;0x9;;;WD)(A;;0x1F;;;BA)'
            InModuleScope PSDcomTriage -Parameters @{ Bytes = $bytes; Sid = $script:UserSid } {
                param($Bytes, $Sid)
                (Add-ComAclGrant -Bytes $Bytes -Sid $Sid -RequiredMask 0x8).Status | Should -Be 'Conflict'
            }
        }

        It 'UT-09, UT-10 and UT-11 keep unrelated allow and deny entries, owner and group' {
            $bytes = ConvertTo-SdBytes "O:SYG:SYD:(D;;0x3;;;$($script:OtherSid))(A;;0x1F;;;BA)(A;;0xB;;;SY)"
            InModuleScope PSDcomTriage -Parameters @{ Bytes = $bytes; Sid = $script:UserSid } {
                param($Bytes, $Sid)
                $before = [System.Security.AccessControl.RawSecurityDescriptor]::new($Bytes, 0)
                $r = Add-ComAclGrant -Bytes $Bytes -Sid $Sid -RequiredMask 0x2
                $after = [System.Security.AccessControl.RawSecurityDescriptor]::new($r.Bytes, 0)
                $after.Owner | Should -Be $before.Owner
                $after.Group | Should -Be $before.Group
                $after.ControlFlags | Should -Be $before.ControlFlags
                $after.DiscretionaryAcl.Count | Should -Be ($before.DiscretionaryAcl.Count + 1)
                for ($i = 0; $i -lt $before.DiscretionaryAcl.Count; $i++) {
                    $after.DiscretionaryAcl[$i].SecurityIdentifier | Should -Be $before.DiscretionaryAcl[$i].SecurityIdentifier
                    $after.DiscretionaryAcl[$i].AccessMask | Should -Be $before.DiscretionaryAcl[$i].AccessMask
                    $after.DiscretionaryAcl[$i].AceQualifier | Should -Be $before.DiscretionaryAcl[$i].AceQualifier
                }
            }
        }

        It 'Extends an existing allow entry instead of adding a second one' {
            $bytes = ConvertTo-SdBytes "O:BAG:BAD:(A;;0x3;;;$($script:UserSid))"
            InModuleScope PSDcomTriage -Parameters @{ Bytes = $bytes; Sid = $script:UserSid } {
                param($Bytes, $Sid)
                $r = Add-ComAclGrant -Bytes $Bytes -Sid $Sid -RequiredMask 0x8
                $r.Status | Should -Be 'Changed'
                $r.NewMask | Should -Be 0xB
                ([System.Security.AccessControl.RawSecurityDescriptor]::new($r.Bytes, 0)).DiscretionaryAcl.Count | Should -Be 1
            }
        }

        It 'UT-12 treats a legacy execute-only entry as a full grant and leaves an invalid entry alone' {
            $legacy = ConvertTo-SdBytes "O:BAG:BAD:(A;;0x1;;;$($script:UserSid))"
            $invalid = ConvertTo-SdBytes "O:BAG:BAD:(A;;0x14;;;$($script:UserSid))"
            InModuleScope PSDcomTriage -Parameters @{ Legacy = $legacy; Invalid = $invalid; Sid = $script:UserSid } {
                param($Legacy, $Invalid, $Sid)
                (Add-ComAclGrant -Bytes $Legacy -Sid $Sid -RequiredMask 0x8).Status | Should -Be 'AlreadyGranted'
                (Add-ComAclGrant -Bytes $Invalid -Sid $Sid -RequiredMask 0x8).Status | Should -Be 'Unsupported'
            }
        }

        It 'UT-13 adds nothing to a NULL DACL' {
            $bytes = ConvertTo-SdBytes 'O:BAG:BAD:NO_ACCESS_CONTROL'
            InModuleScope PSDcomTriage -Parameters @{ Bytes = $bytes; Sid = $script:UserSid } {
                param($Bytes, $Sid)
                (Add-ComAclGrant -Bytes $Bytes -Sid $Sid -RequiredMask 0x8).Status | Should -Be 'AlreadyGranted'
            }
        }

        It 'UT-14 treats an empty DACL as denying everyone and adds the single grant' {
            $bytes = ConvertTo-SdBytes 'O:BAG:BAD:'
            InModuleScope PSDcomTriage -Parameters @{ Bytes = $bytes; Sid = $script:UserSid } {
                param($Bytes, $Sid)
                $r = Add-ComAclGrant -Bytes $Bytes -Sid $Sid -RequiredMask 0x8
                $r.Status | Should -Be 'Changed'
                ([System.Security.AccessControl.RawSecurityDescriptor]::new($r.Bytes, 0)).DiscretionaryAcl.Count | Should -Be 1
            }
        }

        It 'UT-15 rejects a malformed descriptor' {
            InModuleScope PSDcomTriage -Parameters @{ Sid = $script:UserSid } {
                param($Sid)
                (Add-ComAclGrant -Bytes ([byte[]](1, 0, 4, 128, 99)) -Sid $Sid -RequiredMask 0x8).Status | Should -Be 'Unsupported'
            }
        }

        It 'Refuses remote rights' {
            InModuleScope PSDcomTriage -Parameters $script:Params {
                param($UserSid, $OtherSid, $AppId, $Baseline)
                (Add-ComAclGrant -Bytes $Baseline -Sid $UserSid -RequiredMask 0x10).Status | Should -Be 'Unsupported'
            }
        }

        It 'UT-17 consolidates duplicate requests into one entry' {
            InModuleScope PSDcomTriage -Parameters $script:Params {
                param($UserSid, $OtherSid, $AppId, $Baseline)
                $g = [pscustomobject]@{ Sid = $UserSid; Mask = 0x8; Account = 'u' }
                $h = [pscustomobject]@{ Sid = $OtherSid; Mask = 0x8; Account = 'o' }
                $m = Get-ConsolidatedDescriptor -Bytes $Baseline -Grant @($g, $g, $h)
                $m.Changed | Should -BeTrue
                $m.Items[1].Detail | Should -Match 'Duplicate'
                ([System.Security.AccessControl.RawSecurityDescriptor]::new($m.Bytes, 0)).DiscretionaryAcl.Count | Should -Be 4
            }
        }

        It 'UT-18 is idempotent: a second pass changes nothing' {
            InModuleScope PSDcomTriage -Parameters $script:Params {
                param($UserSid, $OtherSid, $AppId, $Baseline)
                $g = [pscustomobject]@{ Sid = $UserSid; Mask = 0x8; Account = 'u' }
                $once = Get-ConsolidatedDescriptor -Bytes $Baseline -Grant @($g)
                $twice = Get-ConsolidatedDescriptor -Bytes $once.Bytes -Grant @($g)
                $twice.Changed | Should -BeFalse
                $twice.Items[0].Status | Should -Be 'AlreadyGranted'
            }
        }
    }

    Context 'Repair plan record' {
        BeforeAll {
            $script:PlanCase = [pscustomobject]@{
                Classification = 'ThirdPartyDenied'; RegistrationType = 'ClassicCOM'; AppIdRegistered = $true
                Locality = 'Local'; Right = 'Activation'; Scope = 'Application'; RequesterKind = 'User'
                Clsid = '{11111111-1111-1111-1111-111111111111}'; AppId = $script:AppId; DisplayName = 'Example App'
            }
            $script:Target = [pscustomobject]@{
                View = 'Registry64'; RegistryPath = "SOFTWARE\Classes\AppID\$($script:AppId)"; ValueName = 'LaunchPermission'
                ValueExists = $true; ValueKind = 'Binary'; ValueBytes = $script:Baseline; Owner = 'BUILTIN\Administrators'; Writable = $true
            }
            $script:Absent = [pscustomobject]@{
                View = 'Registry64'; RegistryPath = "SOFTWARE\Classes\AppID\$($script:AppId)"; ValueName = 'LaunchPermission'
                ValueExists = $false; ValueKind = $null; ValueBytes = $null; Owner = 'BUILTIN\Administrators'; Writable = $true
            }
        }

        It 'Plans an eligible change with a descriptor fingerprint (UT-19 basis)' {
            InModuleScope PSDcomTriage -Parameters @{ Case = $script:PlanCase; Target = $script:Target; Sid = $script:UserSid; Baseline = $script:Baseline } {
                param($Case, $Target, $Sid, $Baseline)
                $p = New-RepairPlanRecord -Case $Case -Snapshot $Case -Sid $Sid -Account 'CONTOSO\AppUser' -Target $Target
                $p.Status | Should -Be 'Eligible'
                $p.PSObject.TypeNames[0] | Should -Be 'PSDcomTriage.RepairPlan'
                $p.ValueName | Should -Be 'LaunchPermission'
                $p.ProposedChanges | Should -Match '^Add ALLOW CONTOSO\\AppUser'
                $p.OriginalDescriptorHash | Should -Be (Get-BytesHash $Baseline)
                $p.OriginalDescriptorHash | Should -Not -Be (Get-BytesHash ([byte[]]($Baseline + 0)))
            }
        }

        It 'Targets AccessPermission for an Access denial' {
            $case = $script:PlanCase.PSObject.Copy(); $case.Right = 'Access'
            InModuleScope PSDcomTriage -Parameters @{ Case = $case; Target = $script:Target; Sid = $script:UserSid } {
                param($Case, $Target, $Sid)
                (New-RepairPlanRecord -Case $Case -Snapshot $Case -Sid $Sid -Account 'u' -Target $Target).ValueName | Should -Be 'AccessPermission'
            }
        }

        It 'Creates the AppID value from the machine default when it is absent' {
            InModuleScope PSDcomTriage -Parameters @{ Case = $script:PlanCase; Target = $script:Absent; Sid = $script:UserSid; Baseline = $script:Baseline } {
                param($Case, $Target, $Sid, $Baseline)
                $p = New-RepairPlanRecord -Case $Case -Snapshot $Case -Sid $Sid -Account 'u' -Target $Target -DefaultBytes $Baseline -DefaultName 'Ole\DefaultLaunchPermission'
                $p.Status | Should -Be 'Eligible'
                $p.OriginalDescriptorHash | Should -Be 'ABSENT'
                $p.BaselineSource | Should -Be 'Ole\DefaultLaunchPermission'
                $p.ProposedChanges | Should -Match '^Create AppID\\LaunchPermission'
            }
        }

        It 'Refuses when both the AppID value and the machine default are absent' {
            InModuleScope PSDcomTriage -Parameters @{ Case = $script:PlanCase; Target = $script:Absent; Sid = $script:UserSid } {
                param($Case, $Target, $Sid)
                (New-RepairPlanRecord -Case $Case -Snapshot $Case -Sid $Sid -Account 'u' -Target $Target -DefaultName 'Ole\DefaultLaunchPermission').Status | Should -Be 'Ineligible'
            }
        }

        It 'Refuses when the machine-wide restriction does not allow the right' {
            $restriction = ConvertTo-SdBytes 'O:BAG:BAD:(A;;0x1F;;;BA)'
            InModuleScope PSDcomTriage -Parameters @{ Case = $script:PlanCase; Target = $script:Target; Sid = $script:UserSid; R = $restriction } {
                param($Case, $Target, $Sid, $R)
                $p = New-RepairPlanRecord -Case $Case -Snapshot $Case -Sid $Sid -Account 'u' -Target $Target -RestrictionBytes $R -RestrictionName 'MachineLaunchRestriction'
                $p.Status | Should -Be 'Ineligible'
                $p.IneligibilityReason | Should -Match 'MachineLaunchRestriction'
            }
        }

        It 'Refuses when the System log no longer confirms the case' {
            InModuleScope PSDcomTriage -Parameters @{ Case = $script:PlanCase; Target = $script:Target; Sid = $script:UserSid } {
                param($Case, $Target, $Sid)
                (New-RepairPlanRecord -Case $Case -Snapshot $Case -Sid $Sid -Account 'u' -Target $Target -EvidenceProblem 'No event').Status | Should -Be 'Ineligible'
            }
        }
    }

    Context 'Rollback record validation' {
        BeforeAll {
            $script:NewRecord = {
                param([hashtable]$Override = @{})
                $bytes = [byte[]](1, 2, 3, 4)
                $sha = [System.Security.Cryptography.SHA256]::Create()
                $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', ''
                $r = [ordered]@{
                    SchemaVersion = 1; ComputerName = 'HOST1'; RegistryPath = 'SOFTWARE\Classes\AppID\{22222222-2222-2222-2222-222222222222}'
                    RegistryView = 'Registry64'; ValueName = 'LaunchPermission'; OriginalValueExists = $true
                    OriginalValue = [Convert]::ToBase64String($bytes); OriginalValueHash = $hash; AppliedValueHash = 'ABC'
                }
                foreach ($k in $Override.Keys) { $r[$k] = $Override[$k] }
                [pscustomobject]$r
            }
        }

        It 'Accepts a well-formed record for this host' {
            $record = & $script:NewRecord
            InModuleScope PSDcomTriage -Parameters @{ Record = $record } {
                param($Record)
                (Test-RepairBackupRecord -Record $Record -ComputerName 'HOST1').Valid | Should -BeTrue
            }
        }

        It 'UT-20 rejects a record whose value does not match its hash' {
            $record = & $script:NewRecord @{ OriginalValue = [Convert]::ToBase64String([byte[]](9, 9, 9)) }
            InModuleScope PSDcomTriage -Parameters @{ Record = $record } {
                param($Record)
                (Test-RepairBackupRecord -Record $Record -ComputerName 'HOST1').Valid | Should -BeFalse
            }
        }

        It 'UT-21 rejects a record from another host' {
            $record = & $script:NewRecord
            InModuleScope PSDcomTriage -Parameters @{ Record = $record } {
                param($Record)
                (Test-RepairBackupRecord -Record $Record -ComputerName 'HOST2').Valid | Should -BeFalse
            }
        }

        It 'Rejects a record that points outside an AppID permission value' {
            $record = & $script:NewRecord @{ RegistryPath = 'SYSTEM\CurrentControlSet\Services\Foo' }
            $value = & $script:NewRecord @{ ValueName = 'RunAs' }
            InModuleScope PSDcomTriage -Parameters @{ A = $record; B = $value } {
                param($A, $B)
                (Test-RepairBackupRecord -Record $A -ComputerName 'HOST1').Valid | Should -BeFalse
                (Test-RepairBackupRecord -Record $B -ComputerName 'HOST1').Valid | Should -BeFalse
            }
        }
    }

    Context 'Event evidence' {
        BeforeAll {
            $script:EvidenceSnapshot = [pscustomobject]@{
                Clsid = '{5D3A1B6E-8C4F-4E2A-9B7D-1F0E2C3A4B5D}'; AppId = '{7A9C2E41-3B5D-4F6E-8A1B-2C3D4E5F6A7B}'; Right = 'Launch'
            }
            $script:RawXml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-DistributedCOM' EventSourceName='DCOM'/><EventID Qualifiers='0'>10016</EventID><TimeCreated SystemTime='2026-12-23T21:13:04.4648189Z'/><EventRecordID>4114</EventRecordID></System><ProcessingErrorData><ErrorCode>13</ErrorCode><DataItemName></DataItemName><EventPayload>6100700070006C00690063006100740069006F006E002D007300700065006300690066006900630000004C006F00630061006C0000004C00610075006E006300680000007B00350044003300410031004200360045002D0038004300340046002D0034004500320041002D0039004200370044002D003100460030004500320043003300410034004200350044007D0000007B00370041003900430032004500340031002D0033004200350044002D0034004600360045002D0038004100310042002D003200430033004400340045003500460036004100370042007D0000004E005400200041005500540048004F00520049005400590000004C004F00430041004C0020005300450052005600490043004500000053002D0031002D0035002D003100390000004C006F00630061006C0048006F0073007400200028005500730069006E00670020004C005200500043002900000055006E0061007600610069006C00610062006C006500000055006E0061007600610069006C00610062006C006500000000000000</EventPayload></ProcessingErrorData></Event>"
        }

        It 'Accepts a raw-payload event as evidence for the matching requester' {
            InModuleScope PSDcomTriage -Parameters @{ Snapshot = $script:EvidenceSnapshot; Xml = $script:RawXml } {
                param($Snapshot, $Xml)
                $script:EvidenceXml = $Xml
                Mock Get-WinEvent { [pscustomobject]@{ Xml = $script:EvidenceXml } | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml } -PassThru }
                Find-Dcom10016Evidence -Snapshot $Snapshot -Sid 'S-1-5-19' | Should -BeNullOrEmpty
            }
        }

        It 'Rejects the same event for a different requester SID' {
            InModuleScope PSDcomTriage -Parameters @{ Snapshot = $script:EvidenceSnapshot; Xml = $script:RawXml } {
                param($Snapshot, $Xml)
                $script:EvidenceXml = $Xml
                Mock Get-WinEvent { [pscustomobject]@{ Xml = $script:EvidenceXml } | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml } -PassThru }
                Find-Dcom10016Evidence -Snapshot $Snapshot -Sid 'S-1-5-20' | Should -Match 'No 10016 event'
            }
        }
    }

    Context 'Public surface' {
        It 'Exports the three remediation cmdlets with ShouldProcess on the two that write' {
            (Get-Command New-Dcom10016RepairPlan).Parameters.Keys | Should -Not -Contain 'WhatIf'
            (Get-Command Repair-Dcom10016Permission).Parameters.Keys | Should -Contain 'WhatIf'
            (Get-Command Restore-Dcom10016Permission).Parameters.Keys | Should -Contain 'Confirm'
        }
    }
}
