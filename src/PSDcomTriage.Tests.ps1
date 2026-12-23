#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    Get-Module -Name 'PSDcomTriage' -All | Remove-Module -Force -ErrorAction SilentlyContinue
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath 'PSDcomTriage.psd1'
    Import-Module -Name $manifestPath -Force
}

Describe 'PSDcomTriage Pure Functions' {

    Context 'ConvertTo-NormalizedGuid' {
        It 'Normalizes a bare or lowercase GUID to uppercase with braces' {
            InModuleScope PSDcomTriage {
                ConvertTo-NormalizedGuid '8bc3f05e-d86b-11d0-a075-00c04fb68820' |
                    Should -Be '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
            }
        }

        It 'Preserves non-GUID values like WinRT class names or Unavailable' {
            InModuleScope PSDcomTriage {
                ConvertTo-NormalizedGuid 'Windows.SecurityCenter.WscBrokerManager' |
                    Should -Be 'Windows.SecurityCenter.WscBrokerManager'
                ConvertTo-NormalizedGuid 'Unavailable' |
                    Should -Be 'Unavailable'
            }
        }
    }

    Context 'ConvertFrom-Dcom10016Xml' {
        It 'Parses a standard DCOM 10016 XML event accurately' {
            InModuleScope PSDcomTriage {
                $xml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <TimeCreated SystemTime="2026-12-21T10:15:30.0000000Z" />
  </System>
  <EventData>
    <Data Name="param1">application-specific</Data>
    <Data Name="param2">Local</Data>
    <Data Name="param3">Activation</Data>
    <Data Name="param4">{8bc3f05e-d86b-11d0-a075-00c04fb68820}</Data>
    <Data Name="param5">{8bc3f05e-d86b-11d0-a075-00c04fb68820}</Data>
    <Data Name="param6">DOMAIN</Data>
    <Data Name="param7">alice</Data>
    <Data Name="param8">S-1-5-21-111-222-333-1001</Data>
    <Data Name="param9">LocalHost (Using LRPC)</Data>
    <Data Name="param10">Unavailable</Data>
    <Data Name="param11">Unavailable</Data>
  </EventData>
</Event>
'@
                $parsed = ConvertFrom-Dcom10016Xml -Xml $xml
                $parsed.Scope     | Should -Be 'Application'
                $parsed.Locality  | Should -Be 'Local'
                $parsed.Right     | Should -Be 'Activation'
                $parsed.Clsid     | Should -Be '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                $parsed.AppId     | Should -Be '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                $parsed.Account   | Should -Be 'DOMAIN\alice'
                $parsed.Sid       | Should -Be 'S-1-5-21-111-222-333-1001'
            }
        }

        It 'Falls back to Local when param2 is localized but param9 starts with LocalHost' {
            InModuleScope PSDcomTriage {
                $xml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2026-12-21T10:15:30.0000000Z" /></System>
  <EventData>
    <Data Name="param1">machine-default</Data>
    <Data Name="param2">Yerel</Data>
    <Data Name="param3">Launch</Data>
    <Data Name="param4">{8BC3F05E-D86B-11D0-A075-00C04FB68820}</Data>
    <Data Name="param5">Unavailable</Data>
    <Data Name="param6">NT AUTHORITY</Data>
    <Data Name="param7">SYSTEM</Data>
    <Data Name="param8">S-1-5-18</Data>
    <Data Name="param9">LocalHost (Using LRPC)</Data>
  </EventData>
</Event>
'@
                $parsed = ConvertFrom-Dcom10016Xml -Xml $xml
                $parsed.Scope    | Should -Be 'Machine'
                $parsed.Locality | Should -Be 'Local'
                $parsed.Right    | Should -Be 'Launch'
            }
        }
    }

    Context 'Events without insertion strings' {
        It 'Marks an event with empty insertion strings as incomplete' {
            InModuleScope PSDcomTriage {
                $xml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <TimeCreated SystemTime="2026-12-02T18:25:29.0000000Z" />
  </System>
  <EventData>
    <Data Name="param1"></Data><Data Name="param2"></Data><Data Name="param3"></Data>
    <Data Name="param4"></Data><Data Name="param5"></Data><Data Name="param6"></Data>
    <Data Name="param7"></Data><Data Name="param8"></Data><Data Name="param9"></Data>
    <Data Name="param10"></Data><Data Name="param11"></Data>
  </EventData>
</Event>
'@
                Test-Dcom10016EventComplete -Parsed (ConvertFrom-Dcom10016Xml -Xml $xml) | Should -BeFalse
            }
        }

        It 'Marks an event without EventData as incomplete' {
            InModuleScope PSDcomTriage {
                $xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><TimeCreated SystemTime="2026-12-03T05:37:30.0000000Z" /></System></Event>'
                Test-Dcom10016EventComplete -Parsed (ConvertFrom-Dcom10016Xml -Xml $xml) | Should -BeFalse
            }
        }

        It 'Keeps events that name a SID and either a CLSID or an AppID (BUG-04 to BUG-07)' {
            InModuleScope PSDcomTriage {
                $appIdOnly = [pscustomobject]@{ Clsid = ''; AppId = '{2ED83BAA-B2FD-43B1-99BF-E6149C622692}'; Sid = 'S-1-5-20' }
                $nullClsid = [pscustomobject]@{ Clsid = '{00000000-0000-0000-0000-000000000000}'; AppId = '{2ED83BAA-B2FD-43B1-99BF-E6149C622692}'; Sid = 'S-1-5-20' }
                $clsidOnly = [pscustomobject]@{ Clsid = '{9EA82395-E31B-41CA-8DF7-EC1CEE7194DF}'; AppId = ''; Sid = 'S-1-5-20' }
                $winRt = [pscustomobject]@{ Clsid = 'Windows.SecurityCenter.WscBrokerManager'; AppId = 'Unavailable'; Sid = 'S-1-5-18' }
                $noSid = [pscustomobject]@{ Clsid = '{9EA82395-E31B-41CA-8DF7-EC1CEE7194DF}'; AppId = '{2ED83BAA-B2FD-43B1-99BF-E6149C622692}'; Sid = '' }
                Test-Dcom10016EventComplete -Parsed $appIdOnly | Should -BeTrue
                Test-Dcom10016EventComplete -Parsed $nullClsid | Should -BeTrue
                Test-Dcom10016EventComplete -Parsed $clsidOnly | Should -BeTrue
                Test-Dcom10016EventComplete -Parsed $winRt | Should -BeTrue
                Test-Dcom10016EventComplete -Parsed $noSid | Should -BeFalse
            }
        }

        It 'Parses record 431 (AppID-only WaaSMedicSvc activation) as a complete local event (BUG-15)' {
            InModuleScope PSDcomTriage {
                $xml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-DistributedCOM" Guid="{1B562E86-B7AA-4131-BADC-B6F3A001407E}" EventSourceName="DCOM" />
    <EventID Qualifiers="0">10016</EventID>
    <TimeCreated SystemTime="2026-12-02T15:56:20.2551517Z" />
    <EventRecordID>431</EventRecordID>
  </System>
  <EventData>
    <Data Name="param1">application-specific</Data>
    <Data Name="param2">Local</Data>
    <Data Name="param3">Activation</Data>
    <Data Name="param4">{00000000-0000-0000-0000-000000000000}</Data>
    <Data Name="param5">{2ED83BAA-B2FD-43B1-99BF-E6149C622692}</Data>
    <Data Name="param6">NT AUTHORITY</Data>
    <Data Name="param7">NETWORK SERVICE</Data>
    <Data Name="param8">S-1-5-20</Data>
    <Data Name="param9">LocalHost (Using LRPC)</Data>
    <Data Name="param10">Unavailable</Data>
    <Data Name="param11">Unavailable</Data>
  </EventData>
</Event>
'@
                $p = ConvertFrom-Dcom10016Xml -Xml $xml
                Test-Dcom10016EventComplete -Parsed $p | Should -BeTrue
                $p.Clsid | Should -Be '{00000000-0000-0000-0000-000000000000}'
                $p.AppId | Should -Be '{2ED83BAA-B2FD-43B1-99BF-E6149C622692}'
                $p.Sid | Should -Be 'S-1-5-20'
                $p.Locality | Should -Be 'Local'
                $p.Right | Should -Be 'Activation'
            }
        }

        It 'Recovers the insertion strings from a ProcessingErrorData payload (records 1554 and 1894)' {
            InModuleScope PSDcomTriage {
                $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-DistributedCOM' Guid='{1B562E86-B7AA-4131-BADC-B6F3A001407E}' EventSourceName='DCOM'/><EventID Qualifiers='0'>10016</EventID><TimeCreated SystemTime='2026-12-03T05:37:30.0136927Z'/><EventRecordID>1894</EventRecordID></System><ProcessingErrorData><ErrorCode>13</ErrorCode><DataItemName></DataItemName><EventPayload>6100700070006C00690063006100740069006F006E002D007300700065006300690066006900630000004C006F00630061006C000000410063007400690076006100740069006F006E0000007B00300030003000300030003000300030002D0030003000300030002D0030003000300030002D0030003000300030002D003000300030003000300030003000300030003000300030007D0000007B00320045004400380033004200410041002D0042003200460044002D0034003300420031002D0039003900420046002D004500360031003400390043003600320032003600390032007D0000004E005400200041005500540048004F00520049005400590000004E004500540057004F0052004B0020005300450052005600490043004500000053002D0031002D0035002D003200300000004C006F00630061006C0048006F0073007400200028005500730069006E00670020004C005200500043002900000055006E0061007600610069006C00610062006C006500000055006E0061007600610069006C00610062006C006500000000000000</EventPayload></ProcessingErrorData></Event>"
                $p = ConvertFrom-Dcom10016Xml -Xml $xml
                Test-Dcom10016EventComplete -Parsed $p | Should -BeTrue
                $p.Scope | Should -Be 'Application'
                $p.Locality | Should -Be 'Local'
                $p.Right | Should -Be 'Activation'
                $p.Clsid | Should -Be '{00000000-0000-0000-0000-000000000000}'
                $p.AppId | Should -Be '{2ED83BAA-B2FD-43B1-99BF-E6149C622692}'
                $p.Account | Should -Be 'NT AUTHORITY\NETWORK SERVICE'
                $p.Sid | Should -Be 'S-1-5-20'
                $p.Address | Should -Be 'LocalHost (Using LRPC)'
                $p.ContainerSid | Should -Be 'Unavailable'
            }
        }

        It 'Ignores a payload that is not UTF-16 hex' {
            InModuleScope PSDcomTriage {
                $xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><TimeCreated SystemTime='2026-12-03T05:37:30Z'/></System><ProcessingErrorData><ErrorCode>13</ErrorCode><EventPayload>XYZ</EventPayload></ProcessingErrorData></Event>"
                Test-Dcom10016EventComplete -Parsed (ConvertFrom-Dcom10016Xml -Xml $xml) | Should -BeFalse
            }
        }

        It 'Resolves the AppID when the CLSID is empty (BUG-04)' {
            InModuleScope PSDcomTriage {
                Mock Open-HklmKey { $null }
                $null = Get-ComRegistration -Clsid '' -AppId '{2ED83BAA-B2FD-43B1-99BF-E6149C622692}'
                Should -Invoke Open-HklmKey -Times 1 -Scope It -ParameterFilter { $SubKey -eq 'SOFTWARE\Classes\AppID\{2ED83BAA-B2FD-43B1-99BF-E6149C622692}' -and $View -eq [Microsoft.Win32.RegistryView]::Registry64 }
                Should -Invoke Open-HklmKey -Times 0 -Scope It -ParameterFilter { $SubKey -like 'SOFTWARE\Classes\CLSID*' -or $SubKey -like '*PackagedCom*' }
            }
        }

        It 'Never opens the CLSID or PackagedCom root for an empty CLSID' {
            InModuleScope PSDcomTriage {
                Mock Open-HklmKey { $null }
                $reg = Get-ComRegistration -Clsid '' -AppId ''
                $reg.ClsidRegistered | Should -BeFalse
                $reg.PackagedComPackage | Should -BeNullOrEmpty
                Should -Invoke Open-HklmKey -Times 0 -Scope It -ParameterFilter { $SubKey -like 'SOFTWARE\Classes\CLSID*' -or $SubKey -like '*PackagedCom*' }
            }
        }
    }

    Context 'COM Bitmask Helpers (Get-RequiredComMask, Get-EffectiveComMask, Format-ComMask)' {
        It 'Maps Locality and Right to the expected COM bitmask' {
            InModuleScope PSDcomTriage {
                Get-RequiredComMask -Locality 'Local'  -Right 'Launch'     | Should -Be 0x2
                Get-RequiredComMask -Locality 'Remote' -Right 'Launch'     | Should -Be 0x4
                Get-RequiredComMask -Locality 'Local'  -Right 'Activation' | Should -Be 0x8
                Get-RequiredComMask -Locality 'Remote' -Right 'Activation' | Should -Be 0x10
                Get-RequiredComMask -Locality 'Local'  -Right 'Access'     | Should -Be 0x2
                Get-RequiredComMask -Locality 'Unknown' -Right 'Launch'    | Should -Be 0
            }
        }

        It 'Treats ACEs without COM_RIGHTS_EXECUTE (0x1) as invalid (0)' {
            InModuleScope PSDcomTriage {
                Get-EffectiveComMask -Mask 0x8 | Should -Be 0
                Format-ComMask -Mask 0x8       | Should -Be 'invalid (0x8)'
            }
        }

        It 'Expands legacy COM_RIGHTS_EXECUTE-only (0x1) ACEs to all rights (0x1F)' {
            InModuleScope PSDcomTriage {
                Get-EffectiveComMask -Mask 0x1 | Should -Be 0x1F
                Format-ComMask -Mask 0x1       | Should -Match '\[legacy\]$'
            }
        }
    }

    Context 'Get-PresumedTokenSid & Test-OrdinaryUserSid' {
        It 'Includes INTERACTIVE (S-1-5-4) for ordinary domain users, but not Administrators' {
            InModuleScope PSDcomTriage {
                $sids = Get-PresumedTokenSid -Sid 'S-1-5-21-111-222-333-1001' -Account 'DOMAIN\alice'
                $sids | Should -Contain 'S-1-5-4'
                $sids | Should -Contain 'S-1-5-11'
                $sids | Should -Not -Contain 'S-1-5-32-544'
                Test-OrdinaryUserSid -Sid 'S-1-5-21-111-222-333-1001' -Account 'DOMAIN\alice' | Should -BeTrue
            }
        }

        It 'Includes SERVICE (S-1-5-6) instead of INTERACTIVE for gMSA/computer accounts ending in $' {
            InModuleScope PSDcomTriage {
                $sids = Get-PresumedTokenSid -Sid 'S-1-5-21-111-222-333-2002' -Account 'DOMAIN\svc_app$'
                $sids | Should -Contain 'S-1-5-6'
                $sids | Should -Not -Contain 'S-1-5-4'
                Test-OrdinaryUserSid -Sid 'S-1-5-21-111-222-333-2002' -Account 'DOMAIN\svc_app$' | Should -BeFalse
            }
        }
    }

    Context 'Test-ComAclGrant' {
        It 'Prioritizes ExplicitDeny over AccessAllowed' {
            InModuleScope PSDcomTriage {
                $aces = @(
                    [pscustomobject]@{ Qualifier = 'AccessAllowed'; Mask = 0xB; Sid = 'S-1-5-11' }
                    [pscustomobject]@{ Qualifier = 'AccessDenied';  Mask = 0xB; Sid = 'S-1-5-21-1-2-3-1001' }
                )
                $res = Test-ComAclGrant -Ace $aces -RequesterSid 'S-1-5-21-1-2-3-1001' -RequiredMask 0x8 -Account 'DOMAIN\user'
                $res.Result | Should -Be 'ExplicitDeny'
            }
        }

        It 'Detects direct grant (GrantedToRequester) vs presumed group grant (GrantedViaPresumedGroup)' {
            InModuleScope PSDcomTriage {
                $directAce = @([pscustomobject]@{ Qualifier = 'AccessAllowed'; Mask = 0xB; Sid = 'S-1-5-21-1-2-3-1001' })
                $groupAce  = @([pscustomobject]@{ Qualifier = 'AccessAllowed'; Mask = 0xB; Sid = 'S-1-5-4' })

                (Test-ComAclGrant -Ace $directAce -RequesterSid 'S-1-5-21-1-2-3-1001' -RequiredMask 0x8 -Account 'DOMAIN\user').Result |
                    Should -Be 'GrantedToRequester'

                (Test-ComAclGrant -Ace $groupAce -RequesterSid 'S-1-5-21-1-2-3-1001' -RequiredMask 0x8 -Account 'DOMAIN\user').Result |
                    Should -Be 'GrantedViaPresumedGroup'
            }
        }
    }

    Context 'Resolve-ImagePath' {
        It 'Detects unquoted paths with spaces' {
            InModuleScope PSDcomTriage {
                $res = Resolve-ImagePath -CommandLine 'C:\Program Files\Vendor App\server.exe /Embedding'
                $res.Path               | Should -Be 'C:\Program Files\Vendor App\server.exe'
                $res.UnquotedWithSpaces | Should -BeTrue
            }
        }

        It 'Handles quoted paths with spaces without flagging UnquotedWithSpaces' {
            InModuleScope PSDcomTriage {
                $res = Resolve-ImagePath -CommandLine '"C:\Program Files\Vendor App\server.exe" -k'
                $res.Path               | Should -Be 'C:\Program Files\Vendor App\server.exe'
                $res.UnquotedWithSpaces | Should -BeFalse
            }
        }
    }

    Context 'Get-Dcom10016Classification' {
        BeforeEach {
            $baseCase = [pscustomobject]@{
                Clsid                   = '{11111111-2222-3333-4444-555555555555}'
                AppId                   = '{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}'
                AppIdName               = 'SampleApp'
                Sid                     = 'S-1-5-21-1-2-3-1001'
                Account                 = 'DOMAIN\user'
                RequesterKind           = 'User'
                Locality                = 'Local'
                Right                   = 'Activation'
                Address                 = 'LocalHost (Using LRPC)'
                LastSeen                = [datetime]'2026-12-21T12:00:00Z'
                UserHiveOverride        = 'Absent'
                ClsidRegistered         = $true
                AppIdRegistered         = $true
                PackagedComPackage      = $null
                ImageUnquotedWithSpaces = $false
                ServerCommandLine       = '"C:\Program Files\App\app.exe"'
                AclResult               = 'NoMatchingGrant'
                IsWindowsComponent      = $false
                ImageExists             = $true
                ImagePath               = 'C:\Program Files\App\app.exe'
                ImageIsMicrosoft        = $false
                ImageSigner             = 'CN=Acme Corp'
            }
        }

        It 'Classifies Remote locality or remote address as RemoteActivation (High)' {
            InModuleScope PSDcomTriage -Parameters @{ baseCase = $baseCase } {
                $baseCase.Locality = 'Remote'
                $baseCase.Address  = '10.10.10.50'
                $c = Get-Dcom10016Classification -Case $baseCase
                $c.Classification | Should -Be 'RemoteActivation'
                $c.Severity       | Should -Be 'High'
            }
        }

        It 'Surfaces co-occurring PerUserComOverride and UnquotedServerPath in RemoteActivation Rationale' {
            InModuleScope PSDcomTriage -Parameters @{ baseCase = $baseCase } {
                $baseCase.Locality                = 'Remote'
                $baseCase.Address                 = '10.10.10.50'
                $baseCase.UserHiveOverride        = 'Present'
                $baseCase.ImageUnquotedWithSpaces = $true
                $c = Get-Dcom10016Classification -Case $baseCase
                $c.Classification | Should -Be 'RemoteActivation'
                $c.Rationale      | Should -Match 'MITRE T1546\.015'
                $c.Rationale      | Should -Match 'unquoted with spaces'
            }
        }

        It 'Classifies PerUserComOverride (High) when user hive shadows machine CLSID' {
            InModuleScope PSDcomTriage -Parameters @{ baseCase = $baseCase } {
                $baseCase.UserHiveOverride = 'Present'
                $baseCase.ClsidRegistered  = $true
                $c = Get-Dcom10016Classification -Case $baseCase
                $c.Classification | Should -Be 'PerUserComOverride'
                $c.Severity       | Should -Be 'High'
            }
        }

        It 'Classifies LateralMovementClass (Medium) for local user activation of MMC20.Application' {
            InModuleScope PSDcomTriage -Parameters @{ baseCase = $baseCase } {
                $baseCase.Clsid = '{49B2791A-B1AE-4C90-9B8E-E860BA07F889}'
                $c = Get-Dcom10016Classification -Case $baseCase
                $c.Classification | Should -Be 'LateralMovementClass'
                $c.Severity       | Should -Be 'Medium'
                $c.Rationale      | Should -Match 'MITRE T1021\.003'
            }
        }

        It 'Classifies WindowsByDesign (Info / Suppress) for Windows-owned components' {
            InModuleScope PSDcomTriage -Parameters @{ baseCase = $baseCase } {
                $baseCase.IsWindowsComponent = $true
                $baseCase.ImageIsMicrosoft   = $true
                $c = Get-Dcom10016Classification -Case $baseCase
                $c.Classification  | Should -Be 'WindowsByDesign'
                $c.Severity        | Should -Be 'Info'
                $c.RemediationType | Should -Be 'Suppress'
            }
        }

        It 'Classifies ThirdPartyDenied (Medium / GrantRight) for third-party signed binaries' {
            InModuleScope PSDcomTriage -Parameters @{ baseCase = $baseCase } {
                $c = Get-Dcom10016Classification -Case $baseCase
                $c.Classification  | Should -Be 'ThirdPartyDenied'
                $c.Severity        | Should -Be 'Medium'
                $c.RemediationType | Should -Be 'GrantRight'
            }
        }
    }

    Context 'New-Dcom10016Filter (Exported Cmdlet)' {
        It 'Generates deduplicated Event Viewer XML from piped cases' {
            $cases = @(
                [pscustomobject]@{
                    Clsid   = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                    AppId   = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                    Sid          = 'S-1-5-18'
                    SidList      = @('S-1-5-18')
                    Locality     = 'Local'
                    LocalityRaw  = 'Local'
                    Address      = 'LocalHost (Using LRPC)'
                    ContainerSid = 'Unavailable'
                }
                # Duplicate CLSID/AppID/SID from a different Scope/Right
                [pscustomobject]@{
                    Clsid   = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                    AppId   = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                    Sid          = 'S-1-5-18'
                    SidList      = @('S-1-5-18')
                    Locality     = 'Local'
                    LocalityRaw  = 'Local'
                    Address      = 'LocalHost (Using LRPC)'
                    ContainerSid = 'Unavailable'
                }
            )

            $xmlText = $cases | New-Dcom10016Filter
            $xmlDoc = [xml]$xmlText
            $xmlDoc.QueryList.Query.Suppress | Should -Not -BeNullOrEmpty
            ([regex]::Matches($xmlText, "Data\[@Name='param4'\]")).Count | Should -Be 1
        }

        It 'Selects only DistributedCOM 10016 events so the view lists the remaining 10016 cases' {
            $cases = @(
                [pscustomobject]@{
                    Clsid   = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                    AppId   = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                    Sid          = 'S-1-5-18'
                    SidList      = @('S-1-5-18')
                    Locality     = 'Local'
                    LocalityRaw  = 'Local'
                    Address      = 'LocalHost (Using LRPC)'
                    ContainerSid = 'Unavailable'
                }
            )
            $xmlDoc = [xml]($cases | New-Dcom10016Filter)
            $select = $xmlDoc.QueryList.Query.Select.'#text'.Trim()
            $select | Should -Be "*[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]"
        }

        It 'Limits suppression to the observed local wording and keeps container groups apart' {
            $base = @{
                Clsid       = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                AppId       = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'
                Sid         = 'S-1-5-21-1-2-3-1001'
                SidList     = @('S-1-5-21-1-2-3-1001')
                Locality    = 'Local'
                LocalityRaw = 'Local'
                Address     = 'LocalHost (Using LRPC)'
            }
            $cases = @(
                [pscustomobject]($base + @{ ContainerSid = 'Unavailable' })
                [pscustomobject]($base + @{ ContainerSid = 'S-1-15-2-1-2-3' })
            )
            $xmlText = $cases | New-Dcom10016Filter
            { [xml]$xmlText } | Should -Not -Throw
            ([regex]::Matches($xmlText, "Data\[@Name='param2'\]='Local'")).Count | Should -Be 1
            $xmlText | Should -Match "Data\[@Name='param11'\]='Unavailable'"
            $xmlText | Should -Match "Data\[@Name='param11'\]='S-1-15-2-1-2-3'"
            # The same CLSID/AppID/SID clause appears once per container group, never merged across them.
            ([regex]::Matches($xmlText, "Data\[@Name='param4'\]")).Count | Should -Be 2
        }

        It 'Skips remote cases with a warning' {
            $case = [pscustomobject]@{
                Clsid = '{49B2791A-B1AE-4C90-9B8E-E860BA07F889}'; AppId = '{7E0423CD-1119-0928-900C-E6D4A52A0715}'; Sid = 'S-1-5-21-1-2-3-1001'
                Locality = 'Remote'; LocalityRaw = 'Remote'; Address = '10.0.0.5'; ContainerSid = 'Unavailable'
            }
            $xmlText = $case | New-Dcom10016Filter -WarningVariable warn -WarningAction SilentlyContinue
            $xmlText | Should -BeNullOrEmpty
            "$warn" | Should -Match 'Skipped 1 case'
        }

        It 'Skips local cases that carry a non-local source address' {
            $case = [pscustomobject]@{
                Clsid = '{49B2791A-B1AE-4C90-9B8E-E860BA07F889}'; AppId = '{7E0423CD-1119-0928-900C-E6D4A52A0715}'; Sid = 'S-1-5-21-1-2-3-1001'
                Locality = 'Local'; LocalityRaw = 'Local'; Address = 'LocalHost (Using LRPC), 10.0.0.5'; ContainerSid = 'Unavailable'
            }
            $xmlText = $case | New-Dcom10016Filter -WarningVariable warn -WarningAction SilentlyContinue
            $xmlText | Should -BeNullOrEmpty
            "$warn" | Should -Match 'Skipped 1 case'
        }

        It 'Builds the filter from the valid cases when invalid ones are mixed in' {
            $good = [pscustomobject]@{
                Clsid = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'; AppId = '{8BC3F05E-D86B-11D0-A075-00C04FB68820}'; Sid = 'S-1-5-18'; SidList = @('S-1-5-18')
                Locality = 'Local'; LocalityRaw = 'Local'; Address = 'LocalHost (Using LRPC)'; ContainerSid = 'Unavailable'
            }
            # An event logged without insertion strings yields a case with no identity at all.
            $empty = [pscustomobject]@{
                Clsid = ''; AppId = ''; Sid = ''; SidList = @(); Locality = 'Unknown'; LocalityRaw = ''; Address = ''; ContainerSid = ''
            }
            $xmlText = @($good, $empty) | New-Dcom10016Filter -WarningVariable warn -WarningAction SilentlyContinue
            { [xml]$xmlText } | Should -Not -Throw
            $xmlText | Should -Match "Data\[@Name='param4'\]='\{8BC3F05E"
            "$warn" | Should -Match 'Skipped 1 case'
        }

        It 'Escapes XML special characters and strips single quotes in XPath predicates' {
            $cases = @(
                [pscustomobject]@{
                    Clsid   = "Bad'Class&Name<1>"
                    AppId   = 'Unavailable'
                    Sid          = 'S-1-5-18'
                    SidList      = @('S-1-5-18')
                    Locality     = 'Local'
                    LocalityRaw  = 'Local'
                    Address      = 'LocalHost (Using LRPC)'
                    ContainerSid = 'Unavailable'
                }
            )
            $xmlText = $cases | New-Dcom10016Filter
            { [xml]$xmlText } | Should -Not -Throw
            $xmlText | Should -Match "Data\[@Name='param4'\]='BadClass&amp;Name&lt;1&gt;'"
        }
    }

    Context 'Default output views (PSDcomTriage.Format.ps1xml)' {
        BeforeAll {
            $case = [pscustomobject]@{
                Severity        = 'Info'
                Classification  = 'WindowsByDesign'
                RemediationType = 'Suppress'
                Count           = 3
                Account         = 'SYSTEM'
                DisplayName     = 'ImmersiveShell'
                Rationale       = 'Windows component denied to a local principal.'
                Remediation     = 'Suppress on param4, param5, param8.'
                AclSource       = 'Ole\DefaultLaunchPermission'
                ImageSigner     = 'CN=Microsoft Windows'
            }
            $case.PSObject.TypeNames.Insert(0, 'PSDcomTriage.Case')
        }

        It 'Shows only the summary columns in the default table view' {
            $out = $case | Out-String
            $out | Should -Match 'Classification'
            $out | Should -Match 'ImmersiveShell'
            $out | Should -Not -Match 'AclSource'
            $out | Should -Not -Match 'Rationale'
        }

        It 'Adds the rationale and remediation in the default list view' {
            $out = $case | Format-List | Out-String
            $out | Should -Match '(?m)^Rationale\s+:'
            $out | Should -Match '(?m)^Remediation\s+:'
            $out | Should -Not -Match 'AclSource'
        }

        It 'Keeps every property available through Format-List *' {
            $out = $case | Format-List * | Out-String
            $out | Should -Match 'AclSource'
            $out | Should -Match 'ImageSigner'
        }
    }
}
