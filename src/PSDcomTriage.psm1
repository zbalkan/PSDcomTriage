#Requires -Version 5.1
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# --- Constants ---------------------------------------------------------------------------------------

# COM access-mask bits (Access Control Lists for COM).
$script:COM_EXECUTE         = 0x1
$script:COM_EXECUTE_LOCAL   = 0x2
$script:COM_EXECUTE_REMOTE  = 0x4
$script:COM_ACTIVATE_LOCAL  = 0x8
$script:COM_ACTIVATE_REMOTE = 0x10
$script:COM_ALL_SPECIFIC    = 0x1E

$script:ContainerCache = @{}
$script:TrustCache     = @{}

$script:SidNames = @{
    'S-1-1-0'      = 'Everyone'
    'S-1-5-4'      = 'INTERACTIVE'
    'S-1-5-6'      = 'SERVICE'
    'S-1-5-7'      = 'ANONYMOUS LOGON'
    'S-1-5-10'     = 'SELF'
    'S-1-5-11'     = 'Authenticated Users'
    'S-1-5-18'     = 'SYSTEM'
    'S-1-5-19'     = 'LOCAL SERVICE'
    'S-1-5-20'     = 'NETWORK SERVICE'
    'S-1-5-32-544' = 'BUILTIN\Administrators'
    'S-1-5-32-545' = 'BUILTIN\Users'
    'S-1-5-32-562' = 'BUILTIN\Distributed COM Users'
    'S-1-15-2-1'   = 'ALL APPLICATION PACKAGES'
    'S-1-15-2-2'   = 'ALL RESTRICTED APPLICATION PACKAGES'
}

# CLSIDs publicly documented as DCOM lateral-movement vehicles (MITRE T1021.003).
$script:LateralMovementClsids = @{
    '{49B2791A-B1AE-4C90-9B8E-E860BA07F889}' = 'MMC20.Application'
    '{9BA05972-F6A8-11CF-A442-00A0C90A8F39}' = 'ShellWindows'
    '{C08AFD90-F2A1-11D1-8455-00A0C91F3880}' = 'ShellBrowserWindow'
    '{13709620-C279-11CE-A49E-444553540000}' = 'Shell.Application'
    '{00024500-0000-0000-C000-000000000046}' = 'Excel.Application'
    '{0006F03A-0000-0000-C000-000000000046}' = 'Outlook.Application'
    '{000209FF-0000-0000-C000-000000000046}' = 'Word.Application'
    '{00021A20-0000-0000-C000-000000000046}' = 'Visio.Application'
    '{72C24DD5-D70A-438B-8A42-98424B88AFB8}' = 'WScript.Shell'
    '{0002DF01-0000-0000-C000-000000000046}' = 'InternetExplorer.Application'
    '{06622D85-6856-4460-8DE1-A81921B41C4B}' = 'OpenControlPanel'
    '{D3E34B21-9D75-101A-8C3D-00AA001A1652}' = 'BDEUILauncher (BitlockMove)'
}

# --- Pure helpers (platform-independent, unit-testable) ----------------------------------------------

function ConvertTo-NormalizedGuid {
    param([AllowEmptyString()][AllowNull()][string]$Value)
    $parsed = [guid]::Empty
    if ($Value -and [guid]::TryParse($Value.Trim(), [ref]$parsed)) {
        return '{' + $parsed.ToString().ToUpperInvariant() + '}'
    }
    return $Value
}

function ConvertFrom-Dcom10016Xml {
    <# Parses one event's XML. Insertion strings param1..param3 can be localised, so they are mapped by
       pattern and kept raw for the report. #>
    param([Parameter(Mandatory)][string]$Xml)

    $doc = [xml]$Xml
    $ns = [System.Xml.XmlNamespaceManager]::new($doc.NameTable)
    $ns.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')

    $values = @{}
    $index = 0
    foreach ($node in $doc.SelectNodes('/e:Event/e:EventData/e:Data', $ns)) {
        $index++
        $name = $node.GetAttribute('Name')
        if (-not $name) { $name = "param$index" }
        $values[$name] = $node.InnerText
    }
    $get = { param($k) if ($values.ContainsKey($k)) { [string]$values[$k] } else { '' } }

    $timeNode = $doc.SelectSingleNode('/e:Event/e:System/e:TimeCreated', $ns)
    $time = if ($timeNode) { [datetime]::Parse($timeNode.GetAttribute('SystemTime'), [cultureinfo]::InvariantCulture).ToUniversalTime() } else { $null }

    $p2 = & $get 'param2'
    $p3 = & $get 'param3'
    $address = & $get 'param9'

    $locality = 'Unknown'
    if ($p2 -match '(?i)remote') { $locality = 'Remote' }
    elseif ($p2 -match '(?i)local') { $locality = 'Local' }
    elseif ($address -match '(?i)^localhost') { $locality = 'Local' }

    $right = 'Unknown'
    if ($p3 -match '(?i)launch') { $right = 'Launch' }
    elseif ($p3 -match '(?i)activation') { $right = 'Activation' }
    elseif ($p3 -match '(?i)access') { $right = 'Access' }

    $scope = & $get 'param1'
    $scopeKind = 'Unknown'
    if ($scope -match '(?i)application') { $scopeKind = 'Application' }
    elseif ($scope -match '(?i)machine') { $scopeKind = 'Machine' }

    [pscustomobject]@{
        TimeCreated   = $time
        ScopeRaw      = $scope
        Scope         = $scopeKind
        LocalityRaw   = $p2
        Locality      = $locality
        RightRaw      = $p3
        Right         = $right
        Clsid         = ConvertTo-NormalizedGuid (& $get 'param4')
        AppId         = ConvertTo-NormalizedGuid (& $get 'param5')
        Account       = ('{0}\{1}' -f (& $get 'param6'), (& $get 'param7')).Trim('\')
        Sid           = (& $get 'param8').Trim()
        Address       = $address
        ContainerName = & $get 'param10'
        ContainerSid  = & $get 'param11'
    }
}

function Get-RequiredComMask {
    <# Per Microsoft "Access Control Lists for COM", AccessPermission uses the same COM_RIGHTS_EXECUTE_LOCAL (0x2)
       and COM_RIGHTS_EXECUTE_REMOTE (0x4) bits as LaunchPermission. #>
    param([string]$Locality, [string]$Right)
    switch ("$Locality/$Right") {
        'Local/Launch'      { return $script:COM_EXECUTE_LOCAL }
        'Remote/Launch'     { return $script:COM_EXECUTE_REMOTE }
        'Local/Activation'  { return $script:COM_ACTIVATE_LOCAL }
        'Remote/Activation' { return $script:COM_ACTIVATE_REMOTE }
        'Local/Access'      { return $script:COM_EXECUTE_LOCAL }
        'Remote/Access'     { return $script:COM_EXECUTE_REMOTE }
        default             { return 0 }
    }
}

function Get-EffectiveComMask {
    <# Legacy (pre-XP SP2) ACEs carry only COM_RIGHTS_EXECUTE and mean "all rights". An ACE without
       COM_RIGHTS_EXECUTE is invalid and grants nothing. #>
    param([int]$Mask)
    if (($Mask -band $script:COM_EXECUTE) -eq 0) { return 0 }
    if (($Mask -band $script:COM_ALL_SPECIFIC) -eq 0) { return $script:COM_EXECUTE -bor $script:COM_ALL_SPECIFIC }
    return $Mask
}

function Format-ComMask {
    param([int]$Mask)
    $effective = Get-EffectiveComMask $Mask
    if ($effective -eq 0) { return ('invalid (0x{0:X})' -f $Mask) }
    $names = @()
    if ($effective -band $script:COM_EXECUTE_LOCAL)   { $names += 'LocalLaunch/Access' }
    if ($effective -band $script:COM_EXECUTE_REMOTE)  { $names += 'RemoteLaunch/Access' }
    if ($effective -band $script:COM_ACTIVATE_LOCAL)  { $names += 'LocalActivation' }
    if ($effective -band $script:COM_ACTIVATE_REMOTE) { $names += 'RemoteActivation' }
    $legacy = if (($Mask -band $script:COM_ALL_SPECIFIC) -eq 0) { ' [legacy]' } else { '' }
    return ('{0} (0x{1:X}){2}' -f ($names -join ', '), $Mask, $legacy)
}

function Get-PresumedTokenSid {
    <# Well-known groups a token for this SID normally carries. Administrators is deliberately not
       presumed for users: under UAC it is deny-only in the filtered token. #>
    param([Parameter(Mandatory)][string]$Sid, [string]$Account)
    $set = [System.Collections.Generic.List[string]]::new()
    $set.Add($Sid)
    $set.Add('S-1-1-0')
    # Accounts ending in '$' (MSA/gMSA, computer accounts) log on as services, never interactively.
    $isServiceAccount = $Account -match '\$$'
    switch -Regex ($Sid) {
        '^S-1-5-18$'      { $set.AddRange([string[]]@('S-1-5-11', 'S-1-5-32-544')) }
        '^S-1-5-(19|20)$' { $set.AddRange([string[]]@('S-1-5-11', 'S-1-5-6', 'S-1-5-32-545')) }
        '^S-1-5-80-'      { $set.AddRange([string[]]@('S-1-5-11', 'S-1-5-6')) }
        '^S-1-5-21-'      {
            if ($isServiceAccount) { $set.AddRange([string[]]@('S-1-5-11', 'S-1-5-6', 'S-1-5-32-545')) }
            else { $set.AddRange([string[]]@('S-1-5-11', 'S-1-5-4', 'S-1-5-32-545')) }
        }
        '^S-1-5-(90|96)-' { $set.Add('S-1-5-11') }
    }
    return , $set.ToArray()
}

function Test-ComAclGrant {
    <# $Ace items: Qualifier ('AccessAllowed'|'AccessDenied'), Mask [int], Sid [string]. #>
    param(
        [AllowEmptyCollection()][object[]]$Ace,
        [Parameter(Mandatory)][string]$RequesterSid,
        [int]$RequiredMask,
        [string]$Account
    )
    if ($RequiredMask -eq 0) { return [pscustomobject]@{ Result = 'UnknownRight'; Via = @() } }
    if ($null -eq $Ace) { return [pscustomobject]@{ Result = 'AclUnavailable'; Via = @() } }

    $candidates = Get-PresumedTokenSid -Sid $RequesterSid -Account $Account
    $relevant = @($Ace | Where-Object { ($candidates -contains $_.Sid) -and ((Get-EffectiveComMask $_.Mask) -band $RequiredMask) })
    # Assumes canonical ACL order (all Deny ACEs evaluated before Allow ACEs), which is a safe, conservative default for triage.
    $deny = @($relevant | Where-Object Qualifier -eq 'AccessDenied')
    if ($deny.Count) { return [pscustomobject]@{ Result = 'ExplicitDeny'; Via = @($deny | ForEach-Object { $_.Sid }) } }

    $allow = @($relevant | Where-Object Qualifier -eq 'AccessAllowed')
    if (@($allow | Where-Object Sid -eq $RequesterSid).Count) {
        return [pscustomobject]@{ Result = 'GrantedToRequester'; Via = @($RequesterSid) }
    }
    if ($allow.Count) { return [pscustomobject]@{ Result = 'GrantedViaPresumedGroup'; Via = @($allow | ForEach-Object { $_.Sid }) } }
    return [pscustomobject]@{ Result = 'NoMatchingGrant'; Via = @() }
}

function Get-RequesterKind {
    param([string]$Sid, [string]$ContainerSid)
    if ($ContainerSid -match '^S-1-15-2-') { return 'AppContainer' }
    switch -Regex ($Sid) {
        '^S-1-5-18$'      { return 'SYSTEM' }
        '^S-1-5-19$'      { return 'LocalService' }
        '^S-1-5-20$'      { return 'NetworkService' }
        '^S-1-5-80-'      { return 'ServiceSid' }
        '^S-1-5-82-'      { return 'IisAppPool' }
        '^S-1-5-90-'      { return 'VirtualDWM' }
        '^S-1-5-96-'      { return 'VirtualUMFD' }
        '^S-1-5-21-'      { return 'User' }
        '^S-1-15-2-'      { return 'AppContainer' }
        default           { return 'Other' }
    }
}

function Resolve-ComDisplayName {
    <# Picks the first non-empty name from an ordered set of sources and records which one it was,
       so the report shows how trustworthy the label is. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Candidate, [string]$Fallback)
    foreach ($source in $Candidate.Keys) {
        $value = "$($Candidate[$source])".Trim()
        if ($value) { return [pscustomobject]@{ Name = $value; Source = $source } }
    }
    [pscustomobject]@{ Name = $Fallback; Source = 'unresolved' }
}

function Resolve-ImagePath {
    <# Extracts the executable from a command line. Returns Path and whether an unquoted path with
       spaces was found (search-order hijack risk). #>
    param([AllowNull()][AllowEmptyString()][string]$CommandLine, [string]$SystemDirectory)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $text = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    $unquotedSpace = $false
    if ($text.StartsWith('"')) {
        $end = $text.IndexOf('"', 1)
        $path = if ($end -gt 1) { $text.Substring(1, $end - 1) } else { $text.Trim('"') }
    }
    elseif ($text -match '^(?<p>.+?\.(exe|dll|ocx|cpl))(\s|$)') {
        $path = $Matches['p']
        $unquotedSpace = $path.Contains(' ')
    }
    else {
        $path = ($text -split '\s+')[0]
    }
    if ($path -match '^\\\?\?\\') { $path = $path.Substring(4) }
    if ($path -match '^(?i)\\SystemRoot\\') { $path = $path -replace '^(?i)\\SystemRoot', $env:SystemRoot }
    if ($SystemDirectory -and $path -notmatch '^[A-Za-z]:\\|^\\\\') { $path = [IO.Path]::Combine($SystemDirectory, $path) }
    [pscustomobject]@{ Path = $path; UnquotedWithSpaces = $unquotedSpace }
}

function Get-DcomRightLabel {
    <# Names the denied right exactly as dcomcnfg's Launch and Activation / Access dialogs show it. #>
    param([string]$Locality, [string]$Right)
    if ($Locality -eq 'Unknown' -or $Right -eq 'Unknown') { return 'the right named in the event message' }
    "$Locality $Right"
}

function Get-Dcom10016Classification {
    <# Ordered rules; the first match wins. Returns what the case IS (Classification), how much it
       matters (Severity), and what to do (RemediationType + case-specific Remediation text).
       RemediationType values: None, Suppress, Investigate, VendorReview, CorrectRegistration,
       RemoveCaller, GrantRight. #>
    param([Parameter(Mandatory)]$Case)

    $lateral = $script:LateralMovementClsids[$Case.Clsid]
    $rightLabel = Get-DcomRightLabel -Locality $Case.Locality -Right $Case.Right
    $appIdKey = "HKLM\SOFTWARE\Classes\AppID\$($Case.AppId)"
    $suppressKeys = "param4=$($Case.Clsid), param5=$($Case.AppId), param8=$($Case.Sid)"
    # A case can aggregate several source addresses; any non-local one makes it remote.
    $remoteAddress = @("$($Case.Address)" -split ',\s*' | Where-Object { $_ -and $_ -notmatch '(?i)^localhost' }).Count -gt 0

    $result = {
        param($Classification, $Severity, $Rationale, $Type, $Remediation)
        [pscustomobject]@{ Classification = $Classification; Severity = $Severity; Rationale = $Rationale; RemediationType = $Type; Remediation = $Remediation }
    }

    if ($Case.Locality -eq 'Remote' -or $remoteAddress) {
        $why = "$($Case.Locality) $($Case.Right) with source address '$($Case.Address)'. This falls outside the local retry pattern Microsoft describes as by design."
        if ($lateral) { $why += " CLSID is $lateral, a documented DCOM lateral-movement vehicle (MITRE T1021.003)." }
        if ($Case.UserHiveOverride -eq 'Present' -and $Case.ClsidRegistered) { $why += ' Note: Requester hive also shadows this CLSID per user (MITRE T1546.015).' }
        if ($Case.ImageUnquotedWithSpaces) { $why += " Note: Server command line '$($Case.ServerCommandLine)' is unquoted with spaces." }
        return & $result 'RemoteActivation' 'High' $why 'Investigate' `
            "1) Correlate the source with Security 4624 (logon type 3) and 4648 around $($Case.LastSeen.ToString('u')). 2) Identify the remote tool and its owner. 3) Only if it is sanctioned, grant $rightLabel to $($Case.Account) on AppID $($Case.AppId); otherwise block DCOM from that source."
    }

    if ($Case.UserHiveOverride -eq 'Present' -and $Case.ClsidRegistered) {
        return & $result 'PerUserComOverride' 'High' `
            "Requester's hive registers this CLSID per user, shadowing the machine registration (COM hijack pattern, MITRE T1546.015)." 'Investigate' `
            "1) Inspect HKU\$($Case.Sid)_Classes\CLSID\$($Case.Clsid) and the server path it points to. 2) Hash and check that binary. 3) Remove the per-user key if no installed product owns it, then hunt for the same key on other hosts."
    }

    if ($Case.UserHiveOverride -eq 'Present') {
        return & $result 'PerUserRegistration' 'Low' `
            'CLSID is registered only in the requester''s hive, which is typical of per-user installs (for example OneDrive or Teams).' 'VendorReview' `
            "Identify the owning product from HKU\$($Case.Sid)_Classes\CLSID\$($Case.Clsid). Act only if the product shows a fault; update or repair it rather than changing ACLs."
    }

    if ($Case.ImageUnquotedWithSpaces) {
        return & $result 'UnquotedServerPath' 'Medium' `
            "Server command line '$($Case.ServerCommandLine)' is unquoted and contains spaces, which allows path interception." 'CorrectRegistration' `
            "Quote the executable path in the LocalServer32/ImagePath value (export the key first), or have the vendor fix the installer. Verify that no file exists at the truncated path (for example C:\Program.exe)."
    }

    if (-not $Case.ClsidRegistered -and -not $Case.AppIdRegistered -and -not $Case.PackagedComPackage) {
        return & $result 'UnregisteredComponent' 'Low' `
            'Neither the class nor its AppID is registered on this host; a caller still tries to activate a removed component.' 'RemoveCaller' `
            "If events continue, find the caller with Process Monitor (filter: Path contains $($Case.Clsid)) or a scheduled-task/service review, then remove or repair the leftover software."
    }

    if ($Case.AclResult -eq 'GrantedToRequester') {
        return & $result 'AlreadyRemediated' 'Info' `
            'The current ACL grants the denied right to the requester; the events predate a permission change.' 'None' `
            "No action if no events newer than the change appear (LastSeen $($Case.LastSeen.ToString('u')))."
    }

    if ($lateral -and $Case.RequesterKind -eq 'User') {
        return & $result 'LateralMovementClass' 'Medium' "Local activation of $lateral by a user was denied (MITRE T1021.003)." 'Investigate' `
            "Identify the process that requested $lateral (Sysmon EID 1 / Security 4688 near $($Case.LastSeen.ToString('u'))). Close as benign only if it is a known admin tool."
    }

    if ($Case.IsWindowsComponent -and $Case.ImageExists -and -not $Case.ImageIsMicrosoft) {
        return & $result 'RegistrationIntegrity' 'Medium' `
            "AppID is Windows-owned, but the server image '$($Case.ImagePath)' is not Microsoft-signed." 'Investigate' `
            'Compare the registration and file with a clean host of the same build; check key last-write and file timestamps; run sfc /scannow if the file is a replaced system binary.'
    }

    if ($Case.IsWindowsComponent) {
        return & $result 'WindowsByDesign' 'Info' `
            'Windows component denied to a local principal; Microsoft documents this as expected retry behaviour (KB4022522).' 'Suppress' `
            "Suppress on $suppressKeys (Event Viewer or SIEM). Do not take ownership from TrustedInstaller or widen the ACL: Microsoft advises against it and updates can revert it."
    }

    if ($Case.ImageExists -and $Case.ImageIsMicrosoft) {
        return & $result 'MicrosoftProduct' 'Low' `
            "Microsoft-signed product component outside the OS ('$($Case.ImagePath)'); KB4022522 covers Windows components, not every Microsoft product." 'VendorReview' `
            "Check whether the product shows a fault near $($Case.LastSeen.ToString('u')) (for example a failed sync or upgrade). If not, suppress on $suppressKeys. If so, follow the product's guidance before changing DCOM permissions."
    }

    if ($Case.ImageExists -and -not $Case.ImageIsMicrosoft) {
        $grant = "Only after confirming a functional fault and that no vendor fix exists: 1) reg export `"$appIdKey`" before the change. 2) dcomcnfg > Component Services > Computers > My Computer > DCOM Config > '$($Case.AppIdName)' > Properties > Security > Launch and Activation Permissions > Customize > Edit. 3) Add $($Case.Account) and allow only $rightLabel. 4) Record the change; confirm no new 10016 for this case."
        return & $result 'ThirdPartyDenied' 'Medium' `
            "Third-party server '$($Case.ImagePath)' (signer: $($Case.ImageSigner)) was denied $rightLabel." 'GrantRight' $grant
    }

    return & $result 'Unclassified' 'Low' 'Signals are insufficient for automatic classification.' 'Investigate' `
        'Review the registration details below and identify the calling process before deciding.'
}

# --- Windows-specific enrichment ---------------------------------------------------------------------

function Open-HklmKey {
    param([string]$SubKey, [Microsoft.Win32.RegistryView]$View)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $View)
    try { return $base.OpenSubKey($SubKey, $false) } finally { $base.Dispose() }
}

function Get-KeyOwner {
    param([Microsoft.Win32.RegistryKey]$Key)
    try {
        $acl = $Key.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Owner)
        return $acl.GetOwner([System.Security.Principal.NTAccount]).Value
    }
    catch {
        try { return $Key.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Owner).GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
        catch { return 'Unreadable' }
    }
}

function Get-SubKeyDefault {
    param([Microsoft.Win32.RegistryKey]$Key, [string]$Name)
    $sub = $Key.OpenSubKey($Name, $false)
    if (-not $sub) { return $null }
    try { return [string]$sub.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $sub.Dispose() }
}

function ConvertFrom-ComSecurityDescriptor {
    param([byte[]]$Bytes)
    if (-not $Bytes) { return $null }
    $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($Bytes, 0)
    if ($null -eq $sd.DiscretionaryAcl) {
        # NULL DACL grants everything to everyone.
        return , @([pscustomobject]@{ Qualifier = 'AccessAllowed'; Mask = 0x1F; Sid = 'S-1-1-0' })
    }
    $aces = foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -is [System.Security.AccessControl.CommonAce]) {
            [pscustomobject]@{ Qualifier = [string]$ace.AceQualifier; Mask = [int]$ace.AccessMask; Sid = $ace.SecurityIdentifier.Value }
        }
    }
    return , @($aces)
}

function Resolve-SidName {
    param([string]$Sid)
    if ([string]::IsNullOrWhiteSpace($Sid)) { return $null }
    if ($script:SidNames.ContainsKey($Sid)) { return $script:SidNames[$Sid] }
    try { return ([System.Security.Principal.SecurityIdentifier]::new($Sid)).Translate([System.Security.Principal.NTAccount]).Value }
    catch { return $Sid }
}

function Resolve-AppContainerName {
    <# Resolve against the event requester's loaded hive, not the executing account's HKCU.
       Cache registry/translation results per requester and container SID, including misses. #>
    param([string]$RequesterSid, [string]$ContainerSid, [string]$EventName)

    if ($EventName -and $EventName.Trim() -and $EventName.Trim() -ne 'Unavailable') {
        return [pscustomobject]@{ Name = $EventName; Source = 'Event' }
    }
    $ContainerSid = $ContainerSid.Trim()
    if (-not $ContainerSid -or $ContainerSid -eq 'Unavailable') {
        return [pscustomobject]@{ Name = $null; Source = 'Unavailable' }
    }
    $cacheKey = "$RequesterSid|$ContainerSid"
    if ($script:ContainerCache.ContainsKey($cacheKey)) { return $script:ContainerCache[$cacheKey] }

    $resolved = $null
    # Restrict path components to SID syntax; do not interpret arbitrary event strings as registry paths.
    if ($RequesterSid -match '^S-1-\d+(?:-\d+)+$' -and $ContainerSid -match '^S-1-15-2-\d+(?:-\d+)*$') {
        $suffix = "Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\$ContainerSid"
        $users = [Microsoft.Win32.Registry]::Users
        foreach ($path in "${RequesterSid}_Classes\$suffix", "$RequesterSid\Software\Classes\$suffix") {
            $key = $null
            try {
                $key = $users.OpenSubKey($path, $false)
                if (-not $key) { continue }
                foreach ($valueName in 'DisplayName', 'Display Name', 'Moniker') {
                    $value = [string]$key.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    # Do not present an unresolved indirect resource reference as a display name.
                    if ($value.Trim() -and $value.Trim() -ne 'Unavailable' -and -not $value.Trim().StartsWith('@') -and $value -ne $ContainerSid) {
                        $resolved = [pscustomobject]@{ Name = $value; Source = "Registry:$valueName" }
                        break
                    }
                }
            }
            catch { Write-Verbose "AppContainer mapping lookup failed for $path`: $($_.Exception.Message)" }
            finally { if ($key) { $key.Dispose() } }
            if ($resolved) { break }
        }
    }
    if (-not $resolved) {
        $name = Resolve-SidName -Sid $ContainerSid
        $resolved = [pscustomobject]@{ Name = $name; Source = $(if ($name -eq $ContainerSid) { 'SidFallback' } else { 'SidTranslation' }) }
    }
    $script:ContainerCache[$cacheKey] = $resolved
    return $resolved
}

function Get-ComRegistration {
    param([string]$Clsid, [string]$AppId)
    $reg = [ordered]@{
        ClsidRegistered = $false; ClsidName = $null; ClsidView = $null; ClsidOwner = $null
        LocalServer32 = $null; InprocServer32 = $null; ClsidAppId = $null
        ProgId = $null; VersionIndependentProgId = $null; PackagedComPackage = $null
        RegistrationType = 'None'; WinRtServer = $null
        AppIdRegistered = $false; AppIdName = $null; AppIdOwner = $null
        LaunchPermission = $null; AccessPermission = $null
        RunAs = $null; LocalService = $null; DllSurrogate = $null
    }

    foreach ($view in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
        $key = Open-HklmKey "SOFTWARE\Classes\CLSID\$Clsid" $view
        if (-not $key) { continue }
        try {
            $reg.ClsidRegistered = $true
            $reg.ClsidView = [string]$view
            $reg.ClsidName = [string]$key.GetValue('')
            $reg.ClsidAppId = ConvertTo-NormalizedGuid ([string]$key.GetValue('AppID'))
            $reg.LocalServer32 = Get-SubKeyDefault $key 'LocalServer32'
            $reg.InprocServer32 = Get-SubKeyDefault $key 'InprocServer32'
            $reg.ProgId = Get-SubKeyDefault $key 'ProgID'
            $reg.VersionIndependentProgId = Get-SubKeyDefault $key 'VersionIndependentProgID'
            $reg.ClsidOwner = Get-KeyOwner $key
        }
        finally { $key.Dispose() }
        break
    }
    if ($reg.ClsidRegistered) { $reg.RegistrationType = 'ClassicCOM' }

    # WinRT out-of-process activations log the activatable class name in place of a CLSID and
    # "Unavailable" as the AppID; their registration and launch ACL live under WindowsRuntime.
    $isGuid = $Clsid -match '^\{[0-9A-Fa-f-]{36}\}$'
    if (-not $reg.ClsidRegistered -and -not $isGuid -and $Clsid) {
        Add-WinRtRegistration -Registration $reg -ClassName $Clsid
    }

    $effectiveAppId = if ($AppId -match '^\{[0-9A-Fa-f-]{36}\}$') { $AppId } else { $reg.ClsidAppId }
    if ($effectiveAppId) {
        foreach ($view in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
            $key = Open-HklmKey "SOFTWARE\Classes\AppID\$effectiveAppId" $view
            if (-not $key) { continue }
            try {
                $names = $key.GetValueNames()
                $reg.AppIdRegistered = $true
                $reg.AppIdName = [string]$key.GetValue('')
                $reg.AppIdOwner = Get-KeyOwner $key
                $reg.LaunchPermission = [byte[]]$key.GetValue('LaunchPermission')
                $reg.AccessPermission = [byte[]]$key.GetValue('AccessPermission')
                $reg.RunAs = [string]$key.GetValue('RunAs')
                $reg.LocalService = [string]$key.GetValue('LocalService')
                if ($names -contains 'DllSurrogate') {
                    $surrogate = [string]$key.GetValue('DllSurrogate')
                    $reg.DllSurrogate = if ($surrogate) { $surrogate } else { '%SystemRoot%\System32\dllhost.exe' }
                }
            }
            finally { $key.Dispose() }
            break
        }
    }

    # MSIX/AppX servers register here, not under Classes\CLSID; subkey names are package full names.
    $packaged = Open-HklmKey "SOFTWARE\Classes\PackagedCom\ClassIndex\$Clsid" ([Microsoft.Win32.RegistryView]::Registry64)
    if ($packaged) {
        try { $reg.PackagedComPackage = (@($packaged.GetSubKeyNames()) -join ', ') }
        finally { $packaged.Dispose() }
    }

    [pscustomobject]$reg
}

function Add-WinRtRegistration {
    <# Fills a classic-shaped registration from ActivatableClassId and WindowsRuntime\Server, so the
       server, owner and ACL checks work unchanged. Value names follow the registrations
       OleViewDotNet enumerates (Server, DllPath, Permissions; ExePath, ServiceName, Permissions). #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Registration, [Parameter(Mandatory)][string]$ClassName)
    $view = [Microsoft.Win32.RegistryView]::Registry64
    $class = Open-HklmKey "SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\$ClassName" $view
    if (-not $class) { return }
    $serverName = $null
    try {
        $Registration.ClsidRegistered = $true
        $Registration.RegistrationType = 'WinRT'
        $Registration.ClsidView = [string]$view
        $Registration.ClsidOwner = Get-KeyOwner $class
        $serverName = [string]$class.GetValue('Server')
        $dll = [string]$class.GetValue('DllPath')
        if ($dll) { $Registration.InprocServer32 = $dll }
        $classAcl = [byte[]]$class.GetValue('Permissions')
        if ($classAcl) { $Registration.LaunchPermission = $classAcl }
    }
    finally { $class.Dispose() }

    if (-not $serverName) { return }
    $Registration.WinRtServer = $serverName
    $server = Open-HklmKey "SOFTWARE\Microsoft\WindowsRuntime\Server\$serverName" $view
    if (-not $server) { return }
    try {
        $exe = [string]$server.GetValue('ExePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($exe) { $Registration.LocalServer32 = $exe }
        $svc = [string]$server.GetValue('ServiceName')
        if ($svc) { $Registration.LocalService = $svc }
        $serverAcl = [byte[]]$server.GetValue('Permissions')
        if ($serverAcl -and -not $Registration.LaunchPermission) { $Registration.LaunchPermission = $serverAcl }
        # Treat the server key as the AppID equivalent for ownership.
        $Registration.AppIdRegistered = $true
        $Registration.AppIdOwner = Get-KeyOwner $server
    }
    finally { $server.Dispose() }
}

function Get-ServiceDisplayName {
    <# Get-Service resolves indirect '@dll,-id' display strings, which raw registry reads do not. #>
    param([string]$ServiceName)
    if (-not $ServiceName) { return $null }
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) { return $svc.DisplayName }
    return $null
}

function Get-FileDescription {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $info = (Get-Item -LiteralPath $Path).VersionInfo
        if ($info.FileDescription) { return $info.FileDescription }
        return $info.ProductName
    }
    catch { return $null }
}

function Get-OleDefault {
    $key = Open-HklmKey 'SOFTWARE\Microsoft\Ole' ([Microsoft.Win32.RegistryView]::Registry64)
    $result = @{ DefaultLaunchPermission = $null; DefaultAccessPermission = $null }
    if ($key) {
        try {
            $result.DefaultLaunchPermission = [byte[]]$key.GetValue('DefaultLaunchPermission')
            $result.DefaultAccessPermission = [byte[]]$key.GetValue('DefaultAccessPermission')
        }
        finally { $key.Dispose() }
    }
    $result
}

function Get-ServiceImage {
    <# For svchost-hosted services the meaningful image is the ServiceDll. #>
    param([string]$ServiceName)
    $key = Open-HklmKey "SYSTEM\CurrentControlSet\Services\$ServiceName" ([Microsoft.Win32.RegistryView]::Registry64)
    if (-not $key) { return $null }
    try {
        $image = [string]$key.GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($image -match '(?i)\\svchost\.exe') {
            $params = $key.OpenSubKey('Parameters', $false)
            $dll = $null
            if ($params) { try { $dll = [string]$params.GetValue('ServiceDll') } finally { $params.Dispose() } }
            if (-not $dll) { $dll = [string]$key.GetValue('ServiceDll') }
            if ($dll) { return $dll }
        }
        return $image
    }
    finally { $key.Dispose() }
}

function Get-ImageTrust {
    param([string]$Path)
    if (-not $Path) { return [pscustomobject]@{ Exists = $false; Signer = $null; Status = 'NoImage'; IsMicrosoft = $false; IsOSBinary = $false; InSystemRoot = $false } }
    if ($script:TrustCache.ContainsKey($Path)) { return $script:TrustCache[$Path] }

    $exists = Test-Path -LiteralPath $Path -PathType Leaf
    $signer = $null; $status = 'Missing'; $isOs = $false; $isMs = $false
    if ($exists) {
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $Path
            $status = [string]$sig.Status
            if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
            if ($sig.PSObject.Properties.Name -contains 'IsOSBinary') { $isOs = [bool]$sig.IsOSBinary }
            $isMs = ($sig.Status -eq 'Valid') -and ($isOs -or $signer -match 'O=Microsoft Corporation')
        }
        catch {
            $status = 'Unreadable'
        }
    }
    $trust = [pscustomobject]@{
        Exists       = $exists
        Signer       = $signer
        Status       = $status
        IsMicrosoft  = $isMs
        IsOSBinary   = $isOs
        InSystemRoot = $Path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)
    }
    $script:TrustCache[$Path] = $trust
    $trust
}

function Test-UserHiveOverride {
    param([string]$Sid, [string]$Clsid)
    if ($Sid -notmatch '^S-1-5-21-') { return 'NotApplicable' }
    $users = [Microsoft.Win32.Registry]::Users
    $loaded = $false
    foreach ($path in "${Sid}_Classes\CLSID\$Clsid", "$Sid\Software\Classes\CLSID\$Clsid") {
        $root = $path.Split('\')[0]
        $rootKey = $null
        try { $rootKey = $users.OpenSubKey($root, $false) } catch { return 'Unreadable' }
        if (-not $rootKey) { continue }
        $loaded = $true
        $rootKey.Dispose()
        $key = $null
        try { $key = $users.OpenSubKey($path, $false) } catch { return 'Unreadable' }
        if ($key) { $key.Dispose(); return 'Present' }
    }
    if ($loaded) { return 'Absent' }
    return 'HiveNotLoaded'
}

function Get-WorstHiveOverride {
    <# Checks every merged user's hive; one shadowing registration is enough to flag the case. #>
    param([string[]]$Sid, [string]$Clsid)
    $results = @($Sid | Where-Object { $_ } | ForEach-Object { Test-UserHiveOverride -Sid $_ -Clsid $Clsid })
    foreach ($level in 'Present', 'Unreadable', 'Absent', 'HiveNotLoaded') {
        if ($results -contains $level) { return $level }
    }
    return 'NotApplicable'
}

function Add-CaseEnrichment {
    param([Parameter(Mandatory)]$Case, [Parameter(Mandatory)]$OleDefault)

    $reg = Get-ComRegistration -Clsid $Case.Clsid -AppId $Case.AppId

    # Server image: an AppID LocalService wins over LocalServer32, which wins over a surrogate.
    $serverKind = 'Unknown'; $commandLine = $null
    if ($reg.LocalService) { $serverKind = "Service:$($reg.LocalService)"; $commandLine = Get-ServiceImage $reg.LocalService }
    elseif ($reg.LocalServer32) { $serverKind = 'LocalServer32'; $commandLine = $reg.LocalServer32 }
    elseif ($reg.DllSurrogate -and $reg.InprocServer32) { $serverKind = 'DllSurrogate'; $commandLine = $reg.InprocServer32 }
    elseif ($reg.InprocServer32) { $serverKind = 'InprocServer32'; $commandLine = $reg.InprocServer32 }

    $image = Resolve-ImagePath -CommandLine $commandLine -SystemDirectory ([Environment]::SystemDirectory)
    $imagePath = if ($image) { $image.Path } else { $null }
    $trust = Get-ImageTrust -Path $imagePath
    $serviceDisplay = Get-ServiceDisplayName $reg.LocalService
    $fileDescription = Get-FileDescription $imagePath

    $display = Resolve-ComDisplayName -Fallback $Case.Clsid -Candidate ([ordered]@{
            'CLSID default value'      = $reg.ClsidName
            'WinRT activatable class'  = $(if ($reg.RegistrationType -eq 'WinRT') { $Case.Clsid } else { $null })
            'AppID default value'      = $reg.AppIdName
            'ProgID'                   = $reg.ProgId
            'VersionIndependentProgID' = $reg.VersionIndependentProgId
            'Service display name'     = $serviceDisplay
            'Server file description'  = $fileDescription
            'Packaged COM package'     = $reg.PackagedComPackage
        })

    # The ACL the event names. Unknown scope falls back to whichever ACL exists.
    $isAccess = $Case.Right -eq 'Access'
    $appAcl = if ($isAccess) { $reg.AccessPermission } else { $reg.LaunchPermission }
    $machineAcl = if ($isAccess) { $OleDefault.DefaultAccessPermission } else { $OleDefault.DefaultLaunchPermission }
    $aclName = if ($isAccess) { 'AccessPermission' } else { 'LaunchPermission' }
    $machineName = if ($isAccess) { 'Ole\DefaultAccessPermission' } else { 'Ole\DefaultLaunchPermission' }

    $useMachine = -not ($Case.Scope -eq 'Application' -or ($Case.Scope -eq 'Unknown' -and $appAcl))
    $aclSource = if ($useMachine) { $machineName } else { "AppID\$aclName" }
    if (-not $useMachine -and -not $appAcl -and $reg.AppIdRegistered) {
        # The event named an app-specific ACL that no longer exists, so the machine default now applies.
        $aclSource = "$machineName (AppID\$aclName now absent)"
        $useMachine = $true
    }
    $bytes = if ($useMachine) { $machineAcl } else { $appAcl }
    $aces = $null
    $aclText = 'n/a'
    if ($bytes) {
        try {
            $aces = ConvertFrom-ComSecurityDescriptor $bytes
            $aclText = (@($aces) | ForEach-Object {
                    '{0} {1}: {2}' -f $(if ($_.Qualifier -eq 'AccessDenied') { 'DENY' } else { 'ALLOW' }), (Resolve-SidName $_.Sid), (Format-ComMask $_.Mask)
                }) -join '; '
        }
        catch { $aclText = "undecodable: $($_.Exception.Message)" }
    }
    elseif ($useMachine) {
        $aclText = 'value absent; OS built-in default (Administrators, SYSTEM, INTERACTIVE)'
        $aces = @(
            [pscustomobject]@{ Qualifier = 'AccessAllowed'; Mask = 0x1F; Sid = 'S-1-5-32-544' }
            [pscustomobject]@{ Qualifier = 'AccessAllowed'; Mask = 0x1F; Sid = 'S-1-5-18' }
            [pscustomobject]@{ Qualifier = 'AccessAllowed'; Mask = 0x1F; Sid = 'S-1-5-4' }
        )
    }

    $required = Get-RequiredComMask -Locality $Case.Locality -Right $Case.Right
    $grant = if ($Case.Sid) { Test-ComAclGrant -Ace $aces -RequesterSid $Case.Sid -RequiredMask $required -Account $Case.Account } else { [pscustomobject]@{ Result = 'NoSid'; Via = @() } }

    $windowsOwned = ($reg.AppIdOwner -match '(?i)TrustedInstaller') -or ($reg.ClsidOwner -match '(?i)TrustedInstaller')
    $isWindowsComponent = $windowsOwned -or ($trust.IsMicrosoft -and $trust.InSystemRoot)

    $props = [ordered]@{
        DisplayName             = $display.Name
        NameSource              = $display.Source
        ProgId                  = $reg.ProgId
        ServiceDisplayName      = $serviceDisplay
        FileDescription         = $fileDescription
        PackagedComPackage      = $reg.PackagedComPackage
        RegistrationType        = $reg.RegistrationType
        WinRtServer             = $reg.WinRtServer
        ClsidRegistered         = $reg.ClsidRegistered
        ClsidName               = $reg.ClsidName
        ClsidView               = $reg.ClsidView
        ClsidOwner              = $reg.ClsidOwner
        AppIdRegistered         = $reg.AppIdRegistered
        AppIdName               = $reg.AppIdName
        AppIdOwner              = $reg.AppIdOwner
        RunAs                   = $reg.RunAs
        ServerKind              = $serverKind
        ServerCommandLine       = $commandLine
        ImagePath               = $imagePath
        ImageUnquotedWithSpaces = [bool]($image -and $image.UnquotedWithSpaces)
        ImageExists             = $trust.Exists
        ImageSignatureStatus    = $trust.Status
        ImageSigner             = $trust.Signer
        ImageIsMicrosoft        = $trust.IsMicrosoft
        IsWindowsComponent      = $isWindowsComponent
        AclSource               = $aclSource
        Acl                     = $aclText
        RequiredRight           = if ($required) { Format-ComMask ($script:COM_EXECUTE -bor $required) } else { 'unknown (localised text?)' }
        AclResult               = $grant.Result
        AclResultVia            = (@($grant.Via) | ForEach-Object { Resolve-SidName $_ }) -join ', '
        UserHiveOverride        = Get-WorstHiveOverride -Sid @($Case.SidList) -Clsid $Case.Clsid
    }

    foreach ($k in $props.Keys) { $Case | Add-Member -NotePropertyName $k -NotePropertyValue $props[$k] -Force }
    $finding = Get-Dcom10016Classification -Case $Case
    foreach ($p in $finding.PSObject.Properties) { $Case | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force }
    # Binds the case to the compact default views in PSDcomTriage.Format.ps1xml; all properties stay on the object.
    $Case.PSObject.TypeNames.Insert(0, 'PSDcomTriage.Case')
    $Case
}

# --- Aggregation and public cmdlets ------------------------------------------------------------------

function Test-OrdinaryUserSid {
    <# Domain/local user accounts that log on interactively; excludes MSA/gMSA and computer accounts. #>
    param([string]$Sid, [string]$Account)
    return ($Sid -match '^S-1-5-21-') -and ($Account -notmatch '\$$')
}

function Group-Dcom10016Event {
    <# -CollapseUsers merges ordinary user SIDs into one case per component; service, system and
       virtual accounts always stay separate because they carry different meaning. #>
    param([object[]]$Parsed, [switch]$CollapseUsers)

    $keyOf = {
        $who = if ($CollapseUsers -and (Test-OrdinaryUserSid -Sid $_.Sid -Account $_.Account)) { '<users>' } else { $_.Sid }
        '{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $_.Clsid, $_.AppId, $who, $_.Scope, $_.Locality, $_.Right, $_.ContainerSid
    }

    $Parsed |
        Group-Object -Property $keyOf |
        ForEach-Object {
            $items = @($_.Group | Sort-Object TimeCreated)
            $first = $items[0]
            $sids = @($items | ForEach-Object { $_.Sid } | Select-Object -Unique)
            $accounts = @($items | ForEach-Object { if ($_.Sid) { Resolve-SidName -Sid $_.Sid } else { $_.Account } } | Where-Object { $_ } | Select-Object -Unique)
            $container = Resolve-AppContainerName -RequesterSid $first.Sid -ContainerSid $first.ContainerSid -EventName $first.ContainerName
            [pscustomobject]@{
                Clsid               = $first.Clsid
                AppId               = $first.AppId
                Sid                 = $first.Sid
                Account             = if ($accounts.Count -gt 1) { "$($accounts.Count) users" } elseif ($accounts.Count -eq 1) { $accounts[0] } else { $first.Account }
                AccountRaw          = $first.Account
                SidList             = $sids
                AccountList         = $accounts -join ', '
                UserCount           = $sids.Count
                RequesterKind       = Get-RequesterKind -Sid $first.Sid -ContainerSid $first.ContainerSid
                Scope               = $first.Scope
                Locality            = $first.Locality
                LocalityRaw         = $first.LocalityRaw
                Right               = $first.Right
                MessageRight        = ('{0} / {1} / {2}' -f $first.ScopeRaw, $first.LocalityRaw, $first.RightRaw)
                # Not $items.Address: arrays have a native Address() method that shadows member enumeration.
                Address             = (@($items | ForEach-Object { $_.Address } | Select-Object -Unique) -join ', ')
                ContainerName       = $container.Name
                ContainerNameRaw    = $first.ContainerName
                ContainerNameSource = $container.Source
                ContainerSid        = $first.ContainerSid
                Count               = $items.Count
                FirstSeen           = $items[0].TimeCreated
                LastSeen            = $items[-1].TimeCreated
            }
        }
}

function ConvertTo-SafeXPathValue {
    <# Escapes XML entities and strips single quotes so values can be safely embedded in XPath 1.0 single-quoted literals. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return '' }
    $clean = $Value -replace "'", ''
    return [System.Security.SecurityElement]::Escape($clean)
}

function New-Dcom10016Filter {
    <#
    .SYNOPSIS
        Generates an Event Viewer custom-view XML query to suppress benign DCOM 10016 cases.
    .DESCRIPTION
        Accepts DCOM 10016 case objects (typically filtered to RemediationType -eq 'Suppress')
        and builds an Event Viewer Custom View XML query using exact per-field predicates (KB4022522 format).
        Each clause matches CLSID (param4), AppID (param5) and caller SID (param8). Clauses are grouped by the
        observed AppContainer SID (param11), and the whole suppression is limited to the observed local
        permission wording (param2), so a remote or AppContainer-mismatched event with the same CLSID, AppID
        and SID stays visible. Launch/activation right and permission scope are not matched; they only change
        the ACL verdict, which cannot turn a suppressible case into an attack signal.
        Cases with a remote or unknown locality, or a non-local source address, are refused.
    .PARAMETER Cases
        One or more case objects returned by Get-Dcom10016Report.
    .EXAMPLE
        Get-Dcom10016Report | Where-Object RemediationType -eq 'Suppress' | New-Dcom10016Filter
    #>
    [CmdletBinding()]
    [Alias('New-Dcom10016SuppressionQuery')]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [object[]]$Cases
    )

    begin {
        $allCases = [System.Collections.Generic.List[object]]::new()
    }
    process {
        foreach ($c in $Cases) {
            if ($null -ne $c) { $allCases.Add($c) }
        }
    }
    end {
        if (-not $allCases.Count) { return $null }

        $get = { param($o, $n) if ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }

        # A broad CLSID/AppID/SID clause must never hide a remote request, so only local cases are accepted.
        $rejected = @($allCases | Where-Object {
                $remoteAddress = @("$(& $get $_ 'Address')" -split ',\s*' | Where-Object { $_ -and $_ -notmatch '(?i)^localhost' }).Count -gt 0
                (& $get $_ 'Locality') -ne 'Local' -or -not (& $get $_ 'LocalityRaw') -or $remoteAddress
            })
        if ($rejected.Count) {
            $first = $rejected[0]
            throw ("New-Dcom10016Filter suppresses only local cases, but {0} case(s) are remote, have an unknown locality or carry a non-local source address (first: CLSID {1}, locality '{2}', address '{3}'). Pipe only cases with RemediationType -eq 'Suppress'." -f
                $rejected.Count, (& $get $first 'Clsid'), (& $get $first 'Locality'), (& $get $first 'Address'))
        }

        $localityValues = @($allCases | ForEach-Object { ConvertTo-SafeXPathValue $_.LocalityRaw } | Select-Object -Unique)
        $localityPredicate = '(' + (($localityValues | ForEach-Object { "Data[@Name='param2']='$_'" }) -join ' or ') + ')'

        # Grouping by container costs one predicate per distinct container instead of one per clause.
        $containerBlocks = foreach ($group in ($allCases | Group-Object -Property { [string](& $get $_ 'ContainerSid') })) {
            $clauses = foreach ($c in $group.Group) {
                $clsid = ConvertTo-SafeXPathValue $c.Clsid
                $appId = ConvertTo-SafeXPathValue $c.AppId
                $parts = @("Data[@Name='param4']='$clsid'", "Data[@Name='param5']='$appId'")
                $sidList = @(if ($c.PSObject.Properties['SidList']) { $c.SidList | Where-Object { $_ } })
                if ($sidList.Count -gt 1) {
                    $parts += '(' + (($sidList | ForEach-Object { "Data[@Name='param8']='$(ConvertTo-SafeXPathValue $_)'" }) -join ' or ') + ')'
                }
                elseif ($c.Sid) { $parts += "Data[@Name='param8']='$(ConvertTo-SafeXPathValue $c.Sid)'" }
                '            (' + ($parts -join ' and ') + ')'
            }
            $clauses = @($clauses | Select-Object -Unique)
            $container = ConvertTo-SafeXPathValue $group.Name
            "          (Data[@Name='param11']='$container' and (`n" + ($clauses -join "`n            or`n") + "`n          ))"
        }

        @"
<QueryList>
  <Query Id="0" Path="System">
    <Select Path="System">
      *[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]
    </Select>
    <Suppress Path="System">
      *[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]
      and
      *[EventData[
        $localityPredicate
        and
        (
$($containerBlocks -join "`n          or`n")
        )
      ]]
    </Suppress>
  </Query>
</QueryList>
"@
    }
}

function Get-Dcom10016Report {
    <#
    .SYNOPSIS
        Triage DCOM Event ID 10016 (0x2720): classify each distinct case, rate its severity and give case-specific remediation.
    .DESCRIPTION
        Reads Microsoft-Windows-DistributedCOM 10016 events from the live System log,
        de-duplicates them into cases keyed by CLSID, AppID, requesting SID, permission scope, locality, right and AppContainer SID, and enriches
        each case with the local COM registration:
          * CLSID / AppID names, registry view (64/32-bit) and key owner (TrustedInstaller = Windows-owned)
          * Server image (LocalServer32, LocalService -> ServiceDll, DllSurrogate, InprocServer32)
            with Authenticode signer and OS-binary flag
          * The ACL the event names (AppID LaunchPermission/AccessPermission, or the machine default),
            decoded into COM rights and compared with the right that was denied
          * AppContainer name from the event or the requester's loaded registry hive, with SID fallback
          * Per-user CLSID registrations in the requester's loaded hive (COM hijack signal, T1546.015)

        The cmdlet is read-only. It never changes DCOM permissions or registry ownership; for the one
        class where a permission change can be justified (ThirdPartyDenied) it prints the exact change.
    .PARAMETER Days
        Look-back window in days. Default 30.
    .PARAMETER MaxEvents
        Upper bound on events read. A warning is emitted when the bound is reached. Default 50000.
    .PARAMETER CollapseUsers
        Merge ordinary user accounts (S-1-5-21, not ending in '$') into one case per component.
        AccountList and UserCount keep the members; the per-user hive check runs for every member.
    .OUTPUTS
        PSDcomTriage.Case. Case objects sorted by severity and count, or $null when no cases are found.
        The default table and list views show a summary; use Format-List * or Select-Object * for every property.
    .EXAMPLE
        Get-Dcom10016Report | Where-Object RemediationType -ne 'Suppress' | Format-List Classification, Severity, Rationale, Remediation
    .EXAMPLE
        Get-Dcom10016Report | Where-Object RemediationType -eq 'Suppress' | New-Dcom10016Filter
    .NOTES
        Sources: Microsoft KB4022522 "DCOM event ID 10016 is logged in Windows";
        "Access Control Lists for COM" (COM_RIGHTS_* semantics); "DefaultLaunchPermission";
        MITRE ATT&CK T1021.003 (Distributed Component Object Model) and T1546.015 (Component Object Model Hijacking).
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 3650)]
        [int]$Days = 30,

        [ValidateRange(1, 5000000)]
        [int]$MaxEvents = 50000,

        [switch]$CollapseUsers
    )

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'This cmdlet requires Windows: it reads the event log, the registry and Authenticode signatures.'
    }

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = ([System.Security.Principal.WindowsPrincipal]$identity).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Warning 'Not elevated: other users'' hives and some registry ACLs may be unreadable, which weakens the hijack and ownership checks.' }

    $filter = @{
        LogName      = 'System'
        ProviderName = 'Microsoft-Windows-DistributedCOM'
        Id           = 10016
        StartTime    = (Get-Date).AddDays(-$Days)
    }
    Write-Verbose 'Reading events...'
    $events = @()
    try { $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    if (-not $events.Count) { Write-Verbose "No DCOM 10016 events in the last $Days day(s)."; return $null }

    $parsed = foreach ($e in $events) {
        try { ConvertFrom-Dcom10016Xml -Xml $e.ToXml() }
        catch { Write-Warning "Skipping unparsable event RecordId $($e.RecordId): $($_.Exception.Message)" }
    }

    $script:TrustCache = @{}
    $script:ContainerCache = @{}
    $ole = Get-OleDefault
    $cases = @(Group-Dcom10016Event -Parsed @($parsed) -CollapseUsers:$CollapseUsers | ForEach-Object { Add-CaseEnrichment -Case $_ -OleDefault $ole })
    if (-not $cases.Count) { return $null }

    if ($events.Count -ge $MaxEvents) {
        Write-Warning "MaxEvents ($MaxEvents) reached; older events in the window may not have been read."
    }

    $rank = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
    return ($cases | Sort-Object @{ e = { $rank[$_.Severity] } }, @{ e = 'Count'; Descending = $true })
}

Export-ModuleMember -Function 'Get-Dcom10016Report', 'New-Dcom10016Filter' -Alias 'New-Dcom10016SuppressionQuery'
