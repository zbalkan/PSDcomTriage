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
    if (-not $values.Count) {
        # When an event fails to render against the provider manifest, Windows keeps its insertion strings
        # only as a raw UTF-16LE, NUL-separated payload under ProcessingErrorData (seen with ErrorCode 13).
        $payload = $doc.SelectSingleNode('/e:Event/e:ProcessingErrorData/e:EventPayload', $ns)
        if ($payload -and $payload.InnerText -match '^(?:[0-9A-Fa-f]{4})+$') {
            $hex = $payload.InnerText
            $bytes = [byte[]]::new($hex.Length / 2)
            for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
            $strings = [Text.Encoding]::Unicode.GetString($bytes).Split([char]0)
            for ($i = 0; $i -lt [Math]::Min(11, $strings.Length); $i++) { $values["param$($i + 1)"] = $strings[$i] }
        }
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

function Test-Dcom10016EventComplete {
    <# An event can form a case only if it names a requester SID and at least one component: a CLSID
       (GUID, GUID_NULL or WinRT class name) or an AppID GUID, so AppID-only and CLSID-only events still
       resolve. Events whose insertion strings are missing even from the raw payload fail this test. #>
    param([Parameter(Mandatory)]$Parsed)
    $hasClsid = -not [string]::IsNullOrWhiteSpace([string]$Parsed.Clsid)
    $hasAppId = [string]$Parsed.AppId -match '^\{[0-9A-Fa-f-]{36}\}$'
    return [bool]((-not [string]::IsNullOrWhiteSpace([string]$Parsed.Sid)) -and ($hasClsid -or $hasAppId))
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
        $grant = "Only after confirming a functional fault and that no vendor fix exists: 1) reg export `"$appIdKey`" before the change. 2) dcomcnfg > Component Services > Computers > My Computer > DCOM Config > '$($Case.AppIdName)' > Properties > Security > Launch and Activation Permissions > Customize > Edit. 3) Add $($Case.Account) and allow only $rightLabel. 4) Record the change; confirm no new 10016 for this case. To apply it with a backup and rollback instead, pipe this case to New-Dcom10016RepairPlan and then Repair-Dcom10016Permission."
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
    # An empty or path-like CLSID would open the CLSID root (or another key) instead of a class key.
    $clsidLookup = if ([string]::IsNullOrWhiteSpace($Clsid) -or $Clsid -match '\\') { @() } else { @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) }

    foreach ($view in $clsidLookup) {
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
    $packaged = if ($isGuid) { Open-HklmKey "SOFTWARE\Classes\PackagedCom\ClassIndex\$Clsid" ([Microsoft.Win32.RegistryView]::Registry64) } else { $null }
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
        Cases with a remote or unknown locality, a non-local source address or no CLSID, AppID or SID are
        skipped with a warning, so their events stay visible.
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

        # A broad CLSID/AppID/SID clause must never hide a remote request, so only complete local cases are
        # suppressed. Skipping a case leaves its events visible, which is the safe direction.
        $isSuppressible = {
            $remoteAddress = @("$(& $get $_ 'Address')" -split ',\s*' | Where-Object { $_ -and $_ -notmatch '(?i)^localhost' }).Count -gt 0
            (& $get $_ 'Locality') -eq 'Local' -and (& $get $_ 'LocalityRaw') -and -not $remoteAddress -and
            (& $get $_ 'Clsid') -and (& $get $_ 'AppId') -and ((& $get $_ 'Sid') -or @(& $get $_ 'SidList' | Where-Object { $_ }).Count)
        }
        $skipped = @($allCases | Where-Object { -not (& $isSuppressible) })
        if ($skipped.Count) {
            $first = $skipped[0]
            Write-Warning ("Skipped {0} case(s) that are remote, incomplete or carry a non-local source address; their events stay visible (first: CLSID '{1}', locality '{2}', address '{3}'). Pipe cases with RemediationType -eq 'Suppress' to avoid this." -f
                $skipped.Count, (& $get $first 'Clsid'), (& $get $first 'Locality'), (& $get $first 'Address'))
        }
        $allCases = @($allCases | Where-Object { & $isSuppressible })
        if (-not $allCases.Count) { return $null }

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
        class where a permission change can be justified (ThirdPartyDenied) it prints the exact change,
        which New-Dcom10016RepairPlan and Repair-Dcom10016Permission can apply with a backup.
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

    $skipped = [System.Collections.Generic.List[string]]::new()
    $parsed = foreach ($e in $events) {
        $p = $null
        try { $p = ConvertFrom-Dcom10016Xml -Xml $e.ToXml() }
        catch { Write-Warning "Skipping unparsable event RecordId $($e.RecordId): $($_.Exception.Message)"; continue }
        if (Test-Dcom10016EventComplete -Parsed $p) { $p } else { $skipped.Add([string]$e.RecordId) }
    }
    if ($skipped.Count) {
        Write-Warning "Skipped $($skipped.Count) 10016 event(s) that name no requester SID or no component (CLSID or AppID), usually because their insertion strings are missing even from the raw payload (RecordId $($skipped -join ', '))."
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

# --- Remediation: pure helpers (platform-independent, unit-testable) ---------------------------------

$script:BackupSchemaVersion = 1

# Event-level case properties a repair plan carries. Everything else on a case is re-derived from the
# registry at planning and execution time, so a caller cannot make a case repairable by editing it.
$script:CaseIdentityProperties = @(
    'Clsid', 'AppId', 'Sid', 'Account', 'AccountRaw', 'SidList', 'AccountList', 'UserCount',
    'Scope', 'Locality', 'LocalityRaw', 'Right', 'MessageRight', 'Address',
    'ContainerName', 'ContainerNameRaw', 'ContainerNameSource', 'ContainerSid',
    'Count', 'FirstSeen', 'LastSeen'
)

# Classifications that never lead to a permission change, with the reason given in the plan.
$script:RepairExclusionReason = @{
    RemoteActivation      = 'Remote activation requires a security investigation; repair grants local rights only.'
    PerUserComOverride    = 'A per-user CLSID shadows the machine registration; investigate the registration instead.'
    PerUserRegistration   = 'Per-user registrations belong to the vendor''s product; repair or update the product.'
    UnquotedServerPath    = 'The fix is to quote the server path, not to change permissions.'
    UnregisteredComponent = 'The component is not registered; repair or remove the calling software.'
    LateralMovementClass  = 'The component is a documented lateral-movement vehicle; a security investigation is required.'
    RegistrationIntegrity = 'The registration does not match a Microsoft-signed image; an integrity investigation is required.'
    WindowsByDesign       = 'Windows components log this event by design (KB4022522); suppress it instead of changing permissions.'
    Unclassified          = 'The evidence is insufficient for an automatic permission change.'
}

function Get-BytesHash {
    <# SHA-256 of a registry value; 'ABSENT' marks a value that does not exist, so absence is part of the state. #>
    param([AllowNull()][byte[]]$Bytes)
    if ($null -eq $Bytes) { return 'ABSENT' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '') }
    finally { $sha.Dispose() }
}

function Test-SidSyntax {
    param([AllowNull()][AllowEmptyString()][string]$Sid)
    if ($Sid -notmatch '^S-1-\d+(?:-\d+)+$') { return $false }
    try { $null = [System.Security.Principal.SecurityIdentifier]::new($Sid); return $true }
    catch { return $false }
}

function Format-ComAclText {
    param([AllowNull()][byte[]]$Bytes)
    if ($null -eq $Bytes) { return 'absent' }
    try {
        $aces = ConvertFrom-ComSecurityDescriptor $Bytes
        return (@($aces) | ForEach-Object {
                '{0} {1}: {2}' -f $(if ($_.Qualifier -eq 'AccessDenied') { 'DENY' } else { 'ALLOW' }), (Resolve-SidName $_.Sid), (Format-ComMask $_.Mask)
            }) -join '; '
    }
    catch { return "undecodable: $($_.Exception.Message)" }
}

function New-RepairCaseSnapshot {
    <# Copies the event-level identity of a case. Derived fields that decide eligibility (requester kind,
       locality) are recomputed here rather than taken from the caller's object. #>
    param([Parameter(Mandatory)][AllowNull()]$Case)
    if ($null -eq $Case) { throw 'Input is null; pipe PSDcomTriage.Case objects from Get-Dcom10016Report.' }

    $o = [ordered]@{}
    foreach ($name in $script:CaseIdentityProperties) {
        $o[$name] = if ($Case.PSObject.Properties[$name]) { $Case.$name } else { $null }
    }
    foreach ($name in 'Clsid', 'AppId', 'Right') {
        if (-not $o[$name]) { throw "Input is not a PSDcomTriage case: property '$name' is missing or empty." }
    }
    $sids = @(@($o.SidList) + @($o.Sid) | Where-Object { $_ } | Select-Object -Unique)
    if (-not $sids.Count) { throw 'Input is not a PSDcomTriage case: it carries no requester SID.' }
    $o.SidList = $sids
    if (-not $o.Sid) { $o.Sid = $sids[0] }

    $o.Clsid = ConvertTo-NormalizedGuid $o.Clsid
    $o.AppId = ConvertTo-NormalizedGuid $o.AppId
    $remoteAddress = @("$($o.Address)" -split ',\s*' | Where-Object { $_ -and $_ -notmatch '(?i)^localhost' }).Count -gt 0
    if ($remoteAddress -or "$($o.LocalityRaw)" -match '(?i)remote') { $o.Locality = 'Remote' }
    elseif ("$($o.LocalityRaw)" -match '(?i)local' -or "$($o.Address)" -match '(?i)^localhost') { $o.Locality = 'Local' }
    elseif ($o.Locality -ne 'Remote') { $o.Locality = 'Unknown' }

    foreach ($name in 'FirstSeen', 'LastSeen') {
        if ($o[$name] -isnot [datetime]) {
            $parsed = [datetime]::MinValue
            $o[$name] = if ([datetime]::TryParse("$($o[$name])", [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$parsed)) { $parsed } else { [datetime]::UtcNow }
        }
    }
    $o['RequesterKind'] = Get-RequesterKind -Sid $o.Sid -ContainerSid "$($o.ContainerSid)"
    [pscustomobject]$o
}

function Get-RepairRequester {
    <# Collapsed user cases expand to one requester per SID; repair never substitutes a broader group. #>
    param([Parameter(Mandatory)]$Snapshot)
    $sids = @($Snapshot.SidList)
    foreach ($sid in $sids) {
        $account = if ($sids.Count -eq 1 -and $Snapshot.Account) { $Snapshot.Account } else { Resolve-SidName -Sid $sid }
        [pscustomobject]@{ Sid = $sid; Account = $account }
    }
}

function Get-RepairEligibility {
    <# Decides on the freshly re-assessed case, never on the caller's Classification. #>
    param([Parameter(Mandatory)]$Case, [Parameter(Mandatory)][string]$Sid, [switch]$IncludeVendorReview)
    $no = { param($Reason) [pscustomobject]@{ Eligible = $false; Status = 'Ineligible'; Reason = $Reason } }

    $classification = [string]$Case.Classification
    if ($classification -eq 'AlreadyRemediated') {
        return [pscustomobject]@{ Eligible = $false; Status = 'AlreadyGranted'; Reason = 'The current ACL already grants the denied right to the requester.' }
    }
    if ($script:RepairExclusionReason.ContainsKey($classification)) { return & $no $script:RepairExclusionReason[$classification] }
    if ($classification -eq 'MicrosoftProduct' -and -not $IncludeVendorReview) {
        return & $no 'Microsoft product components need a vendor review; use -IncludeVendorReview only after confirming a functional fault.'
    }
    if ($classification -notin 'ThirdPartyDenied', 'MicrosoftProduct') { return & $no "Classification '$classification' is not eligible for repair." }

    if ($Case.RegistrationType -ne 'ClassicCOM') { return & $no "Only classic COM registrations are supported (found '$($Case.RegistrationType)')." }
    if (-not $Case.AppIdRegistered) { return & $no 'The AppID is not registered on this host.' }
    if ($Case.Locality -ne 'Local') { return & $no "Only local permission denials can be repaired (locality '$($Case.Locality)')." }
    if ($Case.Right -notin 'Launch', 'Activation', 'Access') { return & $no "The denied right could not be determined ('$($Case.Right)')." }
    if ($Case.Scope -notin 'Application', 'Machine') { return & $no "The permission scope could not be determined ('$($Case.Scope)')." }
    if (-not (Test-SidSyntax -Sid $Sid)) { return & $no "The requester SID '$Sid' is not valid." }
    if ($Case.RequesterKind -eq 'AppContainer') {
        return & $no 'AppContainer requesters need a package or capability SID grant, which repair does not support.'
    }
    [pscustomobject]@{ Eligible = $true; Status = 'Eligible'; Reason = $null }
}

function Add-ComAclGrant {
    <# Adds one local COM right for one SID to a self-relative security descriptor. Owner, group, control
       flags, SACL and every unrelated ACE are kept; nothing is removed or reordered. Statuses:
       Changed, AlreadyGranted, Conflict (an explicit deny applies), Unsupported. #>
    param(
        [AllowNull()][byte[]]$Bytes,
        [Parameter(Mandatory)][string]$Sid,
        [Parameter(Mandatory)][int]$RequiredMask,
        [string]$Account
    )
    $out = {
        param($Status, $Detail, $NewBytes, $OldMask, $NewMask)
        [pscustomobject]@{ Status = $Status; Detail = $Detail; Bytes = $NewBytes; OldMask = $OldMask; NewMask = $NewMask }
    }
    if (-not $Bytes) { return & $out 'Unsupported' 'No baseline security descriptor is available.' $null 0 0 }
    if ($RequiredMask -notin $script:COM_EXECUTE_LOCAL, $script:COM_ACTIVATE_LOCAL) {
        return & $out 'Unsupported' ('Only local launch, activation or access rights can be granted (mask 0x{0:X}).' -f $RequiredMask) $null 0 0
    }
    try {
        $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($Bytes, 0)
        $sidObject = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    }
    catch { return & $out 'Unsupported' "Malformed security descriptor or SID: $($_.Exception.Message)" $null 0 0 }

    if ($null -eq $sd.DiscretionaryAcl) { return & $out 'AlreadyGranted' 'A NULL DACL already grants every right to everyone.' $null 0 0 }

    $check = Test-ComAclGrant -Ace (ConvertFrom-ComSecurityDescriptor $Bytes) -RequesterSid $Sid -RequiredMask $RequiredMask -Account $Account
    if ($check.Result -eq 'ExplicitDeny') {
        return & $out 'Conflict' "An explicit deny for $((@($check.Via) | ForEach-Object { Resolve-SidName $_ }) -join ', ') applies; repair never removes deny entries." $null 0 0
    }
    if ($check.Result -eq 'GrantedToRequester') { return & $out 'AlreadyGranted' 'The requester already holds the right.' $null 0 0 }

    $dacl = $sd.DiscretionaryAcl
    $existing = $null
    for ($i = 0; $i -lt $dacl.Count; $i++) {
        $ace = $dacl[$i]
        if ($ace -is [System.Security.AccessControl.CommonAce] -and
            $ace.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessAllowed -and
            -not $ace.IsInherited -and $ace.SecurityIdentifier -eq $sidObject) { $existing = $ace; break }
    }

    if ($existing) {
        $old = [int]$existing.AccessMask
        if (($old -band $script:COM_EXECUTE) -eq 0) {
            # Adding COM_RIGHTS_EXECUTE would also activate whatever other bits this invalid ACE carries.
            return & $out 'Unsupported' ('The requester''s existing ACE has no COM_RIGHTS_EXECUTE bit (0x{0:X}); it is left for manual review.' -f $old) $null $old $old
        }
        $new = $old -bor $script:COM_EXECUTE -bor $RequiredMask
        $existing.AccessMask = $new
        $detail = 'Extended the requester''s existing allow entry.'
    }
    else {
        $old = 0
        $new = $script:COM_EXECUTE -bor $RequiredMask
        $ace = [System.Security.AccessControl.CommonAce]::new([System.Security.AccessControl.AceFlags]::None,
            [System.Security.AccessControl.AceQualifier]::AccessAllowed, $new, $sidObject, $false, $null)
        # Appended last: any deny entry, canonical or not, is still evaluated before it.
        $dacl.InsertAce($dacl.Count, $ace)
        $detail = 'Added an allow entry for the requester.'
    }
    $buffer = [byte[]]::new($sd.BinaryLength)
    $sd.GetBinaryForm($buffer, 0)
    & $out 'Changed' $detail $buffer $old $new
}

function Get-ConsolidatedDescriptor {
    <# Applies every grant for one registry value to one in-memory descriptor, so a value is written once. #>
    param([AllowNull()][byte[]]$Bytes, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Grant)
    $current = $Bytes
    $changed = $false
    $items = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($g in $Grant) {
        $key = '{0}|{1}' -f $g.Sid, $g.Mask
        if ($seen.ContainsKey($key)) { $items.Add([pscustomobject]@{ Grant = $g; Status = $seen[$key]; Detail = 'Duplicate of an earlier request for the same SID and right.' }); continue }
        $r = Add-ComAclGrant -Bytes $current -Sid $g.Sid -RequiredMask $g.Mask -Account $g.Account
        if ($r.Status -eq 'Changed') { $current = $r.Bytes; $changed = $true }
        $seen[$key] = $r.Status
        $items.Add([pscustomobject]@{ Grant = $g; Status = $r.Status; Detail = $r.Detail })
    }
    [pscustomobject]@{ Bytes = $current; Changed = $changed; Items = $items.ToArray() }
}

function New-RepairPlanRecord {
    <# Builds one plan for one requester from a re-assessed case and the registry state passed in.
       $Target: View, RegistryPath, ValueName, ValueExists, ValueKind, ValueBytes, Owner, Writable. #>
    param(
        [Parameter(Mandatory)]$Case,
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][string]$Sid,
        [string]$Account,
        [AllowNull()]$Target,
        [AllowNull()][byte[]]$DefaultBytes,
        [string]$DefaultName,
        [AllowNull()][byte[]]$RestrictionBytes,
        [string]$RestrictionName,
        [string]$EvidenceProblem,
        [switch]$IncludeVendorReview,
        [string]$ComputerName = $env:COMPUTERNAME
    )
    $isAccess = $Case.Right -eq 'Access'
    $valueName = if ($isAccess) { 'AccessPermission' } else { 'LaunchPermission' }
    $mask = Get-RequiredComMask -Locality 'Local' -Right $Case.Right

    $plan = [ordered]@{
        PlanId                       = [guid]::NewGuid().ToString()
        ComputerName                 = $ComputerName
        CreatedAt                    = [datetime]::UtcNow
        Status                       = 'Ineligible'
        Eligible                     = $false
        IneligibilityReason          = $null
        Clsid                        = $Case.Clsid
        AppId                        = $Case.AppId
        DisplayName                  = $Case.DisplayName
        Classification               = $Case.Classification
        RegistryView                 = $null
        RegistryPath                 = $null
        ValueName                    = $valueName
        ValueExists                  = $null
        BaselineSource               = $null
        RequesterSid                 = $Sid
        RequesterAccount             = $Account
        RequestedRight               = Get-DcomRightLabel -Locality $Case.Locality -Right $Case.Right
        RequestedMask                = $mask
        OriginalDescriptorHash       = $null
        BaselineDescriptorHash       = $null
        OriginalAcl                  = $null
        ProposedChanges              = $null
        RequiresRegistryAccessChange = $null
        IncludeVendorReview          = [bool]$IncludeVendorReview
        SourceCase                   = $Snapshot
    }
    $finish = { param($Status, $Reason) $plan.Status = $Status; $plan.Eligible = ($Status -eq 'Eligible'); $plan.IneligibilityReason = $Reason; $p = [pscustomobject]$plan; $p.PSObject.TypeNames.Insert(0, 'PSDcomTriage.RepairPlan'); $p }

    $eligibility = Get-RepairEligibility -Case $Case -Sid $Sid -IncludeVendorReview:$IncludeVendorReview
    if (-not $eligibility.Eligible) { return & $finish $eligibility.Status $eligibility.Reason }
    if ($EvidenceProblem) { return & $finish 'Ineligible' $EvidenceProblem }
    if ($null -eq $Target) { return & $finish 'Ineligible' "AppID $($Case.AppId) could not be resolved in either registry view." }

    $plan.RegistryView = $Target.View
    $plan.RegistryPath = $Target.RegistryPath
    $plan.ValueExists = [bool]$Target.ValueExists
    $plan.OriginalDescriptorHash = Get-BytesHash $(if ($Target.ValueExists) { $Target.ValueBytes } else { $null })
    if ($Target.Writable -is [bool]) { $plan.RequiresRegistryAccessChange = -not $Target.Writable }

    if ($Target.ValueExists -and $Target.ValueKind -ne 'Binary') {
        return & $finish 'Ineligible' "AppID\$valueName has registry type '$($Target.ValueKind)', not REG_BINARY."
    }
    if ($Target.ValueExists) {
        $baseline = $Target.ValueBytes
        $plan.BaselineSource = "AppID\$valueName"
    }
    else {
        if (-not $DefaultBytes) {
            return & $finish 'Ineligible' "AppID\$valueName is absent and $DefaultName is not set; the built-in default cannot be reproduced as a descriptor."
        }
        $baseline = $DefaultBytes
        $plan.BaselineSource = $DefaultName
    }
    $plan.BaselineDescriptorHash = Get-BytesHash $baseline
    $plan.OriginalAcl = Format-ComAclText $baseline

    if ($RestrictionBytes) {
        try { $restrictionAce = ConvertFrom-ComSecurityDescriptor $RestrictionBytes }
        catch { return & $finish 'Ineligible' "$RestrictionName is undecodable: $($_.Exception.Message)" }
        $limit = Test-ComAclGrant -Ace $restrictionAce -RequesterSid $Sid -RequiredMask $mask -Account $Account
        if ($limit.Result -notin 'GrantedToRequester', 'GrantedViaPresumedGroup') {
            return & $finish 'Ineligible' "The machine-wide $RestrictionName does not allow $($plan.RequestedRight) for this requester ($($limit.Result)); repair never changes machine-wide restrictions."
        }
    }

    $grant = Add-ComAclGrant -Bytes $baseline -Sid $Sid -RequiredMask $mask -Account $Account
    switch ($grant.Status) {
        'AlreadyGranted' {
            if ($Target.ValueExists) { return & $finish 'AlreadyGranted' $grant.Detail }
            # The default grants the right, so the denial came from a descriptor that no longer exists.
            return & $finish 'AlreadyGranted' "$($grant.Detail) The machine default now applies and grants it."
        }
        'Conflict' { return & $finish 'Ineligible' $grant.Detail }
        'Unsupported' { return & $finish 'Ineligible' $grant.Detail }
    }
    $verb = if ($grant.OldMask) { 'Extend' } else { 'Add' }
    $change = '{0} ALLOW {1}: {2}' -f $verb, $Account, (Format-ComMask $grant.NewMask)
    if (-not $Target.ValueExists) { $change = "Create AppID\$valueName from $DefaultName; $change" }
    $plan.ProposedChanges = $change
    & $finish 'Eligible' $null
}

function Test-RepairBackupRecord {
    <# Validates a rollback record before any restore writes it back. The path check keeps a crafted
       backup from writing anywhere but an AppID permission value. #>
    param([Parameter(Mandatory)]$Record, [string]$ComputerName = $env:COMPUTERNAME)
    $get = { param($n) if ($Record.PSObject.Properties[$n]) { $Record.$n } else { $null } }
    $problems = [System.Collections.Generic.List[string]]::new()

    if ((& $get 'SchemaVersion') -ne $script:BackupSchemaVersion) { $problems.Add("Unsupported backup schema version '$(& $get 'SchemaVersion')'.") }
    if ((& $get 'ComputerName') -ne $ComputerName) { $problems.Add("The backup belongs to host '$(& $get 'ComputerName')', not '$ComputerName'.") }
    if ("$(& $get 'RegistryPath')" -notmatch '^SOFTWARE\\Classes\\AppID\\\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$') {
        $problems.Add("Registry path '$(& $get 'RegistryPath')' is not an AppID key.")
    }
    if ((& $get 'ValueName') -notin 'LaunchPermission', 'AccessPermission') { $problems.Add("Value '$(& $get 'ValueName')' is not a COM permission value.") }
    if ((& $get 'RegistryView') -notin 'Registry64', 'Registry32', 'Default') { $problems.Add("Registry view '$(& $get 'RegistryView')' is not valid.") }

    $original = $null
    if ((& $get 'OriginalValueExists') -eq $true) {
        try { $original = [Convert]::FromBase64String([string](& $get 'OriginalValue')) }
        catch { $problems.Add('The original value is not valid Base64.') }
        if ($original -and (Get-BytesHash $original) -ne (& $get 'OriginalValueHash')) { $problems.Add('The original value does not match its recorded hash.') }
    }
    elseif ((& $get 'OriginalValueExists') -eq $false) {
        if ((& $get 'OriginalValueHash') -ne 'ABSENT') { $problems.Add('The backup records an absent value but carries a value hash.') }
    }
    else { $problems.Add('The backup does not record whether the original value existed.') }
    if (-not (& $get 'AppliedValueHash')) { $problems.Add('The backup has no applied-value hash, so intervening changes cannot be detected.') }

    [pscustomobject]@{ Valid = ($problems.Count -eq 0); Problems = $problems.ToArray(); OriginalBytes = $original }
}

# --- Remediation: Windows registry, evidence and backup layer ----------------------------------------

function Assert-WindowsHost {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'This cmdlet requires Windows: it reads the event log and the registry.'
    }
}

function Test-IsElevated {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    ([System.Security.Principal.WindowsPrincipal]$identity).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-AccessDeniedError {
    <# Registry calls surface as MethodInvocationException, so the access-denied cause sits in the inner chain. #>
    param([Parameter(Mandatory)]$ErrorRecord)
    $e = $ErrorRecord.Exception
    while ($e) {
        if ($e -is [System.UnauthorizedAccessException] -or $e -is [System.Security.SecurityException]) { return $true }
        $e = $e.InnerException
    }
    return $false
}

function Get-OleRestriction {
    $key = Open-HklmKey 'SOFTWARE\Microsoft\Ole' ([Microsoft.Win32.RegistryView]::Registry64)
    $result = @{ MachineLaunchRestriction = $null; MachineAccessRestriction = $null }
    if ($key) {
        try {
            $result.MachineLaunchRestriction = [byte[]]$key.GetValue('MachineLaunchRestriction')
            $result.MachineAccessRestriction = [byte[]]$key.GetValue('MachineAccessRestriction')
        }
        finally { $key.Dispose() }
    }
    $result
}

function Get-RegistryKeySecurity {
    param([Microsoft.Win32.RegistryKey]$Key)
    try {
        $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Group -bor [System.Security.AccessControl.AccessControlSections]::Access
        return $Key.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections)
    }
    catch { return $null }
}

function Get-AppIdTarget {
    <# Reads the AppID permission value that repair would change. Writable is $null when not elevated,
       because a failed write check would then say nothing about the key itself. #>
    param([Parameter(Mandatory)][string]$AppId, [Parameter(Mandatory)][string]$ValueName, [switch]$TestWrite)
    if ($AppId -notmatch '^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$') { return $null }
    $path = "SOFTWARE\Classes\AppID\$AppId"
    foreach ($view in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
        $key = Open-HklmKey $path $view
        if (-not $key) { continue }
        try {
            $exists = @($key.GetValueNames()) -contains $ValueName
            $kind = if ($exists) { [string]$key.GetValueKind($ValueName) } else { $null }
            $bytes = if ($exists -and $kind -eq 'Binary') { [byte[]]$key.GetValue($ValueName) } else { $null }
            $owner = Get-KeyOwner $key
            $security = Get-RegistryKeySecurity $key
        }
        finally { $key.Dispose() }

        $writable = $null
        if ($TestWrite) {
            $writable = $false
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            try {
                # Opening for write changes nothing; it only asks the key's DACL whether a write would be allowed.
                $rights = [System.Security.AccessControl.RegistryRights]::QueryValues -bor [System.Security.AccessControl.RegistryRights]::SetValue
                $w = $base.OpenSubKey($path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
                if ($w) { $writable = $true; $w.Dispose() }
            }
            catch { $writable = $false }
            finally { $base.Dispose() }
        }
        return [pscustomobject]@{
            View = [string]$view; RegistryPath = $path; ValueName = $ValueName
            ValueExists = $exists; ValueKind = $kind; ValueBytes = $bytes
            Owner = $owner; Security = $security; Writable = $writable
        }
    }
    return $null
}

function Find-Dcom10016Evidence {
    <# Confirms that the System log still holds a local 10016 event for this CLSID, AppID, SID and right,
       so the plan rests on what Windows logged rather than on the caller's object. The SID is matched after
       parsing, not in XPath, because events that failed to render carry their data only as a raw payload. #>
    param([Parameter(Mandatory)]$Snapshot, [Parameter(Mandatory)][string]$Sid, [int]$MaxEvents = 5000)
    $xpath = "*[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]"
    $events = @()
    try { $events = @(Get-WinEvent -LogName System -FilterXPath $xpath -MaxEvents $MaxEvents -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { return "The System log could not be read: $($_.Exception.Message)" }
    }
    $matched = foreach ($e in $events) {
        $p = try { ConvertFrom-Dcom10016Xml -Xml $e.ToXml() } catch { $null }
        if ($p -and $p.Sid -eq $Sid -and $p.Clsid -eq $Snapshot.Clsid -and $p.AppId -eq $Snapshot.AppId -and $p.Right -eq $Snapshot.Right) { $p }
    }
    $matched = @($matched)
    if (-not $matched.Count) { return "No 10016 event for this CLSID, AppID, SID and right remains in the System log; re-run Get-Dcom10016Report." }
    $remote = @($matched | Where-Object { $_.Locality -eq 'Remote' -or ($_.Address -and $_.Address -notmatch '(?i)^localhost') })
    if ($remote.Count) { return "The System log holds a non-local 10016 event for this requester and component (address '$($remote[0].Address)'); repair grants local rights only." }
    return $null
}

function Get-RepairPlanForCase {
    param(
        [Parameter(Mandatory)]$InputCase,
        [Parameter(Mandatory)]$OleDefault,
        [Parameter(Mandatory)]$OleRestriction,
        [bool]$Elevated,
        [switch]$IncludeVendorReview
    )
    $snapshot = New-RepairCaseSnapshot -Case $InputCase
    # Re-assess from the registry; the copy keeps Add-CaseEnrichment from writing onto the snapshot.
    $copy = [ordered]@{}
    foreach ($p in $snapshot.PSObject.Properties) { $copy[$p.Name] = $p.Value }
    $fresh = Add-CaseEnrichment -Case ([pscustomobject]$copy) -OleDefault $OleDefault

    $isAccess = $fresh.Right -eq 'Access'
    $valueName = if ($isAccess) { 'AccessPermission' } else { 'LaunchPermission' }
    $defaultName = if ($isAccess) { 'Ole\DefaultAccessPermission' } else { 'Ole\DefaultLaunchPermission' }
    $defaultBytes = if ($isAccess) { $OleDefault.DefaultAccessPermission } else { $OleDefault.DefaultLaunchPermission }
    $restrictionName = if ($isAccess) { 'MachineAccessRestriction' } else { 'MachineLaunchRestriction' }
    $restrictionBytes = $OleRestriction[$restrictionName]

    $appId = $snapshot.AppId
    if ($appId -notmatch '^\{[0-9A-F-]{36}\}$') {
        $reg = Get-ComRegistration -Clsid $snapshot.Clsid -AppId $snapshot.AppId
        $appId = $reg.ClsidAppId
    }
    $target = if ($appId) { Get-AppIdTarget -AppId $appId -ValueName $valueName -TestWrite:$Elevated } else { $null }

    foreach ($requester in Get-RepairRequester -Snapshot $snapshot) {
        $evidence = $null
        if ($fresh.Classification -in 'ThirdPartyDenied', 'MicrosoftProduct') {
            $evidence = Find-Dcom10016Evidence -Snapshot $snapshot -Sid $requester.Sid
        }
        $plan = New-RepairPlanRecord -Case $fresh -Snapshot $snapshot -Sid $requester.Sid -Account $requester.Account `
            -Target $target -DefaultBytes $defaultBytes -DefaultName $defaultName `
            -RestrictionBytes $restrictionBytes -RestrictionName $restrictionName `
            -EvidenceProblem $evidence -IncludeVendorReview:$IncludeVendorReview
        if ($appId -and $plan.AppId -ne $appId) { $plan.AppId = $appId }
        $plan
    }
}

function Write-RepairBackup {
    <# Persists the rollback record and reads it back; the caller writes nothing to the registry unless this succeeds. #>
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$Directory)
    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) {
        # The caller's ShouldProcess already covers this write; without -Confirm:$false the inner cmdlets prompt again.
        $null = New-Item -Path $Directory -ItemType Directory -Force -Confirm:$false -WhatIf:$false
        # Only administrators and SYSTEM may read or plant rollback records: restore writes their content back to HKLM.
        $acl = Get-Acl -LiteralPath $Directory
        $acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', [System.Security.AccessControl.AccessControlSections]::Access)
        Set-Acl -LiteralPath $Directory -AclObject $acl -Confirm:$false -WhatIf:$false
    }
    $name = '{0}_{1}_{2}_{3}.json' -f ([datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ')), ($Record.AppId -replace '[{}]', ''), $Record.ValueName, $Record.BackupId.Substring(0, 8)
    $path = Join-Path -Path $Directory -ChildPath $name
    $json = $Record | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($path, $json, [Text.UTF8Encoding]::new($false))

    $check = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    $validation = Test-RepairBackupRecord -Record $check -ComputerName $Record.ComputerName
    if (-not $validation.Valid) { throw "The backup at '$path' failed validation after writing: $($validation.Problems -join ' ')" }
    return $path
}

function Set-AppIdPermissionValue {
    <# Writes or deletes one AppID permission value and returns the value read back. Throws on access denial. #>
    param(
        [Parameter(Mandatory)][string]$View,
        [Parameter(Mandatory)][string]$RegistryPath,
        [Parameter(Mandatory)][string]$ValueName,
        [AllowNull()][byte[]]$Bytes
    )
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]$View)
    try {
        $rights = [System.Security.AccessControl.RegistryRights]::QueryValues -bor [System.Security.AccessControl.RegistryRights]::SetValue
        $key = $base.OpenSubKey($RegistryPath, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
        if (-not $key) { throw "Registry key HKLM\$RegistryPath ($View) no longer exists." }
        try {
            if ($null -eq $Bytes) { $key.DeleteValue($ValueName, $false) }
            else { $key.SetValue($ValueName, $Bytes, [Microsoft.Win32.RegistryValueKind]::Binary) }
            if (@($key.GetValueNames()) -contains $ValueName) { return , [byte[]]$key.GetValue($ValueName) }
            return $null
        }
        finally { $key.Dispose() }
    }
    finally { $base.Dispose() }
}

function New-RepairResult {
    param($Plan, [string]$Status, [string]$Message, [string]$BackupId, [string]$BackupPath, [string]$ResultHash, [string]$ResultAcl, [AllowNull()]$SecurityUnchanged, [datetime]$StartedAt)
    $r = [pscustomobject][ordered]@{
        Status                    = $Status
        Message                   = $Message
        DisplayName               = $Plan.DisplayName
        RequesterAccount          = $Plan.RequesterAccount
        RequesterSid              = $Plan.RequesterSid
        RequestedRight            = $Plan.RequestedRight
        Classification            = $Plan.Classification
        ComputerName              = $Plan.ComputerName
        Clsid                     = $Plan.Clsid
        AppId                     = $Plan.AppId
        RegistryView              = $Plan.RegistryView
        RegistryPath              = $Plan.RegistryPath
        ValueName                 = $Plan.ValueName
        OriginalDescriptorHash    = $Plan.OriginalDescriptorHash
        ResultDescriptorHash      = $ResultHash
        OriginalAcl               = $Plan.OriginalAcl
        ResultAcl                 = $ResultAcl
        ProposedChanges           = $Plan.ProposedChanges
        RegistrySecurityUnchanged = $SecurityUnchanged
        FunctionalVerification    = if ($Status -eq 'Applied') { 'Pending: exercise the application workflow and confirm no new 10016 event for this case.' } else { $null }
        PlanId                    = $Plan.PlanId
        BackupId                  = $BackupId
        BackupPath                = $BackupPath
        StartedAt                 = $StartedAt
        CompletedAt               = [datetime]::UtcNow
    }
    $r.PSObject.TypeNames.Insert(0, 'PSDcomTriage.RepairResult')
    $r
}

# --- Remediation: public cmdlets ---------------------------------------------------------------------

function New-Dcom10016RepairPlan {
    <#
    .SYNOPSIS
        Plans the minimal application-specific DCOM permission change for eligible 10016 cases. Changes nothing.
    .DESCRIPTION
        Re-assesses each piped case against the current registry, ignoring the Classification and other
        derived values on the input object, and confirms that the System log still holds a matching local
        10016 event. A plan is eligible only for ThirdPartyDenied cases, and for MicrosoftProduct cases with
        -IncludeVendorReview. WindowsByDesign cases are always refused: Microsoft documents them as by design
        (KB4022522), so the right action is suppression with New-Dcom10016Filter.

        Each requester of a collapsed case gets its own plan. Plans target the AppID LaunchPermission
        (Launch and Activation) or AccessPermission value only; machine-wide defaults and restrictions are
        read but never changed. When the AppID has no value of its own, the plan creates one from the
        machine default plus the single grant.
    .PARAMETER InputObject
        PSDcomTriage.Case objects from Get-Dcom10016Report.
    .PARAMETER IncludeVendorReview
        Allows MicrosoftProduct cases to be planned. Use it only after confirming a functional fault.
    .OUTPUTS
        PSDcomTriage.RepairPlan with Status Eligible, Ineligible (with IneligibilityReason) or AlreadyGranted.
    .EXAMPLE
        Get-Dcom10016Report | New-Dcom10016RepairPlan | Where-Object Eligible
    #>
    [CmdletBinding()]
    [OutputType('PSDcomTriage.RepairPlan')]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][AllowNull()][object[]]$InputObject,
        [switch]$IncludeVendorReview
    )
    begin {
        Assert-WindowsHost
        $elevated = Test-IsElevated
        if (-not $elevated) { Write-Warning 'Not elevated: write access to the AppID keys cannot be checked, and repair will require elevation.' }
        $script:TrustCache = @{}
        $script:ContainerCache = @{}
        $ole = Get-OleDefault
        $restriction = Get-OleRestriction
    }
    process {
        foreach ($item in $InputObject) {
            try { Get-RepairPlanForCase -InputCase $item -OleDefault $ole -OleRestriction $restriction -Elevated $elevated -IncludeVendorReview:$IncludeVendorReview }
            catch { Write-Error -ErrorRecord $_ -ErrorAction Continue }
        }
    }
}

function Repair-Dcom10016Permission {
    <#
    .SYNOPSIS
        Grants an eligible requester the denied local DCOM right on the AppID, with backup, verification and rollback.
    .DESCRIPTION
        Accepts plans from New-Dcom10016RepairPlan or cases from Get-Dcom10016Report. Every plan is
        re-planned from its source case immediately before execution; a plan from another host, or one
        whose descriptor changed since planning, ends as Conflict. Grants for the same AppID value are
        combined into one write. Before each write the original value is saved as a rollback record;
        after it the value is read back and checked, and a failed check restores the original.

        Only the AppID LaunchPermission/AccessPermission value changes. Registry ownership and key
        security, machine-wide defaults and restrictions, explicit deny entries and event logs are never
        touched. A status of Applied means the configuration changed as planned; whether the application
        fault is resolved still needs a functional test.
    .PARAMETER InputObject
        PSDcomTriage.RepairPlan or PSDcomTriage.Case objects.
    .PARAMETER BackupPath
        Directory for rollback records. Default: $env:ProgramData\PSDcomTriage\Backups. A new directory is
        created readable only by Administrators and SYSTEM.
    .PARAMETER IncludeVendorReview
        Applies when cases, not plans, are piped in; see New-Dcom10016RepairPlan.
    .PARAMETER PassThru
        Returns a PSDcomTriage.RepairResult for every plan processed.
    .EXAMPLE
        Get-Dcom10016Report | New-Dcom10016RepairPlan | Where-Object Eligible | Repair-Dcom10016Permission -WhatIf
    .EXAMPLE
        $plans | Repair-Dcom10016Permission -PassThru
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType('PSDcomTriage.RepairResult')]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][AllowNull()][object[]]$InputObject,
        [string]$BackupPath = (Join-Path -Path $env:ProgramData -ChildPath 'PSDcomTriage\Backups'),
        [switch]$IncludeVendorReview,
        [switch]$PassThru
    )
    begin {
        Assert-WindowsHost
        $elevated = Test-IsElevated
        if (-not $elevated -and -not $WhatIfPreference) { throw 'Repair-Dcom10016Permission must run elevated (Run as administrator).' }
        $script:TrustCache = @{}
        $script:ContainerCache = @{}
        $ole = Get-OleDefault
        $restriction = Get-OleRestriction
        $received = [System.Collections.Generic.List[object]]::new()
        $emit = { param($Result) Write-Verbose "$($Result.Status): $($Result.DisplayName) / $($Result.RequesterAccount) $($Result.RequestedRight). $($Result.Message)"; if ($PassThru) { $Result }; if ($Result.Status -in 'Conflict', 'AccessDenied', 'BackupFailed', 'RolledBack', 'RollbackFailed') { Write-Warning "$($Result.Status): $($Result.DisplayName) / $($Result.RequesterAccount): $($Result.Message)" } }
    }
    process { foreach ($item in $InputObject) { if ($null -ne $item) { $received.Add($item) } } }
    end {
        $started = [datetime]::UtcNow
        $ready = [System.Collections.Generic.List[object]]::new()

        foreach ($item in $received) {
            $isPlan = $item.PSObject.Properties['PlanId'] -and $item.PSObject.Properties['SourceCase']
            try {
                if (-not $isPlan) {
                    foreach ($p in Get-RepairPlanForCase -InputCase $item -OleDefault $ole -OleRestriction $restriction -Elevated $elevated -IncludeVendorReview:$IncludeVendorReview) {
                        if ($p.Eligible) { $ready.Add($p) } else { & $emit (New-RepairResult -Plan $p -Status $p.Status -Message $p.IneligibilityReason -StartedAt $started) }
                    }
                    continue
                }
                if ($item.ComputerName -ne $env:COMPUTERNAME) {
                    & $emit (New-RepairResult -Plan $item -Status 'Conflict' -Message "The plan was generated on '$($item.ComputerName)'; generate a new plan on this host." -StartedAt $started)
                    continue
                }
                # Re-plan from the source case: eligibility, evidence and descriptor state are checked again now.
                $fresh = @(Get-RepairPlanForCase -InputCase $item.SourceCase -OleDefault $ole -OleRestriction $restriction -Elevated $elevated -IncludeVendorReview:([bool]$item.IncludeVendorReview) |
                        Where-Object { $_.RequesterSid -eq $item.RequesterSid -and $_.ValueName -eq $item.ValueName })
                if (-not $fresh.Count) {
                    & $emit (New-RepairResult -Plan $item -Status 'Ineligible' -Message 'The source case no longer produces a plan for this requester.' -StartedAt $started)
                    continue
                }
                $now = $fresh[0]
                $now.PlanId = $item.PlanId
                if (-not $now.Eligible) { & $emit (New-RepairResult -Plan $now -Status $now.Status -Message $now.IneligibilityReason -StartedAt $started); continue }
                if ($now.OriginalDescriptorHash -ne $item.OriginalDescriptorHash -or $now.RegistryPath -ne $item.RegistryPath -or $now.RegistryView -ne $item.RegistryView) {
                    & $emit (New-RepairResult -Plan $now -Status 'Conflict' -Message 'The permission value changed after the plan was generated; generate a new plan.' -StartedAt $started)
                    continue
                }
                $ready.Add($now)
            }
            catch { Write-Error -ErrorRecord $_ -ErrorAction Continue }
        }

        # One transaction per registry value; separate AppIDs succeed or fail independently.
        foreach ($group in ($ready | Group-Object -Property { '{0}|{1}|{2}' -f $_.RegistryView, $_.RegistryPath, $_.ValueName })) {
            $plans = @($group.Group)
            $first = $plans[0]
            $txStart = [datetime]::UtcNow
            $finishAll = { param($Status, $Message, $BackupId, $BackupPath, $Hash, $Acl, $Same) foreach ($p in $plans) { & $emit (New-RepairResult -Plan $p -Status $Status -Message $Message -BackupId $BackupId -BackupPath $BackupPath -ResultHash $Hash -ResultAcl $Acl -SecurityUnchanged $Same -StartedAt $txStart) } }

            $target = Get-AppIdTarget -AppId $first.AppId -ValueName $first.ValueName
            if (-not $target -or $target.View -ne $first.RegistryView) { & $finishAll 'Conflict' 'The AppID key moved or disappeared after planning.'; continue }
            $currentBytes = if ($target.ValueExists) { $target.ValueBytes } else { $null }
            if ((Get-BytesHash $currentBytes) -ne $first.OriginalDescriptorHash) { & $finishAll 'Conflict' 'The permission value changed after planning.'; continue }

            $baseline = if ($target.ValueExists) { $currentBytes } elseif ($first.ValueName -eq 'AccessPermission') { $ole.DefaultAccessPermission } else { $ole.DefaultLaunchPermission }
            if ((Get-BytesHash $baseline) -ne $first.BaselineDescriptorHash) { & $finishAll 'Conflict' 'The machine default used as the baseline changed after planning.'; continue }

            $grants = @($plans | ForEach-Object { [pscustomobject]@{ Sid = $_.RequesterSid; Mask = $_.RequestedMask; Account = $_.RequesterAccount } })
            $merged = Get-ConsolidatedDescriptor -Bytes $baseline -Grant $grants
            $blocked = @($merged.Items | Where-Object { $_.Status -in 'Conflict', 'Unsupported' })
            if ($blocked.Count) { & $finishAll 'Conflict' "The descriptor no longer accepts the planned grant: $($blocked[0].Detail)"; continue }
            if (-not $merged.Changed) { & $finishAll 'AlreadyGranted' 'The requested grants already exist; nothing was written.'; continue }

            $who = ($plans | ForEach-Object { "$($_.RequesterAccount) ($($_.RequestedRight))" }) -join ', '
            $targetText = "HKLM\$($first.RegistryPath)\$($first.ValueName) [$($first.RegistryView)] - $($first.DisplayName)"
            $action = if ($target.ValueExists) { "Grant $who" } else { "Create from $($first.BaselineSource) and grant $who" }
            if (-not $PSCmdlet.ShouldProcess($targetText, $action)) {
                & $finishAll $(if ($WhatIfPreference) { 'Planned' } else { 'Declined' }) $(if ($WhatIfPreference) { 'WhatIf: no change was made.' } else { 'The administrator declined the change.' })
                continue
            }

            $record = [ordered]@{
                BackupId                 = [guid]::NewGuid().ToString()
                SchemaVersion            = $script:BackupSchemaVersion
                ComputerName             = $env:COMPUTERNAME
                CreatedAt                = [datetime]::UtcNow.ToString('o')
                AppId                    = $first.AppId
                RegistryPath             = $first.RegistryPath
                RegistryView             = $first.RegistryView
                ValueName                = $first.ValueName
                OriginalValueExists      = [bool]$target.ValueExists
                OriginalValueType        = $target.ValueKind
                OriginalValue            = if ($target.ValueExists) { [Convert]::ToBase64String($currentBytes) } else { $null }
                OriginalValueHash        = Get-BytesHash $currentBytes
                OriginalRegistryOwner    = $target.Owner
                OriginalRegistrySecurity = $target.Security
                AppliedValueHash         = Get-BytesHash $merged.Bytes
                PlanId                   = @($plans | ForEach-Object { $_.PlanId })
                ModuleVersion            = "$($ExecutionContext.SessionState.Module.Version)"
            }
            try { $backupFile = Write-RepairBackup -Record ([pscustomobject]$record) -Directory $BackupPath }
            catch { & $finishAll 'BackupFailed' "No change was made: $($_.Exception.Message)"; continue }

            try { $readBack = Set-AppIdPermissionValue -View $first.RegistryView -RegistryPath $first.RegistryPath -ValueName $first.ValueName -Bytes $merged.Bytes }
            catch {
                if (Test-AccessDeniedError $_) {
                    & $finishAll 'AccessDenied' "The key's permissions do not allow this write; ownership was not changed. ($($_.Exception.Message))" $record.BackupId $backupFile
                    continue
                }
                $restored = $false
                try { $back = Set-AppIdPermissionValue -View $first.RegistryView -RegistryPath $first.RegistryPath -ValueName $first.ValueName -Bytes $currentBytes; $restored = (Get-BytesHash $back) -eq $record.OriginalValueHash } catch { $restored = $false }
                & $finishAll $(if ($restored) { 'RolledBack' } else { 'RollbackFailed' }) "The write failed: $($_.Exception.Message)" $record.BackupId $backupFile
                continue
            }

            $after = Get-AppIdTarget -AppId $first.AppId -ValueName $first.ValueName
            $sameSecurity = $after -and $after.Security -eq $target.Security -and $after.Owner -eq $target.Owner
            $verified = (Get-BytesHash $readBack) -eq $record.AppliedValueHash
            if ($verified) {
                $aces = ConvertFrom-ComSecurityDescriptor $readBack
                foreach ($g in $grants) {
                    if ((Test-ComAclGrant -Ace $aces -RequesterSid $g.Sid -RequiredMask $g.Mask -Account $g.Account).Result -ne 'GrantedToRequester') { $verified = $false }
                }
            }
            if ($verified) {
                & $finishAll 'Applied' 'Descriptor written and verified by read-back; unrelated entries were preserved.' $record.BackupId $backupFile $record.AppliedValueHash (Format-ComAclText $readBack) $sameSecurity
                continue
            }
            $restored = $false
            try { $back = Set-AppIdPermissionValue -View $first.RegistryView -RegistryPath $first.RegistryPath -ValueName $first.ValueName -Bytes $currentBytes; $restored = (Get-BytesHash $back) -eq $record.OriginalValueHash } catch { $restored = $false }
            & $finishAll $(if ($restored) { 'RolledBack' } else { 'RollbackFailed' }) 'Read-back verification failed, so the original value was restored.' $record.BackupId $backupFile (Get-BytesHash $readBack) (Format-ComAclText $readBack) $sameSecurity
        }
    }
}

function Restore-Dcom10016Permission {
    <#
    .SYNOPSIS
        Restores an AppID permission value from a rollback record written by Repair-Dcom10016Permission.
    .DESCRIPTION
        Validates the record (schema, host, AppID path, value hash), then compares the current value with the
        value repair applied. A different current value means someone changed it since, and the restore ends
        as Conflict instead of overwriting the newer configuration. A value that repair created is deleted;
        a value that existed is written back byte for byte.
    .PARAMETER BackupPath
        One or more rollback record files. Accepts the BackupPath property of repair results from the pipeline.
    .EXAMPLE
        Restore-Dcom10016Permission -BackupPath $file -Confirm
    .EXAMPLE
        $results | Where-Object Status -eq 'Applied' | Restore-Dcom10016Permission
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType('PSDcomTriage.RepairResult')]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][string[]]$BackupPath)
    begin {
        Assert-WindowsHost
        if (-not (Test-IsElevated) -and -not $WhatIfPreference) { throw 'Restore-Dcom10016Permission must run elevated (Run as administrator).' }
        $paths = [System.Collections.Generic.List[string]]::new()
    }
    process { foreach ($p in $BackupPath) { if ($p -and -not $paths.Contains($p)) { $paths.Add($p) } } }
    end {
        foreach ($file in $paths) {
            $started = [datetime]::UtcNow
            try { $record = Get-Content -LiteralPath $file -Raw -ErrorAction Stop | ConvertFrom-Json }
            catch { Write-Error "Cannot read rollback record '$file': $($_.Exception.Message)" -ErrorAction Continue; continue }
            $check = Test-RepairBackupRecord -Record $record
            if (-not $check.Valid) { Write-Error "Rollback record '$file' was rejected: $($check.Problems -join ' ')" -ErrorAction Continue; continue }

            $plan = [pscustomobject]@{
                DisplayName = $record.AppId; RequesterAccount = $null; RequesterSid = $null; RequestedRight = $null; Classification = $null
                ComputerName = $record.ComputerName; Clsid = $null; AppId = $record.AppId; RegistryView = $record.RegistryView
                RegistryPath = $record.RegistryPath; ValueName = $record.ValueName; OriginalDescriptorHash = $record.AppliedValueHash
                OriginalAcl = $null; ProposedChanges = $(if ($record.OriginalValueExists) { 'Write back the original value' } else { 'Delete the value created by repair' })
                PlanId = (@($record.PlanId) -join ', ')
            }
            $emit = { param($Status, $Message, $Hash, $Acl) New-RepairResult -Plan $plan -Status $Status -Message $Message -BackupId $record.BackupId -BackupPath $file -ResultHash $Hash -ResultAcl $Acl -StartedAt $started }

            $target = Get-AppIdTarget -AppId $record.AppId -ValueName $record.ValueName
            if (-not $target) { & $emit 'Conflict' 'The AppID key no longer exists.'; continue }
            $currentHash = Get-BytesHash $(if ($target.ValueExists) { $target.ValueBytes } else { $null })
            if ($currentHash -eq $record.OriginalValueHash) { & $emit 'Restored' 'The value is already in its original state; nothing was written.' $currentHash; continue }
            if ($currentHash -ne $record.AppliedValueHash) { & $emit 'Conflict' 'The value changed after the repair; the newer configuration was not overwritten.' $currentHash; continue }

            if (-not $PSCmdlet.ShouldProcess("HKLM\$($record.RegistryPath)\$($record.ValueName) [$($record.RegistryView)]", $plan.ProposedChanges)) { continue }
            try {
                $readBack = Set-AppIdPermissionValue -View $record.RegistryView -RegistryPath $record.RegistryPath -ValueName $record.ValueName -Bytes $check.OriginalBytes
                $hash = Get-BytesHash $readBack
                if ($hash -eq $record.OriginalValueHash) { & $emit 'Restored' 'The original value was restored and verified.' $hash (Format-ComAclText $readBack) }
                else { & $emit 'RollbackFailed' 'The restored value did not match the original on read-back.' $hash (Format-ComAclText $readBack) }
            }
            catch {
                if (Test-AccessDeniedError $_) { & $emit 'AccessDenied' "The key's permissions do not allow this write. ($($_.Exception.Message))" $currentHash }
                else { & $emit 'RollbackFailed' "The restore failed: $($_.Exception.Message)" $currentHash }
            }
        }
    }
}

Export-ModuleMember -Function 'Get-Dcom10016Report', 'New-Dcom10016Filter', 'New-Dcom10016RepairPlan', 'Repair-Dcom10016Permission', 'Restore-Dcom10016Permission' -Alias 'New-Dcom10016SuppressionQuery'
