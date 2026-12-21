# PSDcomTriage

[![PowerShell Gallery Version](https://img.shields.io/powershellgallery/v/PSDcomTriage)](https://www.powershellgallery.com/packages/PSDcomTriage)
[![PowerShell Gallery Downloads](https://img.shields.io/powershellgallery/dt/PSDcomTriage)](https://www.powershellgallery.com/packages/PSDcomTriage)

A read-only PowerShell module to group, enrich, and triage **Microsoft-Windows-DistributedCOM Event ID 10016**, and generate Event Viewer XML `<Suppress>` filters for benign OS noise.

## Why this exists

Event ID 10016 is noisy enough that many teams suppress the entire Event ID in their SIEM or Event Viewer. Blanket suppression hides the few 10016 events that actually matter:

* **Remote DCOM activation attempts** and lateral-movement vehicles ([MITRE T1021.003](https://attack.mitre.org/techniques/T1021/003/))
* **Per-user COM hijacking** in loaded user hives ([MITRE T1546.015](https://attack.mitre.org/techniques/T1546/015/))
* **Unquoted server binary paths** with spaces
* **Broken third-party applications** or **orphaned callers** referencing uninstalled components

`PSDcomTriage` reads the local System log, deduplicates 10016 events into distinct cases, enriches each case with local registry/ACL/binary metadata, and classifies them so you can suppress *only* verified `WindowsByDesign` events ([KB4022522](https://support.microsoft.com/help/4022522)).

It never modifies DCOM permissions or registry ownership.

---

## Features

* **COM, WinRT & Packaged COM Resolution:** Checks 64-bit and 32-bit `HKLM\SOFTWARE\Classes\CLSID` and `AppID`, `PackagedCom` (MSIX/AppX), and `WindowsRuntime\ActivatableClassId` / `Server` registrations.
* **Server Binary & Signature Verification:** Resolves `LocalService` (including `ServiceDll` behind `svchost.exe`), `LocalServer32`, `DllSurrogate`, and `InprocServer32`, and checks Authenticode signatures and `TrustedInstaller` ownership.
* **Live COM ACL Decoding:** Decodes `LaunchPermission` / `AccessPermission` (or `Ole\Default*Permission`) binary security descriptors into COM rights (`LocalLaunch`, `RemoteActivation`, etc.) and compares them against the denied right—automatically flagging stale cases that were already fixed (`AlreadyRemediated`).
* **Per-User Hive & AppContainer Lookup:** Checks loaded user hives (`HKU\<SID>_Classes\CLSID`) for per-user overrides and resolves AppContainer SIDs to display names.
* **Event Viewer XML Filter Generator:** Pipes `Suppress` cases directly into a ready-to-paste Event Viewer Custom View XML query.

---

## Requirements

* Windows PowerShell 5.1 or PowerShell 7+ on Windows
* Run **elevated (Administrator)** for full visibility into protected registry ACLs and other users' loaded registry hives

---

## Installation & Import

Clone the repository and import the module manifest:

```powershell
Import-Module .\src\PSDcomTriage.psd1
```

---

## Usage

### 1. View all triaged cases grouped by component

```powershell
Get-Dcom10016Report |
    Select-Object Severity, RemediationType, Account, DisplayName, Rationale |
    Group-Object DisplayName |
    Sort-Object Count -Descending
```

Sample output:

```text
Count Name                                      Group
----- ----                                      -----
   14 Windows Management and Instrumentation    {@{Severity=Info; RemediationType=Suppress; Account=DOMAIN\user; ...}}
    1 ImmersiveShell                            {@{Severity=Info; RemediationType=Suppress; Account=LOCAL SERVICE; ...}}
    1 PerAppRuntimeBroker                       {@{Severity=Info; RemediationType=Suppress; Account=DOMAIN\user; ...}}
    1 ShellServiceHost                          {@{Severity=Info; RemediationType=Suppress; Account=LOCAL SERVICE; ...}}
    1 WaaSProtectedSettingsProvider             {@{Severity=Info; RemediationType=Suppress; Account=NETWORK SERVICE; ...}}
    1 Windows.SecurityCenter.SecurityAppBroker  {@{Severity=Info; RemediationType=Suppress; Account=SYSTEM; ...}}
    1 Windows.SecurityCenter.WscBrokerManager   {@{Severity=Info; RemediationType=Suppress; Account=SYSTEM; ...}}
```

### 2. Show only cases that require attention (exclude `WindowsByDesign` noise)

```powershell
Get-Dcom10016Report -Days 30 |
    Where-Object RemediationType -ne 'Suppress' |
    Format-List DisplayName, Classification, Severity, Rationale, Remediation
```

*(On multi-user or RDS hosts, add `-CollapseUsers` to merge standard domain/local user accounts into a single case per component.)*

### 3. Create a "Filtered DCOM 10016 Events" Custom View in Event Viewer

Generate an Event Viewer XML filter that suppresses only the verified `WindowsByDesign` cases and copy it to your clipboard:

```powershell
Get-Dcom10016Report |
    Where-Object RemediationType -eq 'Suppress' |
    New-Dcom10016Filter |
    Set-Clipboard
```

In **Event Viewer** (`eventvwr.msc`):

1. Right-click **Custom Views** -> **Create Custom View...**
2. Open the **XML** tab, check **Edit query manually**, and paste the generated XML:

```xml
<QueryList>
  <Query Id="0" Path="System">
    <Select Path="System">
      *[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]
    </Select>
    <Suppress Path="System">
      *[System[Provider[@Name='Microsoft-Windows-DistributedCOM'] and (EventID=10016)]]
      and
      *[EventData[
        (Data[@Name='param4']='{8BC3F05E-D86B-11D0-A075-00C04FB68820}' and Data[@Name='param5']='{8BC3F05E-D86B-11D0-A075-00C04FB68820}' and Data[@Name='param8']='S-1-5-21-0000000000-00000000-0000000000-1001')
        or
        (Data[@Name='param4']='Windows.SecurityCenter.WscBrokerManager' and Data[@Name='param5']='Unavailable' and Data[@Name='param8']='S-1-5-18')
      ]]
    </Suppress>
  </Query>
</QueryList>
```

3. Save the view as **Filtered DCOM 10016 Events**.

## Why Not Use Microsoft's Static KB4022522 XML Query?

Microsoft's official troubleshooting article ([Event ID 10016 is logged in Windows / KB4022522](https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/event-10016-logged-when-accessing-dcom)) provides a static XML `<Suppress>` query for a handful of older Windows CLSIDs:

```xml
(
  Data[@Name='param4'] and Data='{D63B10C5-BB46-4990-A94F-E40B9D520160}' and
  Data[@Name='param5'] and Data='{9CA88EE3-ACB7-47C8-AFC4-AB702511C276}' and
  Data[@Name='param8'] and Data='S-1-5-18'
)
```

Instead of using that static snippet, `New-Dcom10016Filter` dynamically builds a host-specific filter with `Data[@Name='param4']='...'` syntax for four reasons:

| Limitation in KB4022522's Static Query | How `New-Dcom10016Filter` Solves It |
| --- | --- |
| **XPath complexity ceiling:** Windows Event Log XPath 1.0 enforces a strict limit (~32 boolean predicates per query). Writing `Data[@Name='param4'] and Data='{GUID}'` uses **6 predicates per case**, causing Event Viewer to fail with *"The specified query is invalid"* after ~5 clauses. | Binds the attribute and value in a single predicate (`Data[@Name='param4']='{GUID}'`), cutting predicate usage in **half** (3 per case) so twice as many rules fit in a single Custom View. |
| **Loose node binding:** `Data[@Name='param4'] and Data='{GUID}'` only checks that a node named `param4` exists *and* that *some* `<Data>` node equals `{GUID}`. | Ensures the value belongs to that exact `<Data Name="paramX">` element. |
| **Static & outdated CLSID list:** Only covers 4 hardcoded CLSIDs and misses modern WinRT out-of-process activations (`Windows.SecurityCenter.*` where `param5='Unavailable'`) and domain/local user SIDs (`S-1-5-21-...`). | Dynamically inspects the host's live System log and local registry (`TrustedInstaller` ownership and OS binary signatures) to suppress only the benign Windows components actually firing on that machine. |
| **Missing caller (`param8`) pinning:** Some KB4022522 clauses omit `param8`, suppressing that CLSID for *all* callers. | Always pins `param8` to the specific SID(s) that triggered the benign retry, so if a different principal triggers the same CLSID later, it still surfaces. |

---

## Classifications

| Classification | Severity | RemediationType | Meaning |
| --- | --- | --- | --- |
| `RemoteActivation` | `High` | `Investigate` | Non-local source address or `Remote` locality (outside KB4022522 local retry behavior; potential T1021.003). |
| `PerUserComOverride` | `High` | `Investigate` | Requester's user hive (`HKU\<SID>_Classes`) shadows a machine-registered CLSID (potential T1546.015 COM hijack). |
| `UnquotedServerPath` | `Medium` | `CorrectRegistration` | `LocalServer32` or service `ImagePath` is unquoted and contains spaces. |
| `LateralMovementClass` | `Medium` | `Investigate` | Local activation of a known lateral-movement CLSID (e.g., `MMC20.Application`, `ShellWindows`) by a user account. |
| `RegistrationIntegrity` | `Medium` | `Investigate` | Registry key is owned by `TrustedInstaller`, but the server binary is not Microsoft-signed. |
| `ThirdPartyDenied` | `Medium` | `GrantRight` | Non-Microsoft server binary denied access; outputs exact `reg export` backup and `dcomcnfg` steps if a functional fault is confirmed. |
| `PerUserRegistration` | `Low` | `VendorReview` | Registered only in the user's hive (typical of per-user installers like OneDrive or Teams). |
| `UnregisteredComponent` | `Low` | `RemoveCaller` | Neither CLSID, AppID, nor PackagedCom is registered on the host (orphaned caller from removed software). |
| `MicrosoftProduct` | `Low` | `VendorReview` | Microsoft-signed component outside `%SystemRoot%`. |
| `WindowsByDesign` | `Info` | `Suppress` | Built-in Windows component (`TrustedInstaller`-owned or OS binary in `%SystemRoot%`); safe to suppress per KB4022522. |
| `AlreadyRemediated` | `Info` | `None` | Current ACL already grants the requested right to the caller; events predate a permission change. |

---

## Running Tests

Unit tests use [Pester](https://pester.dev/) (v5+) and validate the pure parsing, bitmask, ACL evaluation, classification, and XML generation functions without touching the live registry or Event Log:

```powershell
Invoke-Pester -Path .\src\PSDcomTriage.Tests.ps1 -Output Detailed
```

---

## License

See [LICENSE](./LICENSE) for details.
